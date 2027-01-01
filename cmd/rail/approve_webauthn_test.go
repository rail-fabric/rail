// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"rail/core"
)

func testNow() time.Time { return time.Unix(1_800_000_000, 0) }

func setupPendingEscrow(t *testing.T) (ws, escrowID string, hash [32]byte, cfg *workspaceConfig) {
	t.Helper()
	isolateOperatorApprovalKey(t)
	ws = t.TempDir()
	code, stdout, stderr := captureRun(t, "init", "--dir", ws, "--json")
	if code != exitOK {
		t.Fatalf("init exit %d: %s %s", code, stdout, stderr)
	}
	code, _, stderr = captureRun(t, "exec", "--workspace", ws, "--amount", "600", "--", "echo", "held")
	if code != exitVerify {
		t.Fatalf("exec escrow exit %d, want %d: %s", code, exitVerify, stderr)
	}
	entries, err := os.ReadDir(filepath.Join(ws, ".rail", "pending"))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".env") {
			escrowID = strings.TrimSuffix(e.Name(), ".env")
		}
	}
	if escrowID == "" {
		t.Fatal("no pending escrow created")
	}
	rawEnv, err := os.ReadFile(filepath.Join(ws, ".rail", "pending", escrowID+".env"))
	if err != nil {
		t.Fatal(err)
	}
	envBytes, err := hex.DecodeString(strings.TrimSpace(string(rawEnv)))
	if err != nil {
		t.Fatal(err)
	}
	view, pcode := core.ParseEnvelope(envBytes)
	if pcode != core.ReasonOK {
		t.Fatalf("pending envelope parse: %d", pcode)
	}
	hash = view.RequestDigest
	var cerr *core.Error
	cfg, cerr = loadWorkspaceConfig(filepath.Join(ws, "rail.workspace.json"))
	if cerr != nil {
		t.Fatalf("workspace config: %v", cerr)
	}
	return ws, escrowID, hash, cfg
}

func TestApproveQRAndWebUI(t *testing.T) {
	ws, escrowID, hash, cfg := setupPendingEscrow(t)
	code, stdout, stderr := captureRun(t, "approve", "--workspace", ws, "--escrow-id", escrowID, "--qr", "--json")
	if code != exitOK {
		t.Fatalf("approve --qr exit %d: %s %s", code, stdout, stderr)
	}
	var qrOut struct {
		URI         string `json:"uri"`
		WorkspaceID string `json:"workspace_id"`
		EscrowID    string `json:"escrow_id"`
		RequestHash string `json:"request_hash"`
		ExpiresAt   int64  `json:"expires_at"`
		Challenge   string `json:"challenge"`
		QR          string `json:"qr"`
		SVG         string `json:"svg"`
	}
	if err := json.Unmarshal([]byte(stdout), &qrOut); err != nil {
		t.Fatalf("qr json: %v: %q", err, stdout)
	}
	if qrOut.WorkspaceID != cfg.WorkspaceID || qrOut.EscrowID != escrowID || qrOut.RequestHash != hex.EncodeToString(hash[:]) {
		t.Fatalf("qr output mismatch: %+v", qrOut)
	}
	parsed, perr := parseApprovalURI(qrOut.URI)
	if perr != nil || parsed.Challenge != qrOut.Challenge || parsed.ExpiresAt != qrOut.ExpiresAt {
		t.Fatalf("qr URI invalid: %v %s", perr, qrOut.URI)
	}
	if !strings.Contains(qrOut.QR, "█") && !strings.Contains(qrOut.QR, "▀") && !strings.Contains(qrOut.QR, "▄") {
		t.Fatalf("terminal QR missing blocks")
	}
	if !strings.HasPrefix(qrOut.SVG, "<svg") {
		t.Fatalf("SVG missing")
	}
	// --qr must not release the escrow.
	if _, err := os.Stat(filepath.Join(ws, ".rail", "pending", escrowID+".env")); err != nil {
		t.Fatalf("--qr removed pending escrow: %v", err)
	}
	htmlPath := filepath.Join(t.TempDir(), "approve.html")
	code, stdout, stderr = captureRun(t, "approve", "--workspace", ws, "--escrow-id", escrowID, "--web-ui", htmlPath, "--json")
	if code != exitOK {
		t.Fatalf("approve --web-ui exit %d: %s %s", code, stdout, stderr)
	}
	htmlRaw, err := os.ReadFile(htmlPath)
	if err != nil {
		t.Fatalf("web ui missing: %v", err)
	}
	html := string(htmlRaw)
	for _, want := range []string{"RAIL-APPROVE-V1", "navigator.credentials.get", "crypto.subtle", "rail-approve-v1.", "ECDSA", "Ed25519"} {
		if !strings.Contains(html, want) {
			t.Fatalf("web ui missing %q", want)
		}
	}
	if strings.Contains(html, "<script src=") || strings.Contains(html, "http://") || strings.Contains(html, "https://") {
		t.Fatalf("web ui is not self-contained")
	}
}

func TestApproveResponseEd25519ValidTamperedExpiredReplay(t *testing.T) {
	ws, escrowID, hash, cfg := setupPendingEscrow(t)
	priv, _, kerr := loadOperatorApprovalKey(resolveOperatorApprovalKeyPath(""), false)
	if kerr != nil {
		t.Fatalf("operator key: %v", kerr)
	}
	now := time.Now().Unix()
	tamperedHash := hash
	tamperedHash[0] ^= 0xff
	badToken, terr := signApprovalTokenEd25519(priv, cfg.WorkspaceID, escrowID, tamperedHash, now, now+300, strings.Repeat("ab", 16))
	if terr != nil {
		t.Fatal(terr)
	}
	code, _, stderr := captureRun(t, "approve", "--workspace", ws, "--escrow-id", escrowID, "--response", badToken, "--no-exec", "--json")
	if code != exitVerify {
		t.Fatalf("tampered request_hash exit %d, want 2: %s", code, stderr)
	}
	expiredToken, terr := signApprovalTokenEd25519(priv, cfg.WorkspaceID, escrowID, hash, now-30, now-1, strings.Repeat("cd", 16))
	if terr != nil {
		t.Fatal(terr)
	}
	code, _, stderr = captureRun(t, "approve", "--workspace", ws, "--escrow-id", escrowID, "--response", expiredToken, "--no-exec", "--json")
	if code != exitVerify {
		t.Fatalf("expired challenge exit %d, want 2: %s", code, stderr)
	}
	// Pending escrow must still exist after rejected tokens.
	if _, err := os.Stat(filepath.Join(ws, ".rail", "pending", escrowID+".env")); err != nil {
		t.Fatalf("rejected token consumed pending escrow: %v", err)
	}
	goodToken, terr := signApprovalTokenEd25519(priv, cfg.WorkspaceID, escrowID, hash, now, now+300, strings.Repeat("ef", 16))
	if terr != nil {
		t.Fatal(terr)
	}
	code, stdout, stderr := captureRun(t, "approve", "--workspace", ws, "--escrow-id", escrowID, "--response", goodToken, "--no-exec", "--json")
	if code != exitOK || !strings.Contains(stdout, `"approved":true`) {
		t.Fatalf("valid ed25519 response exit %d: %s %s", code, stdout, stderr)
	}
	// Replay must fail closed with exit 2.
	code, _, stderr = captureRun(t, "approve", "--workspace", ws, "--escrow-id", escrowID, "--response", goodToken, "--no-exec", "--json")
	if code != exitVerify {
		t.Fatalf("replay exit %d, want 2: %s", code, stderr)
	}
}

func TestApproveResponseP256AndWebAuthnAssertion(t *testing.T) {
	ws, escrowID, hash, cfg := setupPendingEscrow(t)
	p256Priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubHex := "04" + hex.EncodeToString(p256Priv.PublicKey.X.FillBytes(make([]byte, 32))) +
		hex.EncodeToString(p256Priv.PublicKey.Y.FillBytes(make([]byte, 32)))
	cfg.WebAuthnP256Pubkey = pubHex
	if werr := saveWorkspaceConfig(filepath.Join(ws, "rail.workspace.json"), cfg); werr != nil {
		t.Fatalf("save config: %v", werr)
	}
	now := time.Now().Unix()
	token, terr := signApprovalTokenP256(p256Priv, cfg.WorkspaceID, escrowID, hash, now, now+300, strings.Repeat("11", 16))
	if terr != nil {
		t.Fatal(terr)
	}
	code, stdout, stderr := captureRun(t, "approve", "--workspace", ws, "--escrow-id", escrowID, "--response", token, "--no-exec", "--json")
	if code != exitOK || !strings.Contains(stdout, `"approved":true`) {
		t.Fatalf("p256 response exit %d: %s %s", code, stdout, stderr)
	}
	// WebAuthn assertion path on a fresh escrow.
	ws2, escrowID2, hash2, cfg2 := setupPendingEscrow(t)
	p256Priv2, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubHex2 := "04" + hex.EncodeToString(p256Priv2.PublicKey.X.FillBytes(make([]byte, 32))) +
		hex.EncodeToString(p256Priv2.PublicKey.Y.FillBytes(make([]byte, 32)))
	cfg2.WebAuthnP256Pubkey = pubHex2
	if werr := saveWorkspaceConfig(filepath.Join(ws2, "rail.workspace.json"), cfg2); werr != nil {
		t.Fatalf("save config: %v", werr)
	}
	iat := time.Now().Unix()
	canonical := approvalTokenSigningBytes(cfg2.WorkspaceID, escrowID2, hash2, iat)
	clientData := []byte(fmt.Sprintf(`{"type":"webauthn.get","challenge":"%s","origin":"file://"}`, base64.RawURLEncoding.EncodeToString(canonical)))
	authData := make([]byte, 37)
	authData[32] = 0x01 // user present
	ch := sha256.Sum256(clientData)
	signed := append(append([]byte(nil), authData...), ch[:]...)
	digest := sha256.Sum256(signed)
	sig, serr := ecdsa.SignASN1(rand.Reader, p256Priv2, digest[:])
	if serr != nil {
		t.Fatal(serr)
	}
	waToken, terr := encodeApprovalToken(approvalTokenPayload{
		V: 1, Alg: "webauthn-p256", WS: cfg2.WorkspaceID, Escrow: escrowID2,
		Hash: hex.EncodeToString(hash2[:]), Iat: iat, Exp: iat + 300, Chal: strings.Repeat("22", 16),
		AuthData:   base64.RawURLEncoding.EncodeToString(authData),
		ClientData: base64.RawURLEncoding.EncodeToString(clientData),
	}, sig)
	if terr != nil {
		t.Fatal(terr)
	}
	code, stdout, stderr = captureRun(t, "approve", "--workspace", ws2, "--escrow-id", escrowID2, "--response", waToken, "--no-exec", "--json")
	if code != exitOK || !strings.Contains(stdout, `"approved":true`) {
		t.Fatalf("webauthn response exit %d: %s %s", code, stdout, stderr)
	}
}
