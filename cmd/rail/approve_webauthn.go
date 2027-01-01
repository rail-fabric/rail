// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"net/url"
	"strconv"
	"strings"
	"time"

	"rail/core"
)

const (
	approvalChallengeVersion = 1
	approvalChallengeTTL     = 600
	approvalTokenPrefix      = "rail-approve-v1"
)

// ApprovalChallenge is the canonical rail://approve?v=1 challenge (SPEC-044).
type ApprovalChallenge struct {
	Version     int
	WorkspaceID string
	EscrowID    string
	RequestHash string
	ExpiresAt   int64
	Challenge   string
}

func (c *ApprovalChallenge) URI() string {
	return "rail://approve?v=" + strconv.Itoa(c.Version) +
		"&ws=" + url.QueryEscape(c.WorkspaceID) +
		"&escrow=" + url.QueryEscape(c.EscrowID) +
		"&hash=" + url.QueryEscape(c.RequestHash) +
		"&exp=" + strconv.FormatInt(c.ExpiresAt, 10) +
		"&chal=" + url.QueryEscape(c.Challenge)
}

func isHexLen(s string, n int) bool {
	if len(s) != n {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

func parseApprovalURI(raw string) (*ApprovalChallenge, *core.Error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u == nil || u.Scheme != "rail" || u.Host != "approve" || u.Path != "" {
		return nil, errOf(core.ErrInvalidArgument, "approval URI malformed")
	}
	if u.RawQuery == "" || len(u.RawQuery) > 1024 {
		return nil, errOf(core.ErrInvalidArgument, "approval URI query invalid")
	}
	// Reject duplicate query parameters.
	seen := map[string]bool{}
	for _, part := range strings.Split(u.RawQuery, "&") {
		eq := strings.IndexByte(part, '=')
		if eq <= 0 {
			return nil, errOf(core.ErrInvalidArgument, "approval URI parameter malformed")
		}
		k := part[:eq]
		if seen[k] {
			return nil, errOf(core.ErrInvalidArgument, "approval URI duplicate parameter")
		}
		seen[k] = true
	}
	q := u.Query()
	if q.Get("v") != "1" {
		return nil, errOf(core.ErrInvalidArgument, "approval URI version unsupported")
	}
	c := &ApprovalChallenge{
		Version:     1,
		WorkspaceID: strings.ToLower(q.Get("ws")),
		EscrowID:    strings.ToLower(q.Get("escrow")),
		RequestHash: strings.ToLower(q.Get("hash")),
		Challenge:   strings.ToLower(q.Get("chal")),
	}
	if !isHexLen(c.WorkspaceID, 32) || !isHexLen(c.EscrowID, 32) || !isHexLen(c.RequestHash, 64) {
		return nil, errOf(core.ErrInvalidArgument, "approval URI identifiers invalid")
	}
	if !isHexLen(c.Challenge, 32) {
		return nil, errOf(core.ErrInvalidArgument, "approval URI challenge invalid")
	}
	exp, perr := strconv.ParseInt(q.Get("exp"), 10, 64)
	if perr != nil || exp <= 0 {
		return nil, errOf(core.ErrInvalidArgument, "approval URI expiry invalid")
	}
	c.ExpiresAt = exp
	return c, nil
}

func newApprovalChallenge(workspaceID, escrowID string, requestHash [32]byte, now time.Time) (*ApprovalChallenge, *core.Error) {
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, errOf("IO_ERROR", "challenge nonce generation failed")
	}
	return &ApprovalChallenge{
		Version:     approvalChallengeVersion,
		WorkspaceID: strings.ToLower(strings.TrimSpace(workspaceID)),
		EscrowID:    strings.ToLower(strings.TrimSpace(escrowID)),
		RequestHash: hex.EncodeToString(requestHash[:]),
		ExpiresAt:   now.Unix() + approvalChallengeTTL,
		Challenge:   hex.EncodeToString(nonce[:]),
	}, nil
}

// approvalTokenPayload is the JSON payload inside
// rail-approve-v1.<base64url_payload>.<base64url_sig>.
type approvalTokenPayload struct {
	V          int    `json:"v"`
	Alg        string `json:"alg"`
	WS         string `json:"ws"`
	Escrow     string `json:"escrow"`
	Hash       string `json:"hash"`
	Iat        int64  `json:"iat"`
	Exp        int64  `json:"exp"`
	Chal       string `json:"chal,omitempty"`
	AuthData   string `json:"auth_data,omitempty"`
	ClientData string `json:"client_data,omitempty"`
}

func approvalTokenSigningBytes(ws, escrow string, hash [32]byte, iat int64) []byte {
	return core.OperatorApprovalSigningBytes(strings.TrimSpace(ws), strings.ToLower(strings.TrimSpace(escrow)), hash, uint64(iat))
}

func encodeApprovalToken(p approvalTokenPayload, sig []byte) (string, *core.Error) {
	raw, err := json.Marshal(&p)
	if err != nil || len(raw) > 4096 {
		return "", errOf(core.ErrApprovalInvalid, "approval token payload invalid")
	}
	return approvalTokenPrefix + "." + base64.RawURLEncoding.EncodeToString(raw) + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

// signApprovalTokenEd25519 builds an offline Ed25519 approval token.
func signApprovalTokenEd25519(priv ed25519.PrivateKey, ws, escrow string, hash [32]byte, iat, exp int64, chal string) (string, *core.Error) {
	if len(priv) != ed25519.PrivateKeySize {
		return "", errOf(core.ErrApprovalInvalid, "ed25519 signing key invalid")
	}
	sig := ed25519.Sign(priv, approvalTokenSigningBytes(ws, escrow, hash, iat))
	return encodeApprovalToken(approvalTokenPayload{
		V: 1, Alg: "ed25519", WS: strings.TrimSpace(ws), Escrow: strings.ToLower(strings.TrimSpace(escrow)),
		Hash: hex.EncodeToString(hash[:]), Iat: iat, Exp: exp, Chal: strings.ToLower(chal),
	}, sig)
}

// signApprovalTokenP256 builds an offline ECDSA P-256 approval token with a
// raw r||s (64-byte) WebCrypto-compatible signature.
func signApprovalTokenP256(priv *ecdsa.PrivateKey, ws, escrow string, hash [32]byte, iat, exp int64, chal string) (string, *core.Error) {
	if priv == nil || priv.Curve != elliptic.P256() {
		return "", errOf(core.ErrApprovalInvalid, "p256 signing key invalid")
	}
	digest := sha256.Sum256(approvalTokenSigningBytes(ws, escrow, hash, iat))
	r, s, err := ecdsa.Sign(rand.Reader, priv, digest[:])
	if err != nil {
		return "", errOf(core.ErrApprovalInvalid, "p256 signing failed")
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return encodeApprovalToken(approvalTokenPayload{
		V: 1, Alg: "p256", WS: strings.TrimSpace(ws), Escrow: strings.ToLower(strings.TrimSpace(escrow)),
		Hash: hex.EncodeToString(hash[:]), Iat: iat, Exp: exp, Chal: strings.ToLower(chal),
	}, sig)
}

func parseApprovalToken(token string) (*approvalTokenPayload, []byte, *core.Error) {
	token = strings.TrimSpace(token)
	if len(token) == 0 || len(token) > 8192 {
		return nil, nil, errOf(core.ErrApprovalInvalid, "approval token length invalid")
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 || parts[0] != approvalTokenPrefix {
		return nil, nil, errOf(core.ErrApprovalInvalid, "approval token format invalid")
	}
	payloadRaw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil || len(payloadRaw) == 0 || len(payloadRaw) > 4096 {
		return nil, nil, errOf(core.ErrApprovalInvalid, "approval token payload invalid")
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(sig) == 0 || len(sig) > 512 {
		return nil, nil, errOf(core.ErrApprovalInvalid, "approval token signature invalid")
	}
	var p approvalTokenPayload
	if jerr := json.Unmarshal(payloadRaw, &p); jerr != nil {
		return nil, nil, errOf(core.ErrApprovalInvalid, "approval token payload malformed")
	}
	if p.V != 1 {
		return nil, nil, errOf(core.ErrApprovalInvalid, "approval token version unsupported")
	}
	return &p, sig, nil
}

func workspaceP256PubkeyHex(cfg *workspaceConfig) string {
	if cfg == nil {
		return ""
	}
	if s := strings.TrimSpace(cfg.WebAuthnP256Pubkey); s != "" {
		return s
	}
	return strings.TrimSpace(cfg.ApprovalP256Pubkey)
}

// verifiedApproval carries the verified operator approval for the custodian.
type verifiedApproval struct {
	Alg         string
	OP          *core.OperatorApproval
	P256Pub     *ecdsa.PublicKey
	AuthData    []byte
	ClientData  []byte
	WebAuthnSig []byte
}

// verifyApprovalToken checks token binding, expiration, and signature against
// the workspace's pinned operator keys (SPEC-044).
func verifyApprovalToken(cfg *workspaceConfig, token, wantWorkspace, wantEscrow string, wantHash [32]byte, nowUnix int64) (*verifiedApproval, *core.Error) {
	p, sig, perr := parseApprovalToken(token)
	if perr != nil {
		return nil, perr
	}
	if p.WS != strings.TrimSpace(wantWorkspace) || !strings.EqualFold(p.WS, strings.TrimSpace(wantWorkspace)) {
		return nil, errOf(core.ErrApprovalInvalid, "approval token workspace mismatch")
	}
	if !strings.EqualFold(p.Escrow, strings.TrimSpace(wantEscrow)) {
		return nil, errOf(core.ErrApprovalInvalid, "approval token escrow mismatch")
	}
	wantHashHex := hex.EncodeToString(wantHash[:])
	if !strings.EqualFold(p.Hash, wantHashHex) {
		return nil, errOf(core.ErrApprovalInvalid, "approval token request hash mismatch")
	}
	if nowUnix <= 0 {
		nowUnix = time.Now().Unix()
	}
	if p.Exp <= 0 || p.Exp <= nowUnix {
		return nil, errOf(core.ErrApprovalExpired, "approval challenge expired")
	}
	if p.Iat <= 0 || p.Iat > nowUnix+60 {
		return nil, errOf(core.ErrApprovalInvalid, "approval token issued in the future")
	}
	op := &core.OperatorApproval{
		WorkspaceID:  strings.TrimSpace(wantWorkspace),
		EscrowID:     strings.ToLower(strings.TrimSpace(wantEscrow)),
		RequestHash:  wantHashHex,
		IssuedAtUnix: uint64(p.Iat),
	}
	canonical := approvalTokenSigningBytes(wantWorkspace, wantEscrow, wantHash, p.Iat)
	switch strings.ToLower(p.Alg) {
	case "ed25519":
		if strings.TrimSpace(cfg.OperatorApprovalPubkey) == "" {
			return nil, errOf(core.ErrApprovalInvalid, "workspace operator ed25519 public key not configured")
		}
		pub, kerr := parseOperatorApprovalPubkey(cfg.OperatorApprovalPubkey)
		if kerr != nil {
			return nil, kerr
		}
		if len(sig) != ed25519.SignatureSize || !ed25519.Verify(pub, canonical, sig) {
			return nil, errOf(core.ErrApprovalInvalid, "approval token signature invalid")
		}
		op.Signature = hex.EncodeToString(sig)
		return &verifiedApproval{Alg: "ed25519", OP: op}, nil
	case "p256":
		pubHex := workspaceP256PubkeyHex(cfg)
		if pubHex == "" {
			return nil, errOf(core.ErrApprovalInvalid, "workspace p256 approval public key not configured")
		}
		pub, kerr := core.ParseP256PublicKeyHex(pubHex)
		if kerr != nil {
			return nil, kerr
		}
		if !verifyP256Digest(pub, sha256Sum(canonical), sig) {
			return nil, errOf(core.ErrApprovalInvalid, "approval token signature invalid")
		}
		op.Signature = hex.EncodeToString(sig)
		return &verifiedApproval{Alg: "p256", OP: op, P256Pub: pub}, nil
	case "webauthn-p256":
		pubHex := workspaceP256PubkeyHex(cfg)
		if pubHex == "" {
			return nil, errOf(core.ErrApprovalInvalid, "workspace p256 webauthn public key not configured")
		}
		pub, kerr := core.ParseP256PublicKeyHex(pubHex)
		if kerr != nil {
			return nil, kerr
		}
		authData, aerr := base64.RawURLEncoding.DecodeString(p.AuthData)
		clientData, cerr := base64.RawURLEncoding.DecodeString(p.ClientData)
		if aerr != nil || cerr != nil || len(authData) < 37 || len(clientData) == 0 || len(clientData) > 2048 {
			return nil, errOf(core.ErrApprovalInvalid, "webauthn token data invalid")
		}
		var cd struct {
			Type      string `json:"type"`
			Challenge string `json:"challenge"`
		}
		if jerr := json.Unmarshal(clientData, &cd); jerr != nil || cd.Type != "webauthn.get" {
			return nil, errOf(core.ErrApprovalInvalid, "webauthn client data invalid")
		}
		if cd.Challenge != base64.RawURLEncoding.EncodeToString(canonical) {
			return nil, errOf(core.ErrApprovalInvalid, "webauthn challenge mismatch")
		}
		ch := sha256.Sum256(clientData)
		signed := append(append([]byte(nil), authData...), ch[:]...)
		digest := sha256.Sum256(signed)
		if !verifyP256Digest(pub, digest, sig) {
			return nil, errOf(core.ErrApprovalInvalid, "webauthn assertion signature invalid")
		}
		return &verifiedApproval{Alg: "webauthn-p256", OP: op, P256Pub: pub, AuthData: authData, ClientData: clientData, WebAuthnSig: sig}, nil
	default:
		return nil, errOf(core.ErrApprovalInvalid, "approval token algorithm unsupported")
	}
}

func sha256Sum(b []byte) [32]byte { return sha256.Sum256(b) }

func verifyP256Digest(pub *ecdsa.PublicKey, digest [32]byte, sig []byte) bool {
	if pub == nil || len(sig) == 0 {
		return false
	}
	if len(sig) == 64 {
		r := new(big.Int).SetBytes(sig[:32])
		s := new(big.Int).SetBytes(sig[32:])
		return ecdsa.Verify(pub, digest[:], r, s)
	}
	return ecdsa.VerifyASN1(pub, digest[:], sig)
}

// renderApprovalWebUI returns a 100% self-contained offline approval HTML file
// using WebCrypto Ed25519/P-256 and WebAuthn navigator.credentials.get.
func renderApprovalWebUI(cfg *workspaceConfig, ch *ApprovalChallenge, requestHash [32]byte, now time.Time) string {
	embedded := map[string]any{
		"v": 1, "ws": ch.WorkspaceID, "escrow": ch.EscrowID, "hash": ch.RequestHash,
		"exp": ch.ExpiresAt, "chal": ch.Challenge,
		"ed25519_pubkey": strings.TrimSpace(cfg.OperatorApprovalPubkey),
		"p256_pubkey":    workspaceP256PubkeyHex(cfg),
		"canonical_hex":  hex.EncodeToString(approvalTokenSigningBytes(ch.WorkspaceID, ch.EscrowID, requestHash, now.Unix())),
	}
	cfgJSON, _ := json.Marshal(embedded)
	safeJSON := strings.ReplaceAll(string(cfgJSON), "</", "<\\/")
	head := `<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Rail Offline Escrow Approval</title>
<style>
body{font-family:system-ui,sans-serif;max-width:760px;margin:2rem auto;padding:0 1rem;color:#111;background:#fff}
pre{background:#f4f4f4;padding:1rem;border-radius:6px;overflow:auto;white-space:pre-wrap;word-break:break-all}
button{padding:.6rem 1rem;margin:.3rem;border:1px solid #111;border-radius:6px;background:#111;color:#fff;cursor:pointer}
input,textarea{width:100%;box-sizing:border-box;padding:.5rem;margin:.3rem 0;font-family:monospace}
.token{min-height:6rem}
</style></head><body>
<h1>Rail Offline Escrow Approval</h1>
<p>This file is self-contained and works offline. It signs the canonical <code>RAIL-APPROVE-V1</code> challenge and outputs a <code>rail-approve-v1</code> token. No backend is contacted.</p>
<pre id="info"></pre>
<h2>1. Ed25519 (WebCrypto)</h2>
<p>Paste the operator Ed25519 private seed (hex, 32 bytes) or a PKCS#8 JWK, then sign.</p>
<input id="edSeed" placeholder="64-hex Ed25519 seed" autocomplete="off">
<button id="edSign">Sign with Ed25519</button>
<h2>2. ECDSA P-256 (WebCrypto)</h2>
<p>Paste a P-256 private JWK (d, x, y) matching the registered P-256 public key.</p>
<textarea id="p256Jwk" rows="3" placeholder="P-256 private JWK JSON: kty, crv, d, x, y"></textarea>
<button id="p256Sign">Sign with P-256</button>
<h2>3. WebAuthn / FIDO2 (navigator.credentials.get)</h2>
<button id="waSign">Sign with WebAuthn</button>
<h2>Signed approval token</h2>
<textarea id="token" class="token" readonly></textarea>
<button id="copy">Copy token</button>
<p id="status"></p>
<script type="application/json" id="rail-challenge-data">`
	tail := `</script>
<script>
const CFG = JSON.parse(document.getElementById('rail-challenge-data').textContent);
const info = document.getElementById('info');
info.textContent = JSON.stringify(CFG, null, 2);
const enc = new TextEncoder();
function hexToBytes(h){ if(h.length%2) throw new Error('odd hex'); const out=new Uint8Array(h.length/2); for(let i=0;i<out.length;i++) out[i]=parseInt(h.substr(i*2,2),16); return out; }
function bytesToHex(b){ return Array.from(b).map(x=>x.toString(16).padStart(2,'0')).join(''); }
function b64u(b){ let s=''; const a=new Uint8Array(b); for(let i=0;i<a.length;i++) s+=String.fromCharCode(a[i]); return btoa(s).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,''); }
function canonical(iat){ const ws=CFG.ws, esc=CFG.escrow, hash=hexToBytes(CFG.hash); const out=new Uint8Array(13+1+ws.length+1+esc.length+1+32+8); let o=0; const dom=enc.encode('RAIL-APPROVE-V1'); out.set(dom,o); o+=dom.length; out[o++]=0; out.set(enc.encode(ws),o); o+=ws.length; out[o++]=0; out.set(enc.encode(esc),o); o+=esc.length; out[o++]=0; out.set(hash,o); o+=32; const dv=new DataView(out.buffer); dv.setUint32(o, Math.floor(iat/0x100000000)); dv.setUint32(o+4, iat>>>0); return out; }
function makeToken(alg, sig, iat, extra){ const p=Object.assign({v:1,alg:alg,ws:CFG.ws,escrow:CFG.escrow,hash:CFG.hash,iat:iat,exp:CFG.exp,chal:CFG.chal}, extra||{}); const raw=JSON.stringify(p); const bytes=enc.encode(raw); let s=''; for(let i=0;i<bytes.length;i++) s+=String.fromCharCode(bytes[i]); const pb=btoa(s).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,''); return 'rail-approve-v1.'+pb+'.'+b64u(sig); }
function show(t){ document.getElementById('token').value=t; document.getElementById('status').textContent='Token ready. Paste it into: rail approve --response <token>'; }
function iatNow(){ return Math.floor(Date.now()/1000); }
document.getElementById('edSign').onclick = async () => {
  try {
    const seed = hexToBytes(document.getElementById('edSeed').value.trim());
    if(seed.length !== 32) throw new Error('Ed25519 seed must be 32 bytes');
    const prefix = hexToBytes('302e020100300506032b657004220420');
    const pkcs8 = new Uint8Array(prefix.length+seed.length); pkcs8.set(prefix); pkcs8.set(seed, prefix.length);
    const key = await crypto.subtle.importKey('pkcs8', pkcs8, {name:'Ed25519'}, false, ['sign']);
    const iat = iatNow(); const sig = new Uint8Array(await crypto.subtle.sign('Ed25519', key, canonical(iat)));
    show(makeToken('ed25519', sig, iat));
  } catch(e){ document.getElementById('status').textContent='Ed25519 error: '+e.message; }
};
document.getElementById('p256Sign').onclick = async () => {
  try {
    const jwk = JSON.parse(document.getElementById('p256Jwk').value);
    const key = await crypto.subtle.importKey('jwk', jwk, {name:'ECDSA', namedCurve:'P-256'}, false, ['sign']);
    const iat = iatNow(); const sig = new Uint8Array(await crypto.subtle.sign({name:'ECDSA', hash:'SHA-256'}, key, canonical(iat)));
    show(makeToken('p256', sig, iat));
  } catch(e){ document.getElementById('status').textContent='P-256 error: '+e.message; }
};
document.getElementById('waSign').onclick = async () => {
  try {
    if(!navigator.credentials || !window.PublicKeyCredential) throw new Error('WebAuthn unavailable in this browser context');
    const iat = iatNow(); const canon = canonical(iat); const chal = b64u(canon);
    const cred = await navigator.credentials.get({publicKey:{challenge:canon, rpId: location.hostname || 'localhost', allowCredentials: [], userVerification:'preferred', timeout:60000}});
    if(!cred) throw new Error('no credential');
    const authData = new Uint8Array(cred.response.authenticatorData);
    const clientData = new Uint8Array(cred.response.clientDataJSON);
    const sig = new Uint8Array(cred.response.signature);
    show(makeToken('webauthn-p256', sig, iat, {auth_data:b64u(authData), client_data:b64u(clientData)}));
  } catch(e){ document.getElementById('status').textContent='WebAuthn error: '+e.message; }
};
document.getElementById('copy').onclick = async () => { try { await navigator.clipboard.writeText(document.getElementById('token').value); document.getElementById('status').textContent='Copied.'; } catch(e){} };
</script>
</body></html>
`
	var out strings.Builder
	out.Grow(len(head) + len(safeJSON) + len(tail))
	out.WriteString(head)
	out.WriteString(safeJSON)
	out.WriteString(tail)
	return out.String()
}

// writeApprovalWebUI renders and writes the offline approval HTML for a
// pending escrow, returning the written path and challenge URI.
func writeApprovalWebUI(outPath string, cfg *workspaceConfig, ch *ApprovalChallenge, requestHash [32]byte, now time.Time) *core.Error {
	if strings.TrimSpace(outPath) == "" {
		return errOf(core.ErrInvalidArgument, "missing --web-ui output path")
	}
	html := renderApprovalWebUI(cfg, ch, requestHash, now)
	if err := writeFileAtomic(outPath, []byte(html), 0o644); err != nil {
		return errOf("IO_ERROR", "cannot write approval web UI")
	}
	return nil
}

// approvalChallengeQR renders terminal and SVG QR for a challenge URI.
func approvalChallengeQR(uri string) (terminal string, svg string, err *core.Error) {
	qr, qerr := EncodeQRString(uri, qrECCLevelL)
	if qerr != nil {
		return "", "", errOf(core.ErrInvalidArgument, "approval URI too large for QR")
	}
	return qr.RenderTerminal(), qr.RenderSVG(), nil
}

func formatChallengeBlock(ch *ApprovalChallenge) string {
	return fmt.Sprintf("approve_uri: %s\nexpires_at: %d\n", ch.URI(), ch.ExpiresAt)
}
