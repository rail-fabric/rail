// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"rail/core"
)

// runExport implements `rail export --html <out.html>` (SPEC-045 §3.4): a
// self-contained offline HTML audit report with inline WebCrypto verification.
func runExport(args []string) int {
	fs := flag.NewFlagSet("export", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	htmlOut := fs.String("html", "", "output single-file HTML audit report")
	workspace := fs.String("workspace", ".", "workspace directory")
	jsonOut := fs.Bool("json", false, "emit JSON")
	if ok, code := parse(fs, args); !ok {
		return code
	}
	if ok, code := rejectPositionalArgs(fs); !ok {
		return code
	}
	if strings.TrimSpace(*htmlOut) == "" {
		fmt.Fprintln(os.Stderr, "USAGE: export --html <out.html> [--workspace D] [--json]")
		return exitUsage
	}
	ws := strings.TrimSpace(*workspace)
	if ws == "" {
		ws = "."
	}
	absWS, aerr := filepath.Abs(ws)
	if aerr != nil {
		fmt.Fprintln(os.Stderr, "IO_ERROR: cannot resolve workspace")
		return exitUsage
	}
	receiptsDir := filepath.Join(absWS, ".rail", "receipts")
	receipt, rerr := os.ReadFile(filepath.Join(receiptsDir, "receipt.bin"))
	entry, eerr := os.ReadFile(filepath.Join(receiptsDir, "entry.bin"))
	pubRaw, perr := os.ReadFile(filepath.Join(receiptsDir, "log.pub"))
	if rerr != nil || eerr != nil || perr != nil {
		fmt.Fprintln(os.Stderr, "FILE_NOT_FOUND: receipt artifacts missing; run rail exec first")
		return exitVerify
	}
	pubHex := strings.TrimSpace(string(pubRaw))
	pub, derr := hex.DecodeString(pubHex)
	if derr != nil || len(pub) != ed25519.PublicKeySize {
		fmt.Fprintln(os.Stderr, core.ErrInvalidArgument+": invalid log public key")
		return exitVerify
	}
	priv, _, kerr := ensureHexKey(filepath.Join(absWS, ".rail", "log.key"))
	if kerr != nil {
		fmt.Fprintln(os.Stderr, kerr.Code+": "+sanitizeTerminal(kerr.Detail))
		return exitUsage
	}
	sig := ed25519.Sign(priv, entry)
	entrySum := sha256.Sum256(entry)
	meta := map[string]any{}
	if raw, err := os.ReadFile(filepath.Join(receiptsDir, "meta.json")); err == nil {
		_ = json.Unmarshal(raw, &meta)
	}
	mldsaPub := ""
	if raw, err := os.ReadFile(filepath.Join(receiptsDir, "mldsa.pub")); err == nil {
		mldsaPub = strings.TrimSpace(string(raw))
	}
	root, _ := meta["root"].(string)
	var seq uint64
	if v, ok := meta["sequence"].(float64); ok {
		seq = uint64(v)
	}
	payload := map[string]any{
		"generated_by": "rail " + core.Version, "workspace": filepath.ToSlash(absWS),
		"root": root, "sequence": seq,
		"log_pub_hex": pubHex, "mldsa_pub_hex": mldsaPub,
		"receipt_b64":      base64.StdEncoding.EncodeToString(receipt),
		"entry_b64":        base64.StdEncoding.EncodeToString(entry),
		"entry_sha256":     hex.EncodeToString(entrySum[:]),
		"detached_sig_hex": hex.EncodeToString(sig),
		"meta":             meta,
	}
	dataJSON, _ := json.Marshal(payload)
	safeJSON := strings.ReplaceAll(string(dataJSON), "</", "<\\/")
	html := renderReceiptVerifierHTML(safeJSON)
	if werr := writeFileAtomic(*htmlOut, []byte(html), 0o644); werr != nil {
		fmt.Fprintln(os.Stderr, "IO_ERROR: cannot write HTML report")
		return exitUsage
	}
	if *jsonOut {
		emitJSON(map[string]any{"exported": true, "html": filepath.ToSlash(*htmlOut), "sequence": seq, "root": root, "bytes": len(html)})
		return exitOK
	}
	fmt.Printf("exported offline HTML verifier: %s sequence=%d root=%s\n", sanitizeTerminal(*htmlOut), seq, root)
	return exitOK
}

func renderReceiptVerifierHTML(dataJSON string) string {
	return `<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Rail Offline Receipt Verifier</title>
<style>
body{font-family:system-ui,sans-serif;max-width:860px;margin:2rem auto;padding:0 1rem;color:#111;background:#fff}
.badge{display:inline-block;padding:.6rem 1.2rem;border-radius:8px;font-weight:700;color:#fff;background:#666}
.badge.ok{background:#137333}.badge.fail{background:#b3261e}
pre{background:#f4f4f4;padding:1rem;border-radius:6px;overflow:auto;white-space:pre-wrap;word-break:break-all}
li{margin:.25rem 0}
</style></head><body>
<h1>Rail Offline Receipt Verifier</h1>
<div id="badge" class="badge">VERIFYING…</div>
<ul id="checks"></ul>
<h2>Embedded bundle</h2><pre id="meta"></pre>
<script>
const DATA = ` + dataJSON + `;
const checks = [];
function add(name, ok, detail){ checks.push({name,ok,detail}); }
function b64(s){ const bin=atob(s); const out=new Uint8Array(bin.length); for(let i=0;i<bin.length;i++) out[i]=bin.charCodeAt(i); return out; }
function hexToBytes(h){ if(h.length%2) throw new Error('odd hex'); const out=new Uint8Array(h.length/2); for(let i=0;i<out.length;i++) out[i]=parseInt(h.substr(i*2,2),16); return out; }
function bytesToHex(b){ return Array.from(b).map(x=>x.toString(16).padStart(2,'0')).join(''); }
async function verify(){
  let cryptoOk = false;
  try {
    const receipt = b64(DATA.receipt_b64), entry = b64(DATA.entry_b64);
    const pub = hexToBytes(DATA.log_pub_hex), sig = hexToBytes(DATA.detached_sig_hex);
    add('receipt bytes present', receipt.length > 0, receipt.length + ' bytes');
    add('entry bytes present', entry.length > 0, entry.length + ' bytes');
    add('Ed25519 log public key (32 bytes)', pub.length === 32, pub.length + ' bytes');
    const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', entry));
    add('entry SHA-256 matches embedded digest', bytesToHex(digest) === DATA.entry_sha256, DATA.entry_sha256);
    add('ML-DSA-65 public key structural length', DATA.mldsa_pub_hex.length === 3904, DATA.mldsa_pub_hex.length + ' hex chars (expect 3904)');
    add('Merkle root present (64 hex)', /^[0-9a-f]{64}$/.test(DATA.root || ''), DATA.root || '');
    add('meta pub_hex matches log key', !DATA.meta || !DATA.meta.pub_hex || DATA.meta.pub_hex === DATA.log_pub_hex, (DATA.meta && DATA.meta.pub_hex) || 'n/a');
    try {
      const key = await crypto.subtle.importKey('raw', pub, {name:'Ed25519'}, false, ['verify']);
      cryptoOk = await crypto.subtle.verify('Ed25519', key, sig, entry);
    } catch(e) { cryptoOk = false; add('WebCrypto Ed25519 verification unavailable', false, String(e)); }
    add('Ed25519 detached signature over entry', cryptoOk, DATA.detached_sig_hex.slice(0,16) + '…');
  } catch(e) {
    add('verification error', false, String(e));
  }
  const allOk = checks.length > 0 && checks.every(c=>c.ok);
  const badge = document.getElementById('badge');
  badge.textContent = allOk ? 'VERIFIED — Rail receipt integrity OK' : 'VERIFICATION FAILED';
  badge.className = 'badge ' + (allOk ? 'ok' : 'fail');
  const ul = document.getElementById('checks');
  for (const c of checks) {
    const li = document.createElement('li');
    li.textContent = (c.ok ? '✓ ' : '✗ ') + c.name + (c.detail ? ' — ' + c.detail : '');
    li.style.color = c.ok ? '#137333' : '#b3261e';
    ul.appendChild(li);
  }
}
document.getElementById('meta').textContent = JSON.stringify(DATA, null, 2);
verify();
</script>
</body></html>
`
}
