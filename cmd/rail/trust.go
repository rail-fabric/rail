// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"flag"
	"fmt"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

func runTrust(args []string) int {
	if len(args) == 0 || args[0] != "install" {
		fmt.Fprintln(os.Stderr, "USAGE: trust install [--workspace D] [--dry-run] [--json]")
		return exitUsage
	}
	fs := flag.NewFlagSet("trust install", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	workspace := fs.String("workspace", ".", "workspace directory")
	dryRun := fs.Bool("dry-run", false, "print trust-store commands without executing")
	jsonOut := fs.Bool("json", false, "emit JSON")
	if ok, code := parse(fs, args[1:]); !ok {
		return code
	}
	if ok, code := rejectPositionalArgs(fs); !ok {
		return code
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
	caDir := filepath.Join(absWS, ".rail", "ca")
	caFile := filepath.Join(caDir, "rail-root-ca.pem")
	keyFile := filepath.Join(caDir, "rail-root-ca.key")
	created := false
	if _, err := os.Stat(caFile); err != nil {
		if gerr := generateLocalRootCA(absWS, caDir, caFile, keyFile); gerr != nil {
			fmt.Fprintln(os.Stderr, "IO_ERROR: cannot generate local root CA")
			return exitUsage
		}
		created = true
	}
	home, _ := os.UserHomeDir()
	cmds := [][]string{}
	switch runtime.GOOS {
	case "darwin":
		cmds = append(cmds, []string{"security", "add-trusted-cert", "-d", "-r", "trustRoot", "-k", filepath.Join(home, "Library", "Keychains", "login.keychain-db"), caFile})
	case "windows":
		cmds = append(cmds, []string{"certutil", "-user", "-addstore", "Root", caFile})
	default:
		dest := filepath.Join(home, ".local", "share", "ca-certificates", "rail-root-ca.crt")
		cmds = append(cmds, []string{"mkdir", "-p", filepath.Dir(dest)})
		cmds = append(cmds, []string{"cp", caFile, dest})
		cmds = append(cmds, []string{"update-ca-certificates"})
	}
	executed := false
	if !*dryRun {
		for _, c := range cmds {
			if err := exec.Command(c[0], c[1:]...).Run(); err != nil {
				fmt.Fprintln(os.Stderr, "TRUST_INSTALL_FAILED: "+sanitizeTerminal(strings.Join(c, " ")))
				return exitUsage
			}
		}
		executed = true
	}
	if *jsonOut {
		emitJSON(map[string]any{
			"installed": executed, "dry_run": *dryRun, "os": runtime.GOOS, "ca_file": filepath.ToSlash(caFile),
			"key_file": filepath.ToSlash(keyFile), "created": created, "commands": cmds,
		})
		return exitOK
	}
	fmt.Printf("rail local root CA: %s (created=%v)\n", sanitizeTerminal(caFile), created)
	if *dryRun {
		fmt.Println("dry-run: trust store commands not executed:")
		for _, c := range cmds {
			fmt.Println("  " + sanitizeTerminal(strings.Join(c, " ")))
		}
		return exitOK
	}
	fmt.Println("installed local root CA into user trust store")
	return exitOK
}

func generateLocalRootCA(absWS, caDir, caFile, keyFile string) error {
	if err := os.MkdirAll(caDir, 0o700); err != nil {
		return err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return err
	}
	wsTag := hex.EncodeToString(serial.Bytes()[:min(8, len(serial.Bytes()))])
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "Rail Local Root CA " + wsTag, Organization: []string{"Rail Local Workspace"}},
		NotBefore:             time.Now().Add(-5 * time.Minute),
		NotAfter:              time.Now().AddDate(10, 0, 0),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		MaxPathLenZero:        true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return err
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return err
	}
	if err := writeFileAtomic(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		return err
	}
	if err := writeFileAtomic(keyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		return err
	}
	return nil
}

var _ = json.Marshal
