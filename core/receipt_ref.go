// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

package core

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"
)

// FormatReceiptRef formats a compact Rail-Receipt-Ref header value:
// <receipt_id_hex>; sha-256=:<base64(sha256(receipt))>:
func FormatReceiptRef(receipt []byte) string {
	id := ClearingReceiptID(receipt)
	sum := sha256.Sum256(receipt)
	return hex.EncodeToString(id[:]) + "; " + ContentDigestHeader(sum)
}

// ParseReceiptRef strictly parses a Rail-Receipt-Ref header value.
func ParseReceiptRef(v string) ([32]byte, [32]byte, *Error) {
	var id, digest [32]byte
	v = strings.TrimSpace(v)
	if len(v) == 0 || len(v) > ReceiptRefMaxLen {
		return id, digest, errCode(ErrReceiptRefInvalid, "receipt-ref length")
	}
	parts := strings.Split(v, "; ")
	if len(parts) != 2 {
		return id, digest, errCode(ErrReceiptRefInvalid, "receipt-ref format")
	}
	if len(parts[0]) != 64 {
		return id, digest, errCode(ErrReceiptRefInvalid, "receipt-ref id length")
	}
	rawID, derr := hex.DecodeString(parts[0])
	if derr != nil || len(rawID) != 32 {
		return id, digest, errCode(ErrReceiptRefInvalid, "receipt-ref id hex")
	}
	for i := 0; i < len(parts[0]); i++ {
		c := parts[0][i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return id, digest, errCode(ErrReceiptRefInvalid, "receipt-ref id lowercase hex")
		}
	}
	copy(id[:], rawID)
	d, cerr := ParseContentDigestHeader(parts[1])
	if cerr != nil {
		return id, digest, errCode(ErrReceiptRefInvalid, "receipt-ref digest")
	}
	return id, d, nil
}

// ReceiptRefURL joins a validated origin with the receipt id path.
func ReceiptRefURL(origin string, id [32]byte) (string, *Error) {
	u, err := url.Parse(strings.TrimSpace(origin))
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", errCode(ErrReceiptOriginDenied, "receipt origin must be https without userinfo or query")
	}
	if u.Path != "" && u.Path != "/" {
		return "", errCode(ErrReceiptOriginDenied, "receipt origin must not include a path")
	}
	host := strings.ToLower(u.Hostname())
	if host == "localhost" || strings.HasSuffix(host, ".localhost") ||
		host == "metadata.google.internal" || strings.HasSuffix(host, ".metadata.google.internal") {
		return "", errCode(ErrReceiptOriginDenied, "receipt origin host denied")
	}
	return "https://" + u.Host + ReceiptRefPathPrefix + hex.EncodeToString(id[:]), nil
}

func receiptRefIPAllowed(ip netip.Addr) bool {
	if !ip.IsValid() || ip.Zone() != "" {
		return false
	}
	ip = ip.Unmap()
	if !ip.IsValid() || !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() ||
		ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() ||
		ip.IsUnspecified() || ip.IsInterfaceLocalMulticast() {
		return false
	}
	denied := []string{
		"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
		"169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24",
		"192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24",
		"203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
		"::/128", "::1/128", "::ffff:0:0/96", "64:ff9b::/96", "64:ff9b:1::/48",
		"100::/64", "2001::/32", "2001:db8::/32", "2002::/16", "fc00::/7",
		"fe80::/10", "ff00::/8",
	}
	for _, p := range denied {
		prefix := netip.MustParsePrefix(p)
		if prefix.Contains(ip) {
			return false
		}
	}
	return true
}

// ResolveReceiptRef fetches a full clearing receipt from an explicitly
// allowlisted HTTPS origin using DNS pinning, private-IP denial, no redirects,
// a strict byte cap, and mandatory SHA-256 and receipt-id binding.
func ResolveReceiptRef(refHeader string, allowedOrigins []string, roots *x509.CertPool, maxBytes int) ([]byte, *Error) {
	id, wantDigest, perr := ParseReceiptRef(refHeader)
	if perr != nil {
		return nil, perr
	}
	if len(allowedOrigins) == 0 {
		return nil, errCode(ErrReceiptOriginDenied, "no allowed receipt origins configured")
	}
	if maxBytes <= 0 || maxBytes > ClearingReceiptMaxBytes {
		maxBytes = ClearingReceiptMaxBytes
	}
	var lastErr *Error
	for _, origin := range allowedOrigins {
		target, uerr := ReceiptRefURL(origin, id)
		if uerr != nil {
			lastErr = uerr
			continue
		}
		body, ferr := fetchReceiptRef(target, roots, maxBytes)
		if ferr != nil {
			lastErr = ferr
			continue
		}
		sum := sha256.Sum256(body)
		if sum != wantDigest {
			return nil, errCode(ErrReceiptDigestMismatch, "receipt-ref sha-256 mismatch")
		}
		if ClearingReceiptID(body) != id {
			return nil, errCode(ErrReceiptRefInvalid, "receipt-ref id mismatch")
		}
		return body, nil
	}
	if lastErr != nil {
		return nil, lastErr
	}
	return nil, errCode(ErrReceiptOriginDenied, "receipt origin denied")
}

var receiptRefLookup = func(ctx context.Context, host string) ([]netip.Addr, error) {
	return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
}

var receiptRefDial = func(ctx context.Context, network, addr string, timeout time.Duration) (net.Conn, error) {
	return (&net.Dialer{Timeout: timeout}).DialContext(ctx, network, addr)
}

func fetchReceiptRef(target string, roots *x509.CertPool, maxBytes int) ([]byte, *Error) {
	u, err := url.Parse(target)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return nil, errCode(ErrReceiptOriginDenied, "receipt target invalid")
	}
	host := u.Hostname()
	port := u.Port()
	if port == "" {
		port = "443"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	addrs, derr := receiptRefLookup(ctx, host)
	if derr != nil || len(addrs) == 0 || len(addrs) > 16 {
		return nil, errCode(ErrReceiptOriginDenied, "receipt origin resolve failed")
	}
	for _, a := range addrs {
		if !receiptRefIPAllowed(a) {
			return nil, errCode(ErrReceiptOriginDenied, "receipt origin resolved to denied address")
		}
	}
	pinned := addrs[0].Unmap()
	tr := &http.Transport{
		DisableKeepAlives: true,
		TLSClientConfig: &tls.Config{
			MinVersion:             tls.VersionTLS12,
			RootCAs:                roots,
			ServerName:             host,
			SessionTicketsDisabled: true,
		},
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return receiptRefDial(ctx, network, net.JoinHostPort(pinned.String(), port), 2*time.Second)
		},
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{
		Transport: tr,
		Timeout:   3 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return errCode(ErrReceiptOriginDenied, "receipt origin redirect refused")
		},
	}
	req, rerr := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if rerr != nil {
		return nil, errCode(ErrReceiptRefInvalid, "receipt request invalid")
	}
	resp, derr2 := client.Do(req)
	if derr2 != nil {
		return nil, errCode(ErrReceiptOriginDenied, "receipt fetch failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, errCode(ErrReceiptRefInvalid, "receipt origin status")
	}
	body, berr := io.ReadAll(io.LimitReader(resp.Body, int64(maxBytes)+1))
	if berr != nil {
		return nil, errCode(ErrReceiptOriginDenied, "receipt body read failed")
	}
	if len(body) == 0 || len(body) > maxBytes {
		return nil, errCode(ErrReceiptRefInvalid, "receipt body size")
	}
	return body, nil
}

// Base64URLReceiptHeader is a small helper for tests and middleware.
func Base64URLReceiptHeader(receipt []byte) string {
	return base64.RawURLEncoding.EncodeToString(receipt)
}
