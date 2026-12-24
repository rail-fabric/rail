// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

package transport

import (
	"net"
	"net/netip"
	"strings"
	"testing"

	"rail/core"
)

func FuzzValidateHost(f *testing.F) {
	for _, seed := range []string{
		"", "api.example.test", "127.0.0.1", "[::1]", "metadata.google.internal",
		"localhost", "a..b", "-a.example", "a-.example", strings.Repeat("a", 300),
		"a.b.c", "169.254.169.254", "xn--bcher-kva.example", "a_b.example",
		"A.example", "example.123", "a.b.", ".a.b", "sub.localhost",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, host string) {
		err := ValidateHost(host)
		if err != nil {
			if err.Code != core.ErrEgressRequestInvalid && err.Code != core.ErrEgressHostDenied {
				t.Fatalf("unexpected code %q for %q", err.Code, host)
			}
			return
		}
		if len(host) == 0 || len(host) > core.EgressMaxHostLen {
			t.Fatalf("accepted bad length %q", host)
		}
		if strings.ContainsAny(host, ":[]") {
			t.Fatalf("accepted IP literal %q", host)
		}
		for i := 0; i < len(host); i++ {
			c := host[i]
			if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '-') {
				t.Fatalf("accepted invalid byte %q in %q", c, host)
			}
		}
		if host == "localhost" || strings.HasSuffix(host, ".localhost") {
			t.Fatalf("accepted localhost %q", host)
		}
		if ip, perr := netip.ParseAddr(host); perr == nil {
			t.Fatalf("accepted IP literal %q (%v)", host, ip)
		}
	})
}

func FuzzPinnedControl(f *testing.F) {
	pinned := netip.MustParseAddr("93.184.216.34")
	control := pinnedControl(pinned)
	for _, seed := range []string{
		"93.184.216.34:443", "127.0.0.1:443", "[::1]:443", "93.184.216.35:443",
		"[2606:4700:4700::1111]:443", "not-an-address", "", ":443", "93.184.216.34",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, address string) {
		err := control("tcp", address, nil)
		host, _, splitErr := net.SplitHostPort(address)
		wantOK := false
		if splitErr == nil {
			if ip, perr := netip.ParseAddr(host); perr == nil && ip.Unmap() == pinned {
				wantOK = true
			}
		}
		if wantOK && err != nil {
			t.Fatalf("pinned destination %q rejected: %v", address, err)
		}
		if !wantOK && err == nil {
			t.Fatalf("unpinned destination %q accepted", address)
		}
	})
}
