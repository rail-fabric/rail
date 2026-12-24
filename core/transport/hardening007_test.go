// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

package transport

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"rail/core"
)

func TestSendRejectsControlPath(t *testing.T) {
	s, err := New(Config{})
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{
		"/ok\r\nX-Injected: 1",
		"/ok\nX-Injected: 1",
		"/ok\x00",
		"/ok\x7f",
		"/a/../b",
	} {
		if validRequestPath(path) {
			t.Fatalf("validRequestPath accepted %q", path)
		}
		_, serr := s.Send(core.UpstreamRequest{
			Method: core.EgressMethodGET, Host: "api.example.com", Port: 443, Path: path,
		})
		if serr == nil || serr.Code != core.ErrEgressRequestInvalid {
			t.Fatalf("Send accepted path %q: %v", path, serr)
		}
	}
	if !validRequestPath("/v1/items") {
		t.Fatal("valid path rejected")
	}
}

func TestDialHappyEyeballsFallback(t *testing.T) {
	attempted := make([]string, 0, 2)
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	s, err := New(Config{
		MaxIdempotency: 4,
		dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			attempted = append(attempted, address)
			if strings.HasPrefix(address, "1.1.1.1:") {
				return nil, errors.New("first address unreachable")
			}
			return client, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	addrs := []netip.Addr{netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("8.8.8.8")}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	conn, derr := s.dialPinnedAddrs(ctx, addrs, "443")
	if derr != nil {
		t.Fatalf("happy eyeballs failed: %v", derr)
	}
	if conn == nil {
		t.Fatal("no connection returned")
	}
	if len(attempted) == 0 || !strings.HasPrefix(attempted[len(attempted)-1], "8.8.8.8:") {
		t.Fatalf("fallback address not attempted: %v", attempted)
	}
}

func TestNoInFlightEviction(t *testing.T) {
	s, err := New(Config{MaxIdempotency: 1})
	if err != nil {
		t.Fatal(err)
	}
	keyInFlight := [16]byte{1}
	keyDone := [16]byte{2}
	inFlight := &idemEntry{done: make(chan struct{}), completed: false}
	done := &idemEntry{done: make(chan struct{}), completed: true}
	close(done.done)
	s.inflight[keyInFlight] = inFlight
	s.inflight[keyDone] = done
	s.order = [][16]byte{keyInFlight, keyDone}
	s.mu.Lock()
	s.evictCompletedLocked()
	s.mu.Unlock()
	if _, ok := s.inflight[keyInFlight]; !ok {
		t.Fatal("in-flight entry evicted")
	}
	if _, ok := s.inflight[keyDone]; ok {
		t.Fatal("completed entry not evicted")
	}
}
