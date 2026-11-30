// Copyright 2026 Matteo Redaelli
// SPDX-License-Identifier: GPL-3.0-or-later

package jarm

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"
)

// The raw answers and the hash come from running the reference implementation (jarm.py 1.0, with -v)
// against a server of the project's author, on 2026-11-30. The port must give the same hash.
const (
	refRaw  = "cca9|0303|h2|0023-ff01-0017-0010-000b-0000,cca9|0303|h2|0023-ff01-0017-0010-000b-0000,cca9|0303|h2|0023-ff01-0017-0010-000b-0000,|||,|||,|||,1303|0303||002b-0033,1303|0303||002b-0033,|||,1303|0303||002b-0033"
	refHash = "40d40d40d00000000043d43d00043d6aff5ab0f4fc31897186312c9e639319"
)

func TestHashMatchesTheReference(t *testing.T) {
	if got := hash(refRaw); got != refHash {
		t.Errorf("hash %s, want %s", got, refHash)
	}
	if got := hash(strings.TrimSuffix(strings.Repeat("|||,", 10), ",")); got != Silent || len(got) != 62 {
		t.Errorf("silence: %s", got)
	}
}

func TestReorderings(t *testing.T) {
	l := []int{1, 2, 3, 4, 5}
	cases := map[string][]int{
		"REVERSE":     {5, 4, 3, 2, 1},
		"BOTTOM_HALF": {4, 5},
		"TOP_HALF":    {3, 2, 1},
		"MIDDLE_OUT":  {3, 4, 2, 5, 1},
	}
	for req, want := range cases {
		if got := mung(l, req); !equal(got, want) {
			t.Errorf("%s of 5: %v, want %v", req, got, want)
		}
	}
	even := []int{1, 2, 3, 4}
	if got := mung(even, "MIDDLE_OUT"); !equal(got, []int{3, 2, 4, 1}) {
		t.Errorf("middle-out of 4: %v", got)
	}
	if got := mung(even, "TOP_HALF"); !equal(got, []int{2, 1}) {
		t.Errorf("top half of 4: %v", got)
	}
}

func equal(a, b []int) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestFuzzyBytes(t *testing.T) {
	if cipherByte("") != "00" || cipherByte("0004") != "01" || cipherByte("c02f") != "29" || cipherByte("1305") != "45" {
		t.Errorf("%s %s %s %s", cipherByte(""), cipherByte("0004"), cipherByte("c02f"), cipherByte("1305"))
	}
	if cipherByte("ffff") != "46" { // not in the list: one past the last
		t.Errorf("unknown cipher: %s", cipherByte("ffff"))
	}
	if versionByte("0303") != "d" || versionByte("0304") != "e" || versionByte("") != "0" {
		t.Errorf("versions")
	}
}

func TestPacketsAreClientHellos(t *testing.T) {
	for i, p := range queue {
		b, err := buildPacket("example.org", p)
		if err != nil {
			t.Fatal(err)
		}
		if b[0] != 0x16 || b[5] != 0x01 {
			t.Errorf("probe %d: not a handshake ClientHello: % x", i, b[:6])
		}
		if recLen := int(b[3])<<8 | int(b[4]); recLen != len(b)-5 {
			t.Errorf("probe %d: record length %d, packet %d", i, recLen, len(b))
		}
		if hsLen := int(b[6])<<16 | int(b[7])<<8 | int(b[8]); hsLen != len(b)-9 {
			t.Errorf("probe %d: handshake length %d, packet %d", i, hsLen, len(b))
		}
	}
}

func TestFingerprintOfATLSServer(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "localhost"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { _ = c.(*tls.Conn).Handshake(); _ = c.Close() }()
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	var d net.Dialer
	a, err := Fingerprint(context.Background(), d.DialContext, "127.0.0.1", port, Options{})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := Fingerprint(context.Background(), d.DialContext, "127.0.0.1", port, Options{})
	if len(a.Hash) != 62 || a.Hash == Silent || strings.Count(a.Raw, ",") != 9 {
		t.Errorf("%+v", a)
	}
	if a.Hash != b.Hash {
		t.Errorf("random bytes and GREASE must not change the hash: %s %s", a.Hash, b.Hash)
	}
}

func TestSilentServers(t *testing.T) {
	var d net.Dialer
	// Nothing listens: every connection is refused.
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	r, err := Fingerprint(context.Background(), d.DialContext, "127.0.0.1", port, Options{Timeout: time.Second})
	if err != nil || r.Hash != Silent {
		t.Errorf("refused: %+v %v", r, err)
	}
	// A server that accepts and says nothing: a timeout makes the whole answer empty.
	ln, _ = net.Listen("tcp", "127.0.0.1:0")
	defer func() { _ = ln.Close() }()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { time.Sleep(2 * time.Second); _ = c.Close() }()
		}
	}()
	r, err = Fingerprint(context.Background(), d.DialContext, "127.0.0.1", ln.Addr().(*net.TCPAddr).Port, Options{Timeout: 200 * time.Millisecond})
	if err != nil || r.Hash != Silent {
		t.Errorf("mute: %+v %v", r, err)
	}
	if _, err := Fingerprint(context.Background(), d.DialContext, "", 443, Options{}); err == nil {
		t.Error("empty host")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Fingerprint(ctx, d.DialContext, "127.0.0.1", 1, Options{}); err == nil {
		t.Error("cancelled")
	}
}
