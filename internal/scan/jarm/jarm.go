// Copyright 2026 Matteo Redaelli
// SPDX-License-Identifier: GPL-3.0-or-later

// Package jarm computes the JARM fingerprint of a TLS server: ten TLS ClientHello messages that
// differ in version, cipher order, ALPN and extensions are sent, the ServerHello of each is
// read, and the answers are hashed. Two servers with the same TLS stack and configuration give
// the same hash; it identifies how a server is set up, not what it hosts.
//
// This is a port of the reference implementation (jarm.py, version 1.0, by John Althouse, Andrew
// Smart, RJ Nunaly and Mike Brady, converted to Python by Caleb Yu), which is
// Copyright (c) 2020, salesforce.com, inc., BSD 3-Clause. The hash must stay equal to the
// reference's, so the packets, the parsing of the answers (including its quirks) and the hash
// follow it closely. Only the ClientHello is sent: no HTTP, no data after the handshake begins.
package jarm

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// Dial opens a connection; the scanner passes its guarded dialer.
type Dial func(ctx context.Context, network, address string) (net.Conn, error)

// Result is the outcome of fingerprinting one server.
type Result struct {
	// Hash is the 62-character JARM hash; 62 zeros when the server did not answer any of the ten
	// ClientHellos with a ServerHello.
	Hash string
	// Raw is the text the hash is made from, the ten answers separated by commas
	// (cipher|version|alpn|extensions), as the reference tool prints with -v.
	Raw string
}

// Silent is the hash of a server that answers none of the probes.
var Silent = strings.Repeat("0", 62)

type probe struct {
	version, ciphers, order, grease, alpn, support, extOrder string
}

var queue = []probe{
	{"TLS_1.2", "ALL", "FORWARD", "NO_GREASE", "APLN", "1.2_SUPPORT", "REVERSE"},
	{"TLS_1.2", "ALL", "REVERSE", "NO_GREASE", "APLN", "1.2_SUPPORT", "FORWARD"},
	{"TLS_1.2", "ALL", "TOP_HALF", "NO_GREASE", "APLN", "NO_SUPPORT", "FORWARD"},
	{"TLS_1.2", "ALL", "BOTTOM_HALF", "NO_GREASE", "RARE_APLN", "NO_SUPPORT", "FORWARD"},
	{"TLS_1.2", "ALL", "MIDDLE_OUT", "GREASE", "RARE_APLN", "NO_SUPPORT", "REVERSE"},
	{"TLS_1.1", "ALL", "FORWARD", "NO_GREASE", "APLN", "NO_SUPPORT", "FORWARD"},
	{"TLS_1.3", "ALL", "FORWARD", "NO_GREASE", "APLN", "1.3_SUPPORT", "REVERSE"},
	{"TLS_1.3", "ALL", "REVERSE", "NO_GREASE", "APLN", "1.3_SUPPORT", "FORWARD"},
	{"TLS_1.3", "NO1.3", "FORWARD", "NO_GREASE", "APLN", "1.3_SUPPORT", "FORWARD"},
	{"TLS_1.3", "ALL", "MIDDLE_OUT", "GREASE", "APLN", "1.3_SUPPORT", "REVERSE"},
}

// Options bound a fingerprint.
type Options struct {
	// Timeout bounds each connection and each wait for an answer (default 7 s; the reference
	// tool waits 20 s). A server that times out gives the hash of silence.
	Timeout time.Duration
	// Pause is the wait between two probes.
	Pause time.Duration
	// Address, when set, is where to connect (an IP and port) while the probes still carry the
	// host name: all ten probes then reach the same machine.
	Address string
}

// Fingerprint sends the ten probes to host:port and returns the hash. host is also the server
// name the probes carry. It returns an error only for a cancelled context or a host that
// cannot be put in a ClientHello; a server that does not answer gives Silent.
func Fingerprint(ctx context.Context, dial Dial, host string, port int, opt Options) (Result, error) {
	if opt.Timeout <= 0 {
		opt.Timeout = 7 * time.Second
	}
	if host == "" || len(host) > 253 {
		return Result{}, errors.New("jarm: bad host name")
	}
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	if opt.Address != "" {
		addr = opt.Address
	}
	var parts []string
	for i, p := range queue {
		if err := ctx.Err(); err != nil {
			return Result{}, err
		}
		if i > 0 && opt.Pause > 0 {
			select {
			case <-time.After(opt.Pause):
			case <-ctx.Done():
				return Result{}, ctx.Err()
			}
		}
		pkt, err := buildPacket(host, p)
		if err != nil {
			return Result{}, err
		}
		data, timedOut := send(ctx, dial, addr, pkt, opt.Timeout)
		if timedOut {
			// As in the reference tool: a timeout makes the whole answer empty.
			parts = []string{"|||", "|||", "|||", "|||", "|||", "|||", "|||", "|||", "|||", "|||"}
			break
		}
		parts = append(parts, readPacket(data))
	}
	raw := strings.Join(parts, ",")
	return Result{Hash: hash(raw), Raw: raw}, nil
}

// send writes the packet and reads one answer. data is nil when the connection failed; timedOut
// is true when the server did not answer in time.
func send(ctx context.Context, dial Dial, addr string, pkt []byte, timeout time.Duration) (data []byte, timedOut bool) {
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	conn, err := dial(cctx, "tcp", addr)
	if err != nil {
		var ne net.Error
		return nil, errors.As(err, &ne) && ne.Timeout()
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if _, err := conn.Write(pkt); err != nil {
		return nil, false
	}
	buf := make([]byte, 1484)
	n, err := conn.Read(buf)
	if err != nil && n == 0 {
		var ne net.Error
		return nil, errors.As(err, &ne) && ne.Timeout()
	}
	return buf[:n], false
}

func greaseValue() []byte {
	var b [1]byte
	_, _ = rand.Read(b[:])
	v := b[0]&0xf0 | 0x0a
	return []byte{v, v}
}

func random(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return b
}

func u16(n int) []byte { return binary.BigEndian.AppendUint16(nil, uint16(n)) } //nolint:gosec // every length here is a few hundred bytes

func buildPacket(host string, p probe) ([]byte, error) {
	var recordVersion, helloVersion []byte
	switch p.version {
	case "TLS_1.3":
		recordVersion, helloVersion = []byte{3, 1}, []byte{3, 3}
	case "TLS_1.1":
		recordVersion, helloVersion = []byte{3, 2}, []byte{3, 2}
	case "TLS_1.2":
		recordVersion, helloVersion = []byte{3, 3}, []byte{3, 3}
	default:
		return nil, fmt.Errorf("jarm: version %s", p.version)
	}
	hello := append([]byte(nil), helloVersion...)
	hello = append(hello, random(32)...)
	sid := random(32)
	hello = append(hello, byte(len(sid))) //nolint:gosec // 32
	hello = append(hello, sid...)
	ciphers := cipherBytes(p)
	hello = append(hello, u16(len(ciphers))...)
	hello = append(hello, ciphers...)
	hello = append(hello, 0x01, 0x00) // one compression method: null
	ext, err := extensions(host, p)
	if err != nil {
		return nil, err
	}
	hello = append(hello, ext...)
	hs := []byte{0x01, 0x00}
	hs = append(hs, u16(len(hello))...)
	hs = append(hs, hello...)
	out := []byte{0x16}
	out = append(out, recordVersion...)
	out = append(out, u16(len(hs))...)
	out = append(out, hs...)
	return out, nil
}

var allCiphers = [][]byte{{0x00, 0x16}, {0x00, 0x33}, {0x00, 0x67}, {0xc0, 0x9e}, {0xc0, 0xa2}, {0x00, 0x9e}, {0x00, 0x39}, {0x00, 0x6b}, {0xc0, 0x9f}, {0xc0, 0xa3}, {0x00, 0x9f}, {0x00, 0x45}, {0x00, 0xbe}, {0x00, 0x88}, {0x00, 0xc4}, {0x00, 0x9a}, {0xc0, 0x08}, {0xc0, 0x09}, {0xc0, 0x23}, {0xc0, 0xac}, {0xc0, 0xae}, {0xc0, 0x2b}, {0xc0, 0x0a}, {0xc0, 0x24}, {0xc0, 0xad}, {0xc0, 0xaf}, {0xc0, 0x2c}, {0xc0, 0x72}, {0xc0, 0x73}, {0xcc, 0xa9}, {0x13, 0x02}, {0x13, 0x01}, {0xcc, 0x14}, {0xc0, 0x07}, {0xc0, 0x12}, {0xc0, 0x13}, {0xc0, 0x27}, {0xc0, 0x2f}, {0xc0, 0x14}, {0xc0, 0x28}, {0xc0, 0x30}, {0xc0, 0x60}, {0xc0, 0x61}, {0xc0, 0x76}, {0xc0, 0x77}, {0xcc, 0xa8}, {0x13, 0x05}, {0x13, 0x04}, {0x13, 0x03}, {0xcc, 0x13}, {0xc0, 0x11}, {0x00, 0x0a}, {0x00, 0x2f}, {0x00, 0x3c}, {0xc0, 0x9c}, {0xc0, 0xa0}, {0x00, 0x9c}, {0x00, 0x35}, {0x00, 0x3d}, {0xc0, 0x9d}, {0xc0, 0xa1}, {0x00, 0x9d}, {0x00, 0x41}, {0x00, 0xba}, {0x00, 0x84}, {0x00, 0xc0}, {0x00, 0x07}, {0x00, 0x04}, {0x00, 0x05}}

func isTLS13Suite(c []byte) bool { return c[0] == 0x13 }

func cipherBytes(p probe) []byte {
	var list [][]byte
	for _, c := range allCiphers {
		if p.ciphers == "NO1.3" && isTLS13Suite(c) {
			continue
		}
		list = append(list, c)
	}
	if p.order != "FORWARD" {
		list = mung(list, p.order)
	}
	var out []byte
	if p.grease == "GREASE" {
		out = append(out, greaseValue()...)
	}
	for _, c := range list {
		out = append(out, c...)
	}
	return out
}

// mung reorders a list the way the reference does (cipher_mung); it also orders ALPN names and
// versions.
func mung[T any](l []T, request string) []T {
	var out []T
	n := len(l)
	switch request {
	case "REVERSE":
		for i := n - 1; i >= 0; i-- {
			out = append(out, l[i])
		}
	case "BOTTOM_HALF":
		if n%2 == 1 {
			out = append(out, l[n/2+1:]...)
		} else {
			out = append(out, l[n/2:]...)
		}
	case "TOP_HALF":
		if n%2 == 1 {
			out = append(out, l[n/2])
		}
		out = append(out, mung(mung(l, "REVERSE"), "BOTTOM_HALF")...)
	case "MIDDLE_OUT":
		mid := n / 2
		if n%2 == 1 {
			out = append(out, l[mid])
			for i := 1; i <= mid; i++ {
				out = append(out, l[mid+i], l[mid-i])
			}
		} else {
			for i := 1; i <= mid; i++ {
				out = append(out, l[mid-1+i], l[mid-i])
			}
		}
	}
	return out
}

func extensions(host string, p probe) ([]byte, error) {
	var all []byte
	grease := p.grease == "GREASE"
	if grease {
		all = append(all, greaseValue()...)
		all = append(all, 0x00, 0x00)
	}
	all = append(all, 0x00, 0x00) // server_name
	all = append(all, u16(len(host)+5)...)
	all = append(all, u16(len(host)+3)...)
	all = append(all, 0x00)
	all = append(all, u16(len(host))...)
	all = append(all, host...)
	all = append(all, 0x00, 0x17, 0x00, 0x00)       // extended_master_secret
	all = append(all, 0x00, 0x01, 0x00, 0x01, 0x01) // max_fragment_length
	all = append(all, 0xff, 0x01, 0x00, 0x01, 0x00) // renegotiation_info
	all = append(all, 0x00, 0x0a, 0x00, 0x0a, 0x00, 0x08, 0x00, 0x1d, 0x00, 0x17, 0x00, 0x18, 0x00, 0x19)
	all = append(all, 0x00, 0x0b, 0x00, 0x02, 0x01, 0x00) // ec_point_formats
	all = append(all, 0x00, 0x23, 0x00, 0x00)             // session_ticket
	all = append(all, alpnExtension(p)...)
	all = append(all, 0x00, 0x0d, 0x00, 0x14, 0x00, 0x12, 0x04, 0x03, 0x08, 0x04, 0x04, 0x01, 0x05, 0x03, 0x08, 0x05, 0x05, 0x01, 0x08, 0x06, 0x06, 0x01, 0x02, 0x01)
	all = append(all, keyShare(grease)...)
	all = append(all, 0x00, 0x2d, 0x00, 0x02, 0x01, 0x01) // psk_key_exchange_modes
	if p.version == "TLS_1.3" || p.support == "1.2_SUPPORT" {
		all = append(all, supportedVersions(p, grease)...)
	}
	return append(u16(len(all)), all...), nil
}

func alpnExtension(p probe) []byte {
	names := []string{"http/0.9", "http/1.0", "http/1.1", "spdy/1", "spdy/2", "spdy/3", "h2", "h2c", "hq"}
	if p.alpn == "RARE_APLN" {
		names = []string{"http/0.9", "http/1.0", "spdy/1", "spdy/2", "spdy/3", "h2c", "hq"}
	}
	if p.extOrder != "FORWARD" {
		names = mung(names, p.extOrder)
	}
	var body []byte
	for _, n := range names {
		body = append(body, byte(len(n))) //nolint:gosec // a fixed protocol name
		body = append(body, n...)
	}
	out := []byte{0x00, 0x10}
	out = append(out, u16(len(body)+2)...)
	out = append(out, u16(len(body))...)
	return append(out, body...)
}

func keyShare(grease bool) []byte {
	var share []byte
	if grease {
		share = append(share, greaseValue()...)
		share = append(share, 0x00, 0x01, 0x00)
	}
	share = append(share, 0x00, 0x1d, 0x00, 0x20)
	share = append(share, random(32)...)
	out := []byte{0x00, 0x33}
	out = append(out, u16(len(share)+2)...)
	out = append(out, u16(len(share))...)
	return append(out, share...)
}

func supportedVersions(p probe, grease bool) []byte {
	versions := [][]byte{{3, 1}, {3, 2}, {3, 3}, {3, 4}}
	if p.support == "1.2_SUPPORT" {
		versions = versions[:3]
	}
	if p.extOrder != "FORWARD" {
		versions = mung(versions, p.extOrder)
	}
	var body []byte
	if grease {
		body = append(body, greaseValue()...)
	}
	for _, v := range versions {
		body = append(body, v...)
	}
	out := []byte{0x00, 0x2b}
	out = append(out, u16(len(body)+1)...)
	out = append(out, byte(len(body))) //nolint:gosec // at most five versions and a GREASE value
	return append(out, body...)
}

// slice is data[a:b] as Python slices it: cut to what exists.
func slice(d []byte, a, b int) []byte {
	if a > len(d) {
		a = len(d)
	}
	if b > len(d) {
		b = len(d)
	}
	return d[a:b]
}

// hexInt is int(hex(b), 16) of the reference; it fails on an empty slice, which the reference
// lets raise and then treats as no answer.
func hexInt(b []byte) (int, bool) {
	if len(b) == 0 {
		return 0, false
	}
	n := 0
	for _, x := range b {
		n = n<<8 | int(x)
	}
	return n, true
}

// readPacket turns the answer to one probe into "cipher|version|alpn|extensions".
func readPacket(data []byte) string {
	const none = "|||"
	if len(data) < 6 {
		return none
	}
	if data[0] == 21 || data[0] != 22 || data[5] != 2 {
		return none
	}
	if len(data) < 44 {
		return none
	}
	length, ok := hexInt(slice(data, 3, 5))
	if !ok {
		return none
	}
	counter := int(data[43])
	cipher := slice(data, counter+44, counter+46)
	version := slice(data, 9, 11)
	ext, ok := extractExtensionInfo(data, counter, length)
	if !ok {
		return none
	}
	return hex.EncodeToString(cipher) + "|" + hex.EncodeToString(version) + "|" + ext
}

// extractExtensionInfo follows extract_extension_info of the reference. ok is false where the
// reference raises an error that its caller turns into an empty answer.
func extractExtensionInfo(data []byte, counter, serverHelloLength int) (string, bool) {
	at := func(i int) (byte, bool) {
		if i < 0 || i >= len(data) {
			return 0, false
		}
		return data[i], true
	}
	b, ok := at(counter + 47)
	if !ok {
		return "|", true // IndexError in the reference: no extensions
	}
	if b == 11 {
		return "|", true
	}
	if string(slice(data, counter+50, counter+53)) == "\x0e\xac\x0b" || string(slice(data, 82, 85)) == "\x0f\xf0\x0b" {
		return "|", true
	}
	if counter+42 >= serverHelloLength {
		return "|", true
	}
	count := 49 + counter
	length, ok := hexInt(slice(data, counter+47, counter+49))
	if !ok {
		return "", false
	}
	maximum := length + count - 1
	var types [][]byte
	var values [][]byte
	for count < maximum {
		types = append(types, slice(data, count, count+2))
		extLen, ok := hexInt(slice(data, count+2, count+4))
		if !ok {
			return "", false
		}
		if extLen == 0 {
			count += 4
			values = append(values, nil)
		} else {
			values = append(values, slice(data, count+4, count+4+extLen))
			count += extLen + 4
		}
	}
	alpn := ""
	for i, t := range types {
		if string(t) == "\x00\x10" {
			v := values[i]
			if len(v) > 3 {
				v = v[3:]
			} else {
				v = nil
			}
			if !utf8.Valid(v) {
				return "", false
			}
			alpn = string(v)
			break
		}
	}
	var hexTypes []string
	for _, t := range types {
		hexTypes = append(hexTypes, hex.EncodeToString(t))
	}
	return alpn + "|" + strings.Join(hexTypes, "-"), true
}

var cipherIndex = [][]byte{{0x00, 0x04}, {0x00, 0x05}, {0x00, 0x07}, {0x00, 0x0a}, {0x00, 0x16}, {0x00, 0x2f}, {0x00, 0x33}, {0x00, 0x35}, {0x00, 0x39}, {0x00, 0x3c}, {0x00, 0x3d}, {0x00, 0x41}, {0x00, 0x45}, {0x00, 0x67}, {0x00, 0x6b}, {0x00, 0x84}, {0x00, 0x88}, {0x00, 0x9a}, {0x00, 0x9c}, {0x00, 0x9d}, {0x00, 0x9e}, {0x00, 0x9f}, {0x00, 0xba}, {0x00, 0xbe}, {0x00, 0xc0}, {0x00, 0xc4}, {0xc0, 0x07}, {0xc0, 0x08}, {0xc0, 0x09}, {0xc0, 0x0a}, {0xc0, 0x11}, {0xc0, 0x12}, {0xc0, 0x13}, {0xc0, 0x14}, {0xc0, 0x23}, {0xc0, 0x24}, {0xc0, 0x27}, {0xc0, 0x28}, {0xc0, 0x2b}, {0xc0, 0x2c}, {0xc0, 0x2f}, {0xc0, 0x30}, {0xc0, 0x60}, {0xc0, 0x61}, {0xc0, 0x72}, {0xc0, 0x73}, {0xc0, 0x76}, {0xc0, 0x77}, {0xc0, 0x9c}, {0xc0, 0x9d}, {0xc0, 0x9e}, {0xc0, 0x9f}, {0xc0, 0xa0}, {0xc0, 0xa1}, {0xc0, 0xa2}, {0xc0, 0xa3}, {0xc0, 0xac}, {0xc0, 0xad}, {0xc0, 0xae}, {0xc0, 0xaf}, {0xcc, 0x13}, {0xcc, 0x14}, {0xcc, 0xa8}, {0xcc, 0xa9}, {0x13, 0x01}, {0x13, 0x02}, {0x13, 0x03}, {0x13, 0x04}, {0x13, 0x05}}

func cipherByte(c string) string {
	if c == "" {
		return "00"
	}
	count := 1
	for _, b := range cipherIndex {
		if hex.EncodeToString(b) == c {
			break
		}
		count++
	}
	h := strconv.FormatInt(int64(count), 16)
	if len(h) < 2 {
		h = "0" + h
	}
	return h
}

func versionByte(v string) string {
	if v == "" {
		return "0"
	}
	if len(v) < 4 || v[3] < '0' || v[3] > '5' {
		return "0" // the reference would stop here; a server with such a version is not a TLS one
	}
	return string("abcdef"[v[3]-'0'])
}

func hash(raw string) string {
	if raw == "|||,|||,|||,|||,|||,|||,|||,|||,|||,|||" {
		return Silent
	}
	var fuzzy, tail strings.Builder
	for _, h := range strings.Split(raw, ",") {
		c := strings.Split(h, "|")
		for len(c) < 4 {
			c = append(c, "")
		}
		fuzzy.WriteString(cipherByte(c[0]))
		fuzzy.WriteString(versionByte(c[1]))
		tail.WriteString(c[2])
		tail.WriteString(c[3])
	}
	sum := sha256.Sum256([]byte(tail.String()))
	return fuzzy.String() + hex.EncodeToString(sum[:])[:32]
}
