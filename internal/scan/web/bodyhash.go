// Copyright 2026 Matteo Redaelli
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"hash/fnv"
	"math/bits"
	"regexp"
	"strings"

	"github.com/matteoredaelli/open-web-fingerprints/scan"
)

var wordRE = regexp.MustCompile(`[A-Za-z0-9]{2,}`)

// maxHashBody bounds how much of a body is read for the similarity hash.
const maxHashBody = 2 << 20

// BodyHash fingerprints a response body: the SHA-256 of the exact bytes, and a 64-bit SimHash of
// its words (every word of the markup and the text, in sequences of three), which stays close for
// pages that are alike. It returns nil for an empty body.
func BodyHash(body []byte) *scan.BodyHash {
	if len(body) == 0 {
		return nil
	}
	sum := sha256.Sum256(body)
	b := body
	if len(b) > maxHashBody {
		b = b[:maxHashBody]
	}
	return &scan.BodyHash{SHA256: hex.EncodeToString(sum[:]), SimHash: fmt.Sprintf("%016x", simHash(b))}
}

func simHash(body []byte) uint64 {
	words := wordRE.FindAllString(strings.ToLower(string(body)), -1)
	if len(words) == 0 {
		return 0
	}
	var weights [64]int
	add := func(s string) {
		h := fnv.New64a()
		_, _ = h.Write([]byte(s))
		v := h.Sum64()
		for i := range weights {
			if v&(1<<uint(i)) != 0 {
				weights[i]++
			} else {
				weights[i]--
			}
		}
	}
	if len(words) < 3 {
		add(strings.Join(words, " "))
	}
	for i := 0; i+3 <= len(words); i++ {
		add(words[i] + " " + words[i+1] + " " + words[i+2])
	}
	var out uint64
	for i, w := range weights {
		if w > 0 {
			out |= 1 << uint(i)
		}
	}
	return out
}

// SimHashDistance is the number of bits in which two SimHash values (16 hex digits) differ: 0 for
// the same words, a few for near-identical pages, around 32 for unrelated ones. ok is false when
// either value is not a SimHash.
func SimHashDistance(a, b string) (int, bool) {
	var x, y uint64
	if _, err := fmt.Sscanf(a, "%016x", &x); err != nil || len(a) != 16 {
		return 0, false
	}
	if _, err := fmt.Sscanf(b, "%016x", &y); err != nil || len(b) != 16 {
		return 0, false
	}
	return bits.OnesCount64(x ^ y), true
}
