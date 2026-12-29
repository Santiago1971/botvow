// Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
// SPDX-License-Identifier: Apache-2.0

package botvow

import (
	"encoding/binary"
	"math/bits"
)

// Keccak-f[1600] and SHAKE128/SHAKE256. Go 1.22 and 1.23 do not ship crypto/sha3,
// so the ML-DSA-87 verifier carries this copy. SHA-256 still uses crypto/sha256.

var keccakRC = [24]uint64{
	0x0000000000000001, 0x0000000000008082, 0x800000000000808a, 0x8000000080008000,
	0x000000000000808b, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
	0x000000000000008a, 0x0000000000000088, 0x0000000080008009, 0x000000008000000a,
	0x000000008000808b, 0x800000000000008b, 0x8000000000008089, 0x8000000000008003,
	0x8000000000008002, 0x8000000000000080, 0x000000000000800a, 0x800000008000000a,
	0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
}

var keccakRot = [24]uint{
	1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14,
	27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
}

var keccakPiln = [24]int{
	10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4,
	15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
}

func keccakF1600(a *[25]uint64) {
	var bc [5]uint64
	for round := 0; round < 24; round++ {
		for i := 0; i < 5; i++ {
			bc[i] = a[i] ^ a[i+5] ^ a[i+10] ^ a[i+15] ^ a[i+20]
		}
		for i := 0; i < 5; i++ {
			t := bc[(i+4)%5] ^ bits.RotateLeft64(bc[(i+1)%5], 1)
			for j := 0; j < 25; j += 5 {
				a[j+i] ^= t
			}
		}
		t := a[1]
		for i := 0; i < 24; i++ {
			j := keccakPiln[i]
			bc[0] = a[j]
			a[j] = bits.RotateLeft64(t, int(keccakRot[i]))
			t = bc[0]
		}
		for j := 0; j < 25; j += 5 {
			for i := 0; i < 5; i++ {
				bc[i] = a[j+i]
			}
			for i := 0; i < 5; i++ {
				a[j+i] ^= (^bc[(i+1)%5]) & bc[(i+2)%5]
			}
		}
		a[0] ^= keccakRC[round]
	}
}

type shake struct {
	st   [25]uint64
	rate int
	pos  int
	done bool
}

func newSHAKE128() *shake { return &shake{rate: 168} }
func newSHAKE256() *shake { return &shake{rate: 136} }

func xorByte(st *[25]uint64, off int, b byte) {
	st[off/8] ^= uint64(b) << (8 * (off % 8))
}

func (s *shake) Write(p []byte) {
	if s.done {
		panic("shake: write after read")
	}
	for len(p) > 0 {
		if s.pos == 0 && len(p) >= s.rate {
			nwords := s.rate / 8
			for i := 0; i < nwords; i++ {
				s.st[i] ^= binary.LittleEndian.Uint64(p[i*8 : i*8+8])
			}
			keccakF1600(&s.st)
			p = p[s.rate:]
			continue
		}
		n := s.rate - s.pos
		if n > len(p) {
			n = len(p)
		}
		i := 0
		for i < n && (s.pos+i)%8 != 0 {
			xorByte(&s.st, s.pos+i, p[i])
			i++
		}
		for i+8 <= n {
			off := s.pos + i
			s.st[off/8] ^= binary.LittleEndian.Uint64(p[i : i+8])
			i += 8
		}
		for i < n {
			xorByte(&s.st, s.pos+i, p[i])
			i++
		}
		s.pos += n
		p = p[n:]
		if s.pos == s.rate {
			keccakF1600(&s.st)
			s.pos = 0
		}
	}
}

func (s *shake) Read(out []byte) {
	if !s.done {
		s.st[s.pos/8] ^= uint64(0x1f) << (8 * (s.pos % 8))
		s.st[(s.rate-1)/8] ^= uint64(0x80) << (8 * ((s.rate - 1) % 8))
		keccakF1600(&s.st)
		s.pos = 0
		s.done = true
	}
	for len(out) > 0 {
		if s.pos == s.rate {
			keccakF1600(&s.st)
			s.pos = 0
		}
		n := s.rate - s.pos
		if n > len(out) {
			n = len(out)
		}
		i := 0
		for i < n && (s.pos+i)%8 != 0 {
			off := s.pos + i
			out[i] = byte(s.st[off/8] >> (8 * (off % 8)))
			i++
		}
		for i+8 <= n {
			off := s.pos + i
			binary.LittleEndian.PutUint64(out[i:i+8], s.st[off/8])
			i += 8
		}
		for i < n {
			off := s.pos + i
			out[i] = byte(s.st[off/8] >> (8 * (off % 8)))
			i++
		}
		s.pos += n
		out = out[n:]
	}
}

func shake128Sum(parts ...[]byte) []byte {
	h := newSHAKE128()
	for _, p := range parts {
		h.Write(p)
	}
	out := make([]byte, 168)
	h.Read(out)
	return out
}

func shake256(n int, parts ...[]byte) []byte {
	h := newSHAKE256()
	for _, p := range parts {
		h.Write(p)
	}
	out := make([]byte, n)
	h.Read(out)
	return out
}
