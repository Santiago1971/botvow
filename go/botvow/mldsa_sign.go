// Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
// SPDX-License-Identifier: Apache-2.0

package botvow

import (
	"crypto/rand"
	"fmt"
)

// ML-DSA-87 key generation and signing (FIPS 204). Verification stays in mldsa.go.
// The private material is the 32-byte seed stored as pq_privkey, matching Python and Node.

const (
	mldsa87SeedLen = 32
	mldsaBeta      = mldsaTau * mldsaEta
)

func centerQ(a int32) int32 {
	a = modQ(a)
	if a > mldsaQ/2 {
		a -= mldsaQ
	}
	return a
}

func simpleBitPack(w poly, bits int) []byte {
	out := make([]byte, mldsaN*bits/8)
	var acc uint32
	var nbits int
	idx := 0
	mask := uint32((1 << bits) - 1)
	for i := 0; i < mldsaN; i++ {
		acc |= (uint32(w[i]) & mask) << nbits
		nbits += bits
		for nbits >= 8 {
			out[idx] = byte(acc)
			idx++
			acc >>= 8
			nbits -= 8
		}
	}
	return out
}

func bitPackZ(w poly) []byte {
	var packed poly
	for i := 0; i < mldsaN; i++ {
		packed[i] = mldsaGamma1 - centerQ(w[i])
	}
	return simpleBitPack(packed, 20)
}

func hintBitPack(h []poly) []byte {
	out := make([]byte, mldsaOmega+mldsaK)
	k := 0
	for i := 0; i < mldsaK; i++ {
		for j := 0; j < mldsaN; j++ {
			if h[i][j] != 0 {
				out[k] = byte(j)
				k++
			}
		}
		out[mldsaOmega+i] = byte(k)
	}
	return out
}

func pkEncode(rho []byte, t1 []poly) []byte {
	out := make([]byte, 0, mldsa87PubLen)
	out = append(out, rho...)
	for i := 0; i < mldsaK; i++ {
		out = append(out, simpleBitPack(t1[i], 10)...)
	}
	return out
}

func coefFromHalfByte(n byte) (int32, bool) {
	if n < 15 {
		return int32(mldsaEta) - int32(n%5), true
	}
	return 0, false
}

func rejBoundedPoly(rhoPrime []byte, nonce uint16) poly {
	h := newSHAKE256()
	h.Write(rhoPrime)
	h.Write([]byte{byte(nonce), byte(nonce >> 8)})
	var w poly
	var j int
	buf := make([]byte, 1)
	for j < mldsaN {
		h.Read(buf)
		if c, ok := coefFromHalfByte(buf[0] & 0x0f); ok {
			w[j] = c
			j++
		}
		if j < mldsaN {
			if c, ok := coefFromHalfByte((buf[0] >> 4) & 0x0f); ok {
				w[j] = c
				j++
			}
		}
	}
	return w
}

func expandS(rhoPrime []byte) (s1, s2 []poly) {
	s1 = make([]poly, mldsaL)
	s2 = make([]poly, mldsaK)
	for i := 0; i < mldsaL; i++ {
		s1[i] = rejBoundedPoly(rhoPrime, uint16(i))
	}
	for i := 0; i < mldsaK; i++ {
		s2[i] = rejBoundedPoly(rhoPrime, uint16(mldsaL+i))
	}
	return s1, s2
}

func expandMaskPoly(rhoPrime []byte, nonce uint16) poly {
	h := newSHAKE256()
	h.Write(rhoPrime)
	h.Write([]byte{byte(nonce), byte(nonce >> 8)})
	packed := make([]byte, 640) // 256 * 20 / 8
	h.Read(packed)
	return bitUnpackZ(packed)
}

func lowBits(r int32) int32 {
	_, r0 := decompose(r)
	return r0
}

func polyLowBits(p poly) poly {
	var out poly
	for i := 0; i < mldsaN; i++ {
		out[i] = lowBits(p[i])
	}
	return out
}

func polyHighBits(p poly) poly {
	var out poly
	for i := 0; i < mldsaN; i++ {
		out[i] = highBits(p[i])
	}
	return out
}

func polyMakeHint(z, r poly) (poly, int) {
	var h poly
	n := 0
	for i := 0; i < mldsaN; i++ {
		h[i] = makeHint(z[i], r[i])
		if h[i] == 1 {
			n++
		}
	}
	return h, n
}

func copyPolyVec(v []poly) []poly {
	out := make([]poly, len(v))
	copy(out, v)
	return out
}

type mldsaSecret struct {
	rho []byte
	k   []byte
	tr  []byte
	s1  []poly
	s2  []poly
	t0  []poly
	pk  []byte
}

func mldsa87KeyGen(seed []byte) (pk []byte, sk *mldsaSecret, err error) {
	if len(seed) != mldsa87SeedLen {
		return nil, nil, fmt.Errorf("ML-DSA-87 seed must be 32 bytes")
	}
	seedDst := make([]byte, 34)
	copy(seedDst, seed)
	seedDst[32] = byte(mldsaK)
	seedDst[33] = byte(mldsaL)
	expanded := shake256(128, seedDst)
	rho := expanded[:32]
	rhoPrime := expanded[32:96]
	k := expanded[96:128]

	s1, s2 := expandS(rhoPrime)
	s1Hat := nttPolyVec(s1)
	aHat := expandA(rho)
	t1 := make([]poly, mldsaK)
	t0 := make([]poly, mldsaK)
	for i := 0; i < mldsaK; i++ {
		var acc poly
		for j := 0; j < mldsaL; j++ {
			acc = addPoly(acc, pointwise(aHat[i][j], s1Hat[j]))
		}
		t := addPoly(invNTT(acc), s2[i])
		var t1i, t0i poly
		for c := 0; c < mldsaN; c++ {
			r1, r0 := power2Round(t[c])
			t1i[c] = r1
			t0i[c] = r0
		}
		t1[i] = t1i
		t0[i] = t0i
	}
	pk = pkEncode(rho, t1)
	sk = &mldsaSecret{
		rho: append([]byte(nil), rho...),
		k:   append([]byte(nil), k...),
		tr:  shake256(64, pk),
		s1:  s1,
		s2:  s2,
		t0:  t0,
		pk:  pk,
	}
	return pk, sk, nil
}

func mldsa87PublicFromSeed(seed []byte) ([]byte, error) {
	pk, _, err := mldsa87KeyGen(seed)
	return pk, err
}

func mldsa87SignSeed(seed, msg, ctx, rnd []byte) ([]byte, error) {
	if len(ctx) > 255 {
		return nil, fmt.Errorf("ML-DSA context longer than 255 bytes")
	}
	_, sk, err := mldsa87KeyGen(seed)
	if err != nil {
		return nil, err
	}
	if rnd == nil {
		rnd = make([]byte, 32)
		if _, err := rand.Read(rnd); err != nil {
			return nil, err
		}
	}
	if len(rnd) != 32 {
		return nil, fmt.Errorf("ML-DSA signing entropy must be 32 bytes")
	}
	mPrime := make([]byte, 0, 2+len(ctx)+len(msg))
	mPrime = append(mPrime, 0x00, byte(len(ctx)))
	mPrime = append(mPrime, ctx...)
	mPrime = append(mPrime, msg...)
	return mldsa87SignInternal(sk, mPrime, rnd)
}

func mldsa87SignInternal(sk *mldsaSecret, mPrime, rnd []byte) ([]byte, error) {
	mu := shake256(64, sk.tr, mPrime)
	rhoPrime := shake256(64, sk.k, rnd, mu)
	aHat := expandA(sk.rho)
	s1Hat := nttPolyVec(copyPolyVec(sk.s1))
	s2Hat := nttPolyVec(copyPolyVec(sk.s2))
	t0Hat := nttPolyVec(copyPolyVec(sk.t0))

	var kappa uint16
	for attempt := 0; attempt < 1000; attempt++ {
		y := make([]poly, mldsaL)
		for i := 0; i < mldsaL; i++ {
			y[i] = expandMaskPoly(rhoPrime, kappa)
			kappa++
		}
		yHat := nttPolyVec(y)
		w := make([]poly, mldsaK)
		w1 := make([]poly, mldsaK)
		for i := 0; i < mldsaK; i++ {
			var acc poly
			for j := 0; j < mldsaL; j++ {
				acc = addPoly(acc, pointwise(aHat[i][j], yHat[j]))
			}
			w[i] = invNTT(acc)
			w1[i] = polyHighBits(w[i])
		}
		cTilde := shake256(mldsaCTilde, mu, w1Encode(w1))
		cHat := ntt(sampleInBall(cTilde))

		z := make([]poly, mldsaL)
		reject := false
		for i := 0; i < mldsaL; i++ {
			cs1 := invNTT(pointwise(cHat, s1Hat[i]))
			z[i] = addPoly(y[i], cs1)
			if infNorm(z[i]) >= mldsaGamma1-mldsaBeta {
				reject = true
				break
			}
		}
		if reject {
			continue
		}

		h := make([]poly, mldsaK)
		hints := 0
		for i := 0; i < mldsaK; i++ {
			cs2 := invNTT(pointwise(cHat, s2Hat[i]))
			wMinusCs2 := subPoly(w[i], cs2)
			if infNorm(polyLowBits(wMinusCs2)) >= mldsaGamma2-mldsaBeta {
				reject = true
				break
			}
			ct0 := invNTT(pointwise(cHat, t0Hat[i]))
			if infNorm(ct0) >= mldsaGamma2 {
				reject = true
				break
			}
			var negCt0 poly
			for c := 0; c < mldsaN; c++ {
				negCt0[c] = modQ(-centerQ(ct0[c]))
			}
			r := addPoly(wMinusCs2, ct0)
			var n int
			h[i], n = polyMakeHint(negCt0, r)
			hints += n
		}
		if reject || hints > mldsaOmega {
			continue
		}

		sig := make([]byte, 0, mldsa87SigLen)
		sig = append(sig, cTilde...)
		for i := 0; i < mldsaL; i++ {
			sig = append(sig, bitPackZ(z[i])...)
		}
		sig = append(sig, hintBitPack(h)...)
		if len(sig) != mldsa87SigLen {
			return nil, fmt.Errorf("ML-DSA-87 signature length %d", len(sig))
		}
		return sig, nil
	}
	return nil, fmt.Errorf("ML-DSA-87 signing exceeded rejection limit")
}
