// Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
// SPDX-License-Identifier: Apache-2.0

package botvow

import (
	"crypto/subtle"
	"encoding/binary"
)

// ML-DSA-87 verification (FIPS 204). Verify-only: no key generation, no signing.

const (
	mldsaQ      = 8380417
	mldsaN      = 256
	mldsaD      = 13
	mldsaK      = 8
	mldsaL      = 7
	mldsaEta    = 2
	mldsaTau    = 60
	mldsaGamma1 = 1 << 19
	mldsaGamma2 = (mldsaQ - 1) / 32
	mldsaOmega  = 75
	mldsaCTilde = 64
	mldsaZeta   = 1753
)

type poly [mldsaN]int32

var mldsaZetas [256]int32

func init() {
	for i := 0; i < 256; i++ {
		mldsaZetas[i] = int32(powModQ(mldsaZeta, bitRev8(i)))
	}
}

func bitRev8(n int) int {
	var r int
	for i := 0; i < 8; i++ {
		r = (r << 1) | (n & 1)
		n >>= 1
	}
	return r
}

func powModQ(base, exp int) int {
	res := 1
	b := base % mldsaQ
	for exp > 0 {
		if exp&1 == 1 {
			res = (res * b) % mldsaQ
		}
		b = (b * b) % mldsaQ
		exp >>= 1
	}
	return res
}

func modQ(a int32) int32 {
	a %= mldsaQ
	if a < 0 {
		a += mldsaQ
	}
	return a
}

func addQ(a, b int32) int32 { return modQ(a + b) }
func subQ(a, b int32) int32 { return modQ(a - b) }
func mulQ(a, b int32) int32 { return modQ(int32((int64(a) * int64(b)) % mldsaQ)) }

func nttInPlace(w *poly) {
	k := 0
	for length := 128; length >= 1; length >>= 1 {
		for start := 0; start < mldsaN; start += 2 * length {
			k++
			zeta := mldsaZetas[k]
			for j := start; j < start+length; j++ {
				t := mulQ(zeta, w[j+length])
				w[j+length] = subQ(w[j], t)
				w[j] = addQ(w[j], t)
			}
		}
	}
}

func ntt(w poly) poly {
	nttInPlace(&w)
	return w
}

func invNTTInPlace(w *poly) {
	k := 256
	for length := 1; length < mldsaN; length <<= 1 {
		for start := 0; start < mldsaN; start += 2 * length {
			k--
			zeta := modQ(-mldsaZetas[k])
			for j := start; j < start+length; j++ {
				t := w[j]
				w[j] = addQ(t, w[j+length])
				w[j+length] = mulQ(zeta, subQ(t, w[j+length]))
			}
		}
	}
	const f = 8347681 // 256^{-1} mod q
	for j := 0; j < mldsaN; j++ {
		w[j] = mulQ(w[j], f)
	}
}

func invNTT(w poly) poly {
	invNTTInPlace(&w)
	return w
}

func nttPolyVec(v []poly) []poly {
	out := make([]poly, len(v))
	for i := range v {
		out[i] = v[i]
		nttInPlace(&out[i])
	}
	return out
}

func invNTTPolyVec(v []poly) []poly {
	out := make([]poly, len(v))
	for i := range v {
		out[i] = v[i]
		invNTTInPlace(&out[i])
	}
	return out
}

func pointwise(a, b poly) poly {
	var c poly
	for i := 0; i < mldsaN; i++ {
		c[i] = mulQ(a[i], b[i])
	}
	return c
}

func addPoly(a, b poly) poly {
	var c poly
	for i := 0; i < mldsaN; i++ {
		c[i] = addQ(a[i], b[i])
	}
	return c
}

func subPoly(a, b poly) poly {
	var c poly
	for i := 0; i < mldsaN; i++ {
		c[i] = subQ(a[i], b[i])
	}
	return c
}

func matrixVectorNTT(a [][]poly, v []poly) []poly {
	out := make([]poly, mldsaK)
	for i := 0; i < mldsaK; i++ {
		var acc poly
		for j := 0; j < mldsaL; j++ {
			acc = addPoly(acc, pointwise(a[i][j], v[j]))
		}
		out[i] = acc
	}
	return out
}

func scalarVecNTT(c poly, v []poly) []poly {
	out := make([]poly, len(v))
	for i := range v {
		out[i] = pointwise(c, v[i])
	}
	return out
}

func shiftT1(t1 []poly) []poly {
	out := make([]poly, len(t1))
	for i := range t1 {
		for j := 0; j < mldsaN; j++ {
			out[i][j] = t1[i][j] << mldsaD
		}
	}
	return out
}

func infNorm(p poly) int32 {
	var m int32
	for i := 0; i < mldsaN; i++ {
		c := p[i]
		if c > mldsaQ/2 {
			c -= mldsaQ
		}
		if c < 0 {
			c = -c
		}
		if c > m {
			m = c
		}
	}
	return m
}

func vecInfNorm(v []poly) int32 {
	var m int32
	for i := range v {
		if n := infNorm(v[i]); n > m {
			m = n
		}
	}
	return m
}

func power2Round(r int32) (int32, int32) {
	r = modQ(r)
	r0 := r & ((1 << mldsaD) - 1)
	if r0 > (1 << (mldsaD - 1)) {
		r0 -= 1 << mldsaD
	}
	return (r - r0) >> mldsaD, r0
}

func decompose(r int32) (int32, int32) {
	r = modQ(r)
	alpha := int32(2 * mldsaGamma2)
	r0 := r % alpha
	if r0 > mldsaGamma2 {
		r0 -= alpha
	}
	if r-r0 == mldsaQ-1 {
		return 0, r0 - 1
	}
	return (r - r0) / alpha, r0
}

func highBits(r int32) int32 {
	r1, _ := decompose(r)
	return r1
}

func makeHint(z, r int32) int32 {
	r1 := highBits(r)
	v1 := highBits(modQ(r + z))
	if r1 != v1 {
		return 1
	}
	return 0
}

func useHint(h, r int32) int32 {
	m := int32((mldsaQ - 1) / (2 * mldsaGamma2))
	r1, r0 := decompose(r)
	if h == 1 && r0 > 0 {
		return (r1 + 1) % m
	}
	if h == 1 && r0 <= 0 {
		return (r1 - 1 + m) % m
	}
	return r1
}

func simpleBitUnpack(v []byte, bits int) poly {
	var w poly
	mask := int32((1 << bits) - 1)
	var acc uint32
	var nbits int
	idx := 0
	for i := 0; i < mldsaN; i++ {
		for nbits < bits {
			acc |= uint32(v[idx]) << nbits
			idx++
			nbits += 8
		}
		w[i] = int32(acc) & mask
		acc >>= bits
		nbits -= bits
	}
	return w
}

func bitUnpackZ(v []byte) poly {
	const bits = 20 // bitlen(gamma1-1)+1 for gamma1=2^19
	var w poly
	var acc uint32
	var nbits int
	idx := 0
	mask := uint32((1 << bits) - 1)
	for i := 0; i < mldsaN; i++ {
		for nbits < bits {
			acc |= uint32(v[idx]) << nbits
			idx++
			nbits += 8
		}
		t := int32(acc & mask)
		acc >>= bits
		nbits -= bits
		w[i] = modQ(mldsaGamma1 - t)
	}
	return w
}

func w1Encode(w1 []poly) []byte {
	// ML-DSA-87: gamma2=(q-1)/32, HighBits in 0..15, 4 bits per coeff.
	out := make([]byte, 0, mldsaK*mldsaN/2)
	for i := 0; i < mldsaK; i++ {
		for j := 0; j < mldsaN; j += 2 {
			out = append(out, byte(w1[i][j])|byte(w1[i][j+1])<<4)
		}
	}
	return out
}

func pkDecode(pk []byte) (rho []byte, t1 []poly, ok bool) {
	if len(pk) != mldsa87PubLen {
		return nil, nil, false
	}
	rho = pk[:32]
	t1 = make([]poly, mldsaK)
	off := 32
	const packed = 320 // 256 * 10 / 8
	for i := 0; i < mldsaK; i++ {
		t1[i] = simpleBitUnpack(pk[off:off+packed], 10)
		off += packed
	}
	return rho, t1, true
}

func hintBitUnpack(h []byte) ([]poly, bool) {
	if len(h) != mldsaOmega+mldsaK {
		return nil, false
	}
	out := make([]poly, mldsaK)
	index := 0
	for i := 0; i < mldsaK; i++ {
		limit := int(h[mldsaOmega+i])
		if limit < index || limit > mldsaOmega {
			return nil, false
		}
		first := index
		for index < limit {
			if index > first && h[index-1] >= h[index] {
				return nil, false
			}
			out[i][h[index]] = 1
			index++
		}
	}
	for i := index; i < mldsaOmega; i++ {
		if h[i] != 0 {
			return nil, false
		}
	}
	return out, true
}

func sigDecode(sig []byte) (cTilde []byte, z []poly, h []poly, ok bool) {
	if len(sig) != mldsa87SigLen {
		return nil, nil, nil, false
	}
	cTilde = sig[:mldsaCTilde]
	z = make([]poly, mldsaL)
	off := mldsaCTilde
	const zPacked = 640 // 256 * 20 / 8
	for i := 0; i < mldsaL; i++ {
		z[i] = bitUnpackZ(sig[off : off+zPacked])
		off += zPacked
	}
	h, ok = hintBitUnpack(sig[off:])
	return cTilde, z, h, ok
}

func rejNTTPoly(rho []byte, s, r byte) poly {
	seed := make([]byte, 0, 34)
	seed = append(seed, rho...)
	seed = append(seed, s, r)
	h := newSHAKE128()
	h.Write(seed)
	var w poly
	var j int
	buf := make([]byte, 3)
	for j < mldsaN {
		h.Read(buf)
		t := int32(buf[0]) | int32(buf[1])<<8 | int32(buf[2]&0x7f)<<16
		if t < mldsaQ {
			w[j] = t
			j++
		}
	}
	return w
}

func expandA(rho []byte) [][]poly {
	a := make([][]poly, mldsaK)
	for r := 0; r < mldsaK; r++ {
		a[r] = make([]poly, mldsaL)
		for s := 0; s < mldsaL; s++ {
			a[r][s] = rejNTTPoly(rho, byte(s), byte(r))
		}
	}
	return a
}

func sampleInBall(cTilde []byte) poly {
	h := newSHAKE256()
	h.Write(cTilde)
	var signs [8]byte
	h.Read(signs[:])
	signBits := binary.LittleEndian.Uint64(signs[:])
	var c poly
	buf := make([]byte, 1)
	for i := mldsaN - mldsaTau; i < mldsaN; i++ {
		var j byte
		for {
			h.Read(buf)
			j = buf[0]
			if int(j) <= i {
				break
			}
		}
		c[i] = c[j]
		if signBits&1 == 1 {
			c[j] = mldsaQ - 1
		} else {
			c[j] = 1
		}
		signBits >>= 1
	}
	return c
}

func hintWeight(h []poly) int {
	n := 0
	for i := range h {
		for j := 0; j < mldsaN; j++ {
			if h[i][j] == 1 {
				n++
			}
		}
	}
	return n
}

// mldsaPrepared holds the public-key work that does not depend on the signature:
// ExpandA(rho), NTT(t1 << d), and tr = SHAKE256(pk). A sealed hybrid receipt
// reuses the same two party keys on every co-signed entry, so this is computed
// once per key instead of once per ML-DSA signature.
type mldsaPrepared struct {
	ok    bool
	aHat  [][]poly
	t1NTT []poly
	tr    []byte
}

func prepareMLDSA(pk []byte) *mldsaPrepared {
	if len(pk) != mldsa87PubLen {
		return &mldsaPrepared{}
	}
	rho, t1, ok := pkDecode(pk)
	if !ok {
		return &mldsaPrepared{}
	}
	return &mldsaPrepared{
		ok:    true,
		aHat:  expandA(rho),
		t1NTT: nttPolyVec(shiftT1(t1)),
		tr:    shake256(64, pk),
	}
}

func mldsa87VerifyPrepared(prep *mldsaPrepared, sig, msg, ctx []byte) bool {
	if prep == nil || !prep.ok || len(sig) != mldsa87SigLen || len(ctx) > 255 {
		return false
	}
	cTilde, z, h, ok := sigDecode(sig)
	if !ok {
		return false
	}
	if vecInfNorm(z) >= mldsaGamma1-mldsaTau*mldsaEta {
		return false
	}
	if hintWeight(h) > mldsaOmega {
		return false
	}
	ctxLen := []byte{0x00, byte(len(ctx))}
	mu := shake256(64, prep.tr, ctxLen, ctx, msg)
	c := sampleInBall(cTilde)
	cHat := ntt(c)
	zHat := nttPolyVec(z)
	az := matrixVectorNTT(prep.aHat, zHat)
	ct1 := scalarVecNTT(cHat, prep.t1NTT)
	wApprox := make([]poly, mldsaK)
	w1 := make([]poly, mldsaK)
	for i := 0; i < mldsaK; i++ {
		wApprox[i] = invNTT(subPoly(az[i], ct1[i]))
		for j := 0; j < mldsaN; j++ {
			w1[i][j] = useHint(h[i][j], wApprox[i][j])
		}
	}
	cTilde2 := shake256(mldsaCTilde, mu, w1Encode(w1))
	return subtle.ConstantTimeCompare(cTilde, cTilde2) == 1
}

// mldsa87Verify checks a pure ML-DSA-87 signature with a FIPS 204 context string.
func mldsa87Verify(pk, sig, msg, ctx []byte) bool {
	if len(pk) != mldsa87PubLen || len(sig) != mldsa87SigLen || len(ctx) > 255 {
		return false
	}
	return mldsa87VerifyPrepared(prepareMLDSA(pk), sig, msg, ctx)
}
