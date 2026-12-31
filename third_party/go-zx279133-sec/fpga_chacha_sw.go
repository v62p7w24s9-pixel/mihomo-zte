// SPDX-License-Identifier: MIT
package zx279133sec

import (
	"crypto/cipher"
	"crypto/subtle"
	"encoding/binary"
	"math/bits"
)

// swChaCha20Poly1305 implements RFC 8439 ChaCha20-Poly1305 using pure Go stdlib
// so zte/zx279133sec keeps zero external module dependencies while still accepting
// assembly-accelerated golang.org/x/crypto/chacha20poly1305 from callers.
type swChaCha20Poly1305 struct {
	key [32]byte
}

// NewSoftwareChaCha20Poly1305 returns a pure-stdlib RFC 8439 ChaCha20-Poly1305 AEAD.
func NewSoftwareChaCha20Poly1305(key []byte) (cipher.AEAD, error) {
	if len(key) != 32 {
		return nil, ErrInvalidArg
	}
	c := &swChaCha20Poly1305{}
	copy(c.key[:], key)
	return c, nil
}

func (*swChaCha20Poly1305) NonceSize() int { return 12 }
func (*swChaCha20Poly1305) Overhead() int  { return 16 }

func chacha20QuarterRound(s *[16]uint32, a, b, c, d int) {
	s[a] += s[b]
	s[d] = bits.RotateLeft32(s[d]^s[a], 16)
	s[c] += s[d]
	s[b] = bits.RotateLeft32(s[b]^s[c], 12)
	s[a] += s[b]
	s[d] = bits.RotateLeft32(s[d]^s[a], 8)
	s[c] += s[d]
	s[b] = bits.RotateLeft32(s[b]^s[c], 7)
}

func chacha20Block(key *[32]byte, counter uint32, nonce []byte, out *[64]byte) {
	var init [16]uint32
	init[0] = 0x61707865
	init[1] = 0x3320646e
	init[2] = 0x79622d32
	init[3] = 0x6b206574
	for i := 0; i < 8; i++ {
		init[4+i] = binary.LittleEndian.Uint32(key[i*4:])
	}
	init[12] = counter
	init[13] = binary.LittleEndian.Uint32(nonce[0:4])
	init[14] = binary.LittleEndian.Uint32(nonce[4:8])
	init[15] = binary.LittleEndian.Uint32(nonce[8:12])

	w := init
	for i := 0; i < 10; i++ {
		chacha20QuarterRound(&w, 0, 4, 8, 12)
		chacha20QuarterRound(&w, 1, 5, 9, 13)
		chacha20QuarterRound(&w, 2, 6, 10, 14)
		chacha20QuarterRound(&w, 3, 7, 11, 15)
		chacha20QuarterRound(&w, 0, 5, 10, 15)
		chacha20QuarterRound(&w, 1, 6, 11, 12)
		chacha20QuarterRound(&w, 2, 7, 8, 13)
		chacha20QuarterRound(&w, 3, 4, 9, 14)
	}
	for i := 0; i < 16; i++ {
		binary.LittleEndian.PutUint32(out[i*4:], w[i]+init[i])
	}
}

func chacha20XOR(key *[32]byte, counter uint32, nonce, dst, src []byte) {
	var block [64]byte
	for len(src) > 0 {
		chacha20Block(key, counter, nonce, &block)
		counter++
		n := len(src)
		if n > 64 {
			n = 64
		}
		for i := 0; i < n; i++ {
			dst[i] = src[i] ^ block[i]
		}
		src = src[n:]
		dst = dst[n:]
	}
}

// poly1305Sum computes RFC 8439 Poly1305 using 5x26-bit limbs (64-bit products, zero overflow).
type poly1305State struct {
	r0, r1, r2, r3, r4 uint64
	s1, s2, s3, s4     uint64
	h0, h1, h2, h3, h4 uint64
	pad0, pad1         uint64
}

func newPoly1305State(otk *[32]byte) poly1305State {
	t0 := binary.LittleEndian.Uint64(otk[0:8]) & 0x0ffffffc0fffffff
	t1 := binary.LittleEndian.Uint64(otk[8:16]) & 0x0ffffffc0ffffffc
	r0 := t0 & 0x3ffffff
	r1 := (t0 >> 26) & 0x3ffffff
	r2 := ((t0 >> 52) | (t1 << 12)) & 0x3ffffff
	r3 := (t1 >> 14) & 0x3ffffff
	r4 := (t1 >> 40) & 0x3ffffff
	return poly1305State{
		r0: r0, r1: r1, r2: r2, r3: r3, r4: r4,
		s1: r1 * 5, s2: r2 * 5, s3: r3 * 5, s4: r4 * 5,
		pad0: binary.LittleEndian.Uint64(otk[16:24]),
		pad1: binary.LittleEndian.Uint64(otk[24:32]),
	}
}

func (p *poly1305State) blocks(msg []byte) {
	for len(msg) >= 16 {
		t0 := binary.LittleEndian.Uint64(msg[0:8])
		t1 := binary.LittleEndian.Uint64(msg[8:16])
		p.h0 += t0 & 0x3ffffff
		p.h1 += (t0 >> 26) & 0x3ffffff
		p.h2 += ((t0 >> 52) | (t1 << 12)) & 0x3ffffff
		p.h3 += (t1 >> 14) & 0x3ffffff
		p.h4 += ((t1 >> 40) & 0x3ffffff) | (1 << 24)

		d0 := p.h0*p.r0 + p.h1*p.s4 + p.h2*p.s3 + p.h3*p.s2 + p.h4*p.s1
		d1 := p.h0*p.r1 + p.h1*p.r0 + p.h2*p.s4 + p.h3*p.s3 + p.h4*p.s2
		d2 := p.h0*p.r2 + p.h1*p.r1 + p.h2*p.r0 + p.h3*p.s4 + p.h4*p.s3
		d3 := p.h0*p.r3 + p.h1*p.r2 + p.h2*p.r1 + p.h3*p.r0 + p.h4*p.s4
		d4 := p.h0*p.r4 + p.h1*p.r3 + p.h2*p.r2 + p.h3*p.r1 + p.h4*p.r0

		c := d0 >> 26
		p.h0 = d0 & 0x3ffffff
		d1 += c
		c = d1 >> 26
		p.h1 = d1 & 0x3ffffff
		d2 += c
		c = d2 >> 26
		p.h2 = d2 & 0x3ffffff
		d3 += c
		c = d3 >> 26
		p.h3 = d3 & 0x3ffffff
		d4 += c
		c = d4 >> 26
		p.h4 = d4 & 0x3ffffff
		p.h0 += c * 5
		c = p.h0 >> 26
		p.h0 &= 0x3ffffff
		p.h1 += c

		msg = msg[16:]
	}
}

func (p *poly1305State) updatePadded(data []byte) {
	full := len(data) &^ 15
	if full > 0 {
		p.blocks(data[:full])
	}
	if rem := len(data) - full; rem > 0 {
		var blk [16]byte
		copy(blk[:], data[full:])
		p.blocks(blk[:])
	}
}

func (p *poly1305State) finalize(out *[16]byte) {
	c := p.h1 >> 26
	p.h1 &= 0x3ffffff
	p.h2 += c
	c = p.h2 >> 26
	p.h2 &= 0x3ffffff
	p.h3 += c
	c = p.h3 >> 26
	p.h3 &= 0x3ffffff
	p.h4 += c
	c = p.h4 >> 26
	p.h4 &= 0x3ffffff
	p.h0 += c * 5
	c = p.h0 >> 26
	p.h0 &= 0x3ffffff
	p.h1 += c

	g0 := p.h0 + 5
	c = g0 >> 26
	g0 &= 0x3ffffff
	g1 := p.h1 + c
	c = g1 >> 26
	g1 &= 0x3ffffff
	g2 := p.h2 + c
	c = g2 >> 26
	g2 &= 0x3ffffff
	g3 := p.h3 + c
	c = g3 >> 26
	g3 &= 0x3ffffff
	g4 := p.h4 + c - (1 << 26)

	mask := (g4 >> 63) - 1
	p.h0 = (p.h0 & ^mask) | (g0 & mask)
	p.h1 = (p.h1 & ^mask) | (g1 & mask)
	p.h2 = (p.h2 & ^mask) | (g2 & mask)
	p.h3 = (p.h3 & ^mask) | (g3 & mask)
	p.h4 = (p.h4 & ^mask) | (g4 & mask)

	f0 := (p.h0 | (p.h1 << 26) | (p.h2 << 52))
	f1 := ((p.h2 >> 12) | (p.h3 << 14) | (p.h4 << 40))

	lo, carry := bits.Add64(f0, p.pad0, 0)
	hi, _ := bits.Add64(f1, p.pad1, carry)
	binary.LittleEndian.PutUint64(out[0:8], lo)
	binary.LittleEndian.PutUint64(out[8:16], hi)
}

func poly1305AEADTag(key *[32]byte, nonce, aad, ct []byte, tag *[16]byte) {
	var blk0 [64]byte
	var otk [32]byte
	chacha20Block(key, 0, nonce, &blk0)
	copy(otk[:], blk0[:32])
	st := newPoly1305State(&otk)
	st.updatePadded(aad)
	st.updatePadded(ct)
	var lens [16]byte
	binary.LittleEndian.PutUint64(lens[0:8], uint64(len(aad)))
	binary.LittleEndian.PutUint64(lens[8:16], uint64(len(ct)))
	st.blocks(lens[:])
	st.finalize(tag)
}

func (c *swChaCha20Poly1305) Seal(dst, nonce, plaintext, additionalData []byte) []byte {
	if len(nonce) != 12 {
		panic("zx279133sec: bad chacha20poly1305 nonce length")
	}
	ret, out := sliceForAppend(dst, len(plaintext)+16)
	ct := out[:len(plaintext)]
	chacha20XOR(&c.key, 1, nonce, ct, plaintext)
	var tag [16]byte
	poly1305AEADTag(&c.key, nonce, additionalData, ct, &tag)
	copy(out[len(plaintext):], tag[:])
	return ret
}

func (c *swChaCha20Poly1305) Open(dst, nonce, ciphertext, additionalData []byte) ([]byte, error) {
	if len(nonce) != 12 {
		panic("zx279133sec: bad chacha20poly1305 nonce length")
	}
	if len(ciphertext) < 16 {
		return nil, ErrAuthFailed
	}
	ctLen := len(ciphertext) - 16
	ct := ciphertext[:ctLen]
	var wantTag [16]byte
	poly1305AEADTag(&c.key, nonce, additionalData, ct, &wantTag)
	if subtle.ConstantTimeCompare(wantTag[:], ciphertext[ctLen:]) != 1 {
		return nil, ErrAuthFailed
	}
	ret, out := sliceForAppend(dst, ctLen)
	chacha20XOR(&c.key, 1, nonce, out, ct)
	return ret, nil
}
