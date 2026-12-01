// SPDX-License-Identifier: MIT
package zx279133sec

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/subtle"
	"encoding/binary"
)

const (
	ccmNonceSize = 12 // L = 15 - 12 = 3 (matches TLS 1.2/1.3 & RFC 5116)
	ccmMaxAADLen = 126
)

func isValidCCMTagSize(tagSize int) bool {
	return tagSize >= 4 && tagSize <= 16 && tagSize%2 == 0
}

// swAESCCM is a pure-Go RFC 3610 AES-CCM software AEAD (12-byte nonce, L=3)
// used on non-Linux hosts and for short/fallback payloads below minHWBytes.
type swAESCCM struct {
	block   cipher.Block
	tagSize int
}

// NewSoftwareAESCCM creates a pure-Go RFC 3610 AES-CCM AEAD with 12-byte nonce.
func NewSoftwareAESCCM(key []byte, tagSize int) (cipher.AEAD, error) {
	return newSoftwareAESCCM(key, tagSize)
}

func newSoftwareAESCCM(key []byte, tagSize int) (cipher.AEAD, error) {
	if !isValidCCMTagSize(tagSize) {
		return nil, ErrInvalidArg
	}
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return &swAESCCM{block: blk, tagSize: tagSize}, nil
}

func (c *swAESCCM) NonceSize() int { return ccmNonceSize }
func (c *swAESCCM) Overhead() int  { return c.tagSize }

func (c *swAESCCM) computeCBCMAC(nonce, plaintext, aad []byte) [16]byte {
	const l = 15 - ccmNonceSize // 3
	var b0 [16]byte
	flags := byte(((c.tagSize - 2) / 2) << 3)
	flags |= byte(l - 1)
	if len(aad) > 0 {
		flags |= 0x40
	}
	b0[0] = flags
	copy(b0[1:1+ccmNonceSize], nonce)
	pLen := uint32(len(plaintext))
	b0[13] = byte(pLen >> 16)
	b0[14] = byte(pLen >> 8)
	b0[15] = byte(pLen)

	var x [16]byte
	c.block.Encrypt(x[:], b0[:])

	if len(aad) > 0 {
		var blk [16]byte
		var off int
		if len(aad) < 0xff00 {
			binary.BigEndian.PutUint16(blk[:2], uint16(len(aad)))
			off = 2
		} else {
			blk[0] = 0xff
			blk[1] = 0xfe
			binary.BigEndian.PutUint32(blk[2:6], uint32(len(aad)))
			off = 6
		}
		rem := aad
		for len(rem) > 0 {
			n := copy(blk[off:], rem)
			rem = rem[n:]
			off += n
			if off == 16 {
				for i := 0; i < 16; i++ {
					x[i] ^= blk[i]
				}
				c.block.Encrypt(x[:], x[:])
				blk = [16]byte{}
				off = 0
			}
		}
		if off > 0 {
			for i := 0; i < 16; i++ {
				x[i] ^= blk[i]
			}
			c.block.Encrypt(x[:], x[:])
		}
	}

	rem := plaintext
	for len(rem) >= 16 {
		for i := 0; i < 16; i++ {
			x[i] ^= rem[i]
		}
		c.block.Encrypt(x[:], x[:])
		rem = rem[16:]
	}
	if len(rem) > 0 {
		for i := 0; i < len(rem); i++ {
			x[i] ^= rem[i]
		}
		c.block.Encrypt(x[:], x[:])
	}
	return x
}

func (c *swAESCCM) ctrCrypt(dst, src, nonce []byte) [16]byte {
	const l = 15 - ccmNonceSize // 3
	var a0 [16]byte
	a0[0] = byte(l - 1)
	copy(a0[1:1+ccmNonceSize], nonce)

	var s0 [16]byte
	c.block.Encrypt(s0[:], a0[:])

	var ctr [16]byte
	copy(ctr[:], a0[:])
	var ks [16]byte
	var counter uint32 = 1
	for off := 0; off < len(src); off += 16 {
		ctr[13] = byte(counter >> 16)
		ctr[14] = byte(counter >> 8)
		ctr[15] = byte(counter)
		c.block.Encrypt(ks[:], ctr[:])
		n := len(src) - off
		if n > 16 {
			n = 16
		}
		for i := 0; i < n; i++ {
			dst[off+i] = src[off+i] ^ ks[i]
		}
		counter++
	}
	return s0
}

func (c *swAESCCM) Seal(dst, nonce, plaintext, additionalData []byte) []byte {
	if len(nonce) != ccmNonceSize {
		panic("zx279133sec: incorrect nonce length given to CCM")
	}
	if uint64(len(plaintext)) >= 1<<24 {
		panic("zx279133sec: plaintext too large for 12-byte nonce CCM")
	}
	ret, out := sliceForAppend(dst, len(plaintext)+c.tagSize)
	if inexactOverlap(out, plaintext) {
		panic("zx279133sec: invalid buffer overlap")
	}
	mac := c.computeCBCMAC(nonce, plaintext, additionalData)
	s0 := c.ctrCrypt(out[:len(plaintext)], plaintext, nonce)
	for i := 0; i < c.tagSize; i++ {
		out[len(plaintext)+i] = mac[i] ^ s0[i]
	}
	return ret
}

func (c *swAESCCM) Open(dst, nonce, ciphertext, additionalData []byte) ([]byte, error) {
	if len(nonce) != ccmNonceSize {
		panic("zx279133sec: incorrect nonce length given to CCM")
	}
	if len(ciphertext) < c.tagSize {
		return nil, ErrAuthFailed
	}
	pLen := len(ciphertext) - c.tagSize
	if uint64(pLen) >= 1<<24 {
		return nil, ErrAuthFailed
	}
	ret, out := sliceForAppend(dst, pLen)
	if inexactOverlap(out, ciphertext) {
		panic("zx279133sec: invalid buffer overlap")
	}
	ct := ciphertext[:pLen]
	tag := ciphertext[pLen:]
	s0 := c.ctrCrypt(out, ct, nonce)
	mac := c.computeCBCMAC(nonce, out, additionalData)
	var expTag [16]byte
	for i := 0; i < c.tagSize; i++ {
		expTag[i] = mac[i] ^ s0[i]
	}
	if subtle.ConstantTimeCompare(expTag[:c.tagSize], tag) != 1 {
		clear(out)
		return nil, ErrAuthFailed
	}
	return ret, nil
}
