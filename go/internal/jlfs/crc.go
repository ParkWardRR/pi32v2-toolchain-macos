// SPDX-License-Identifier: BlueOak-1.0.0

package jlfs

// CRC16 is JieLi's `jl_crc16`: CRC-16/XMODEM — polynomial 0x1021, initial
// value 0, not reflected, no final xor.
//
// Every structure in a JLFS image carries one, and checking it is what lets
// this package tell "an entry list lives here" from "these 32 bytes happen to
// be readable as an entry". Without that check a walk over arbitrary bytes
// produces a plausible-looking table of members that do not exist.
func CRC16(data []byte) uint16 {
	var crc uint16
	for _, b := range data {
		crc ^= uint16(b) << 8
		for range 8 {
			if crc&0x8000 != 0 {
				crc = (crc << 1) ^ 0x1021
			} else {
				crc <<= 1
			}
		}
	}
	return crc
}

// Enc applies JieLi's "ENC" cipher: a XOR against the keystream of an LFSR
// seeded with `key`. It is its own inverse, so one function both scrambles
// and descrambles.
//
// The LFSR uses the same 0x1021 polynomial as the CRC, which is why a
// scrambled header and a plaintext one can both look like noise. Only the
// header CRC distinguishes them.
func Enc(data []byte, key uint16) []byte {
	out := make([]byte, len(data))
	for i, b := range data {
		out[i] = b ^ byte(key&0xFF)
		if key&0x8000 != 0 {
			key = (key << 1) ^ 0x1021
		} else {
			key <<= 1
		}
	}
	return out
}

// DefaultKey is the seed JieLi's own tools use for the structures this
// package reads. The app area is keyed by the per-part chipkey instead, which
// is why an app-area payload's CRC does not check out against a plain read.
const DefaultKey uint16 = 0xFFFF
