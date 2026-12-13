// SPDX-License-Identifier: BlueOak-1.0.0

package jlfs

import (
	"encoding/binary"
	"fmt"
)

// The compressed-member codec.
//
// JieLi marks a compressed member with attribute bit 6 and then stops: the
// vendor's own unpacker records `compressed = True` and extracts the stored
// bytes unchanged, so there is no reference decompressor to borrow. The codec
// was identified from the SPL's own decompressor — literal runs, a
// {distance,length} match path, an extended-length loop accumulating 0xFF
// bytes, and an overlapping match copy — which is the LZ4 block format.
//
// It is not one LZ4 stream, which is why a naive single-stream attempt stops
// partway through and looks like a codec mismatch. The payload is a 32-byte
// descriptor followed by a chain of separately-sized blocks:
//
//	0x00  u32  checksum
//	0x04  u32  total uncompressed size
//	0x08  u32  RAM load address
//	0x0c  u32  zero
//	0x10  16s  name, NUL-padded
//	0x20  ...  the first block descriptor; the chain starts here
//
// and each block descriptor is:
//
//	+0x00 u32  compressed size of this block
//	+0x04 u32  uncompressed size of this block (0x1000, less for the last)
//	+0x08 ...  the LZ4 block itself
//
// The blocks are *linked*: a block's matches reach back into earlier blocks'
// output, so every block must be decoded with the whole output so far still
// addressable. Handing each block a fresh buffer fails at the first
// cross-block match, which is how the linkage was found.

// BlobHeaderSize is the descriptor in front of a compressed payload.
const BlobHeaderSize = 0x20

// BlockDescSize is the per-block descriptor inside the chain.
const BlockDescSize = 8

// BlobHeader describes a compressed payload as a whole.
type BlobHeader struct {
	Checksum uint32
	Size     uint32 // total uncompressed size
	LoadAddr uint32 // where the SPL loads it in RAM
	Zero     uint32
	Name     string
}

// Block is one decoded link of the chain, for reporting.
type Block struct {
	DescOff  int    // where this block's 8-byte descriptor is
	CompSize uint32 // stored bytes
	RawSize  uint32 // bytes it expands to
}

// ParseBlobHeader reads the 32-byte descriptor at the start of a compressed
// payload.
func ParseBlobHeader(blob []byte) (BlobHeader, error) {
	var h BlobHeader
	if len(blob) < BlobHeaderSize+BlockDescSize {
		return h, fmt.Errorf("only %d bytes: too short for a compressed "+
			"payload's 32-byte header and first block descriptor", len(blob))
	}
	h = BlobHeader{
		Checksum: binary.LittleEndian.Uint32(blob[0x00:0x04]),
		Size:     binary.LittleEndian.Uint32(blob[0x04:0x08]),
		LoadAddr: binary.LittleEndian.Uint32(blob[0x08:0x0c]),
		Zero:     binary.LittleEndian.Uint32(blob[0x0c:0x10]),
		Name:     cstr(blob[0x10:0x20]),
	}
	return h, nil
}

// Decompress decodes a compressed member: header, block chain, and all.
//
// It returns an error unless the decoded length is exactly the size the
// header states. That strictness is the point — this codec was inferred
// rather than documented, and a decoder that returns a short or over-long
// buffer while reporting success would reintroduce the failure this whole
// package exists to prevent: a confident answer drawn from bytes that are not
// the content.
func Decompress(blob []byte) ([]byte, BlobHeader, []Block, error) {
	h, err := ParseBlobHeader(blob)
	if err != nil {
		return nil, h, nil, err
	}
	if h.Size == 0 || h.Size > maxDecoded {
		return nil, h, nil, fmt.Errorf("header claims %d uncompressed bytes, "+
			"which is not a plausible payload size; this is probably not a "+
			"compressed payload", h.Size)
	}

	out := make([]byte, 0, h.Size)
	var blocks []Block
	pos := BlobHeaderSize
	for pos+BlockDescSize <= len(blob) && uint32(len(out)) < h.Size {
		csize := binary.LittleEndian.Uint32(blob[pos : pos+4])
		rsize := binary.LittleEndian.Uint32(blob[pos+4 : pos+8])
		desc := pos
		pos += BlockDescSize
		if csize == 0 || uint64(pos)+uint64(csize) > uint64(len(blob)) {
			return nil, h, blocks, fmt.Errorf(
				"block %d: descriptor at %#x gives a compressed size of %d, which "+
					"runs past the end of a %d-byte payload — the chain is not "+
					"laid out as expected from here",
				len(blocks), desc, csize, len(blob))
		}
		before := len(out)
		out, err = lz4Block(blob[pos:pos+int(csize)], out, before+int(rsize))
		if err != nil {
			return nil, h, blocks, fmt.Errorf("block %d at %#x: %w", len(blocks), pos, err)
		}
		if produced := len(out) - before; produced != int(rsize) {
			return nil, h, blocks, fmt.Errorf(
				"block %d at %#x: produced %d bytes, its descriptor says %d",
				len(blocks), pos, produced, rsize)
		}
		blocks = append(blocks, Block{DescOff: desc, CompSize: csize, RawSize: rsize})
		pos += int(csize)
	}

	if uint32(len(out)) != h.Size {
		return nil, h, blocks, fmt.Errorf(
			"decoded %d bytes from %d blocks; the header says %d. The structure "+
				"parsed but the payload did not come out whole, so nothing read "+
				"out of it would be trustworthy",
			len(out), len(blocks), h.Size)
	}
	return out, h, blocks, nil
}

// maxDecoded bounds what a header may claim, so a wrong offset cannot ask for
// an allocation the size of the address space before failing.
const maxDecoded = 256 << 20

// lz4Block decodes one LZ4 block, appending to `out` and using everything
// already in it as the match dictionary.
//
// `want` counts TOTAL output across the chain, not this block's share.
//
// It rejects any malformed sequence rather than producing what it can. That
// is deliberate: a wrong offset or a wrong codec yields implausible lengths
// almost immediately, so failing loudly is what distinguishes "not compressed
// here" from "compressed here".
func lz4Block(src, out []byte, want int) ([]byte, error) {
	i, n := 0, len(src)
	for i < n {
		token := src[i]
		i++

		// Literals.
		lit := int(token >> 4)
		if lit == 15 {
			for {
				if i >= n {
					return out, fmt.Errorf("truncated literal-length extension")
				}
				b := src[i]
				i++
				lit += int(b)
				if b != 0xFF {
					break
				}
			}
		}
		if i+lit > n {
			return out, fmt.Errorf("literal run of %d overruns the block at %d", lit, i)
		}
		out = append(out, src[i:i+lit]...)
		i += lit

		// A block may legitimately end on a literal run with no match.
		if i >= n || len(out) >= want {
			break
		}

		// Match.
		if i+2 > n {
			return out, fmt.Errorf("truncated match offset at %d", i)
		}
		offset := int(src[i]) | int(src[i+1])<<8
		i += 2
		if offset == 0 {
			return out, fmt.Errorf("zero match offset at %d (not LZ4 here)", i-2)
		}
		if offset > len(out) {
			return out, fmt.Errorf("match offset %d at %d reaches before the start "+
				"of output (%d bytes so far)", offset, i-2, len(out))
		}

		mlen := int(token & 0x0F)
		if mlen == 15 {
			for {
				if i >= n {
					return out, fmt.Errorf("truncated match-length extension")
				}
				b := src[i]
				i++
				mlen += int(b)
				if b != 0xFF {
					break
				}
			}
		}
		mlen += 4 // LZ4 minmatch

		// Byte at a time: an overlapping copy is legal and common here
		// (offset 1 repeats a byte to fill a run), so this cannot be a slice
		// copy and cannot use copy().
		start := len(out) - offset
		for k := range mlen {
			out = append(out, out[start+k])
		}

		if len(out) >= want {
			break
		}
	}
	return out, nil
}

// LooksCompressed reports whether a payload is a compressed one, by walking
// its block chain without decoding any of it.
//
// This exists so `cat` can decode a payload that carries no compression flag
// but is plainly compressed anyway — the updaters inside `ota.bin` arrive that
// way, as standalone blobs with no JLFS entry of their own to hold a flag.
//
// The test is structural rather than statistical: the descriptors must tile
// the payload exactly from the end of the header to the end of the data, and
// their uncompressed sizes must sum to exactly the total the header states.
// Comparing sizes does not work, and was the first thing tried —
// `uart_update.bin` stores 17,827 bytes and decodes to 17,676, because its
// blocks are incompressible and each one still pays for a token and a
// descriptor. A codec that can expand its input cannot be recognised by its
// output being smaller.
func LooksCompressed(blob []byte) bool {
	h, err := ParseBlobHeader(blob)
	if err != nil || h.Zero != 0 || h.Size == 0 || h.Size > maxDecoded {
		return false
	}
	var total uint64
	pos := BlobHeaderSize
	for blocks := 0; blocks < maxBlocks; blocks++ {
		if pos+BlockDescSize > len(blob) {
			return false
		}
		csize := binary.LittleEndian.Uint32(blob[pos : pos+4])
		rsize := binary.LittleEndian.Uint32(blob[pos+4 : pos+8])
		if csize == 0 || rsize == 0 || rsize > maxBlockSize {
			return false
		}
		pos += BlockDescSize
		if uint64(pos)+uint64(csize) > uint64(len(blob)) {
			return false
		}
		pos += int(csize)
		total += uint64(rsize)
		if total > uint64(h.Size) {
			return false
		}
		if total == uint64(h.Size) {
			// The chain accounts for the whole stated size. Whatever follows
			// has to be nothing, or the 0xFF a container pads a member out to
			// its alignment with.
			return isPad(blob[pos:])
		}
	}
	return false
}

// maxBlocks caps a chain walk. At 0x1000 bytes a block this covers any
// payload maxDecoded allows, and it makes the walk terminate on a wrong
// offset rather than on running out of file.
const maxBlocks = maxDecoded / 0x1000

// maxBlockSize bounds one block's uncompressed size. Observed payloads use
// 0x1000 throughout with a short final block; this leaves headroom without
// letting a garbage descriptor through.
const maxBlockSize = 0x10000

// isPad reports whether a tail is short enough, and uniform enough, to be the
// alignment padding a container writes after a member rather than content the
// chain failed to account for.
func isPad(tail []byte) bool {
	if len(tail) >= 32 {
		return false
	}
	for _, b := range tail {
		if b != 0xFF && b != 0x00 {
			return false
		}
	}
	return true
}
