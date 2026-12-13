// SPDX-License-Identifier: BlueOak-1.0.0

// Package oracle runs llvm-mc as a bulk disassembly oracle.
//
// The cross-check in internal/xcheck compares whole listings produced by
// compiling C. That answers "do the two decoders agree on code a compiler
// emits", which is the right question for correctness but the wrong one for
// coverage: a compiler emits a few hundred distinct opcodes, and the
// specification has to cover 65536.
//
// This package asks the other question. It submits arbitrary candidate
// encodings — including ones no compiler would ever produce — and reports,
// for each one independently, whether the vendor's disassembler decoded it
// and how many bytes it consumed. That makes llvm-mc usable as an oracle over
// the whole opcode space rather than over a sample of it.
//
// # llvm-mc --disassemble reads one continuous byte stream
//
// This is the trap the whole package is built around, and it is not
// documented anywhere obvious. `llvm-mc --disassemble` does *not* restart
// decoding at each input line. Newlines are whitespace between hex bytes and
// nothing more; they survive only in diagnostics, as the line number a
// warning is reported against. Two bytes on one line and two on the next
// decode as a single four-byte instruction:
//
//	$ printf '0x10 0xee\n0x00 0x00\n' | llvm-mc --disassemble --show-encoding --triple=pi32v2
//		ifs (r0 > r0) {        ; encoding: [0x10,0xee,0x00,0x00]
//
// So "one probe per line" does not isolate probes, and the same line can get
// a different verdict depending on what precedes it — a decode that overruns
// a line boundary swallows the next probe's leading bytes, and the probe
// after it is never decoded at all. Any attribution scheme that assumes line
// independence silently reports the wrong instruction for those probes.
//
// # How probes are actually isolated
//
// Each probe is placed in a fixed-size slot, zero-padded. A run of zero bytes
// decodes as individual two-byte `nop`s, so once the decoder is inside the
// padding it advances two bytes at a time and necessarily lands exactly on
// the next slot boundary. The padding is wide enough (see [Runner.Pad]) that
// even a maximum-width instruction starting at the probe's last halfword ends
// inside it.
//
// That realignment is checked, not trusted. --show-encoding makes every
// decode state the bytes it consumed, and every warning carries a line and
// column that map back to an absolute byte offset, so [Parse] replays the
// whole stream from byte zero — consuming a decode's length or skipping one
// alignment unit per failure — and then asserts that every slot boundary was
// landed on exactly. If the stream ever fails to realign, that is an error
// rather than a guess, because a single missed boundary shifts every later
// verdict and turns the entire report into fiction.
package oracle

import (
	"bufio"
	"bytes"
	"fmt"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
)

// Decode is the oracle's verdict on a single probe.
type Decode struct {
	// Valid reports whether something decoded at the probe's first byte.
	// False means llvm-mc rejected the leading bytes.
	Valid bool
	// Len is how many bytes the instruction at the probe's first byte
	// consumed. Zero when Valid is false.
	Len int
	// Text is the disassembly, with llvm-mc's leading tabs and its trailing
	// `; encoding: [...]` comment stripped.
	Text string
}

// Mnemonic is the first whitespace-separated word of the disassembly, or ""
// for an invalid decode. pi32v2's vendor syntax is assignment-shaped
// (`r0 = r1 + r0`), so this is frequently a register rather than an opcode
// name; it is still a usable grouping key, and [Decode.Shape] is the better
// one.
func (d Decode) Mnemonic() string {
	f := strings.Fields(d.Text)
	if len(f) == 0 {
		return ""
	}
	return f[0]
}

// Shape is the disassembly with register numbers and immediates replaced by
// placeholders, so that encodings differing only in their operand fields
// collapse to one entry. `r0 = r1 + r0` and `r5 = r2 + r7` both become
// `r# = r# + r#`. This is the useful grouping key for a coverage report: it
// names the instruction form rather than one instance of it.
func (d Decode) Shape() string {
	return shapeRe.ReplaceAllStringFunc(d.Text, func(s string) string {
		if s[0] == 'r' || s[0] == 'R' {
			return s[:1] + "#"
		}
		return "#"
	})
}

// Registers, then hex literals, then decimal literals. Ordered so that `r12`
// is matched as a register and not as `r` followed by the number 12.
var shapeRe = regexp.MustCompile(`\b[rR]\d+\b|\b0[xX][0-9a-fA-F]+\b|-?\b\d+\b`)

// Runner invokes llvm-mc over a set of probes.
type Runner struct {
	// MC is the path to the llvm-mc binary.
	MC string
	// Triple is passed as --triple.
	Triple string
	// Align is the instruction alignment in bytes; a rejected encoding
	// advances by exactly this much.
	Align int
	// Probe is the number of bytes in each probe.
	Probe int
	// Pad is how many zero bytes follow each probe. It must be at least
	// MaxInsn - Align so that an instruction starting at the probe's last
	// halfword ends within the padding, leaving the rest of the padding to be
	// consumed as two-byte nops up to the slot boundary.
	Pad int
	// Batch is how many probes to submit per llvm-mc invocation.
	Batch int
}

// DefaultBatch keeps each invocation's input and output to a few megabytes
// while amortising process startup over enough probes that startup is not the
// bottleneck. Measured on an M-series Mac, llvm-mc sustains roughly 230,000
// six-byte probes per second.
const DefaultBatch = 1 << 16

// MaxInsn is the widest pi32v2 instruction, in bytes.
const MaxInsn = 6

// NewRunner returns a Runner configured for pi32v2's three-halfword probes.
//
// The padding is MaxInsn bytes rather than the minimum MaxInsn-Align, which
// costs nothing measurable and leaves a margin if a wider form is ever found.
func NewRunner(mc string) *Runner {
	return &Runner{MC: mc, Triple: "pi32v2", Align: 2, Probe: 6, Pad: MaxInsn, Batch: DefaultBatch}
}

// SlotSize is the stride between consecutive probes in the submitted stream.
func (r *Runner) SlotSize() int { return r.Probe + r.Pad }

// Run submits every probe and returns one Decode per probe, in order. Each
// probe must be exactly Runner.Probe bytes.
func (r *Runner) Run(probes [][]byte) ([]Decode, error) {
	if r.Pad < MaxInsn-r.Align {
		return nil, fmt.Errorf("padding of %d bytes cannot guarantee realignment; need at least %d",
			r.Pad, MaxInsn-r.Align)
	}
	batch := r.Batch
	if batch <= 0 {
		batch = DefaultBatch
	}
	out := make([]Decode, 0, len(probes))
	for lo := 0; lo < len(probes); lo += batch {
		hi := min(lo+batch, len(probes))
		got, err := r.runBatch(probes[lo:hi])
		if err != nil {
			return nil, fmt.Errorf("probes %d..%d: %w", lo, hi, err)
		}
		out = append(out, got...)
	}
	return out, nil
}

func (r *Runner) runBatch(probes [][]byte) ([]Decode, error) {
	slot := r.SlotSize()
	var in bytes.Buffer
	in.Grow(len(probes) * (slot*5 + 1))
	line := make([]byte, slot)
	for _, p := range probes {
		if len(p) != r.Probe {
			return nil, fmt.Errorf("probe is %d bytes, want %d", len(p), r.Probe)
		}
		// One slot per input line. Lines carry no decoding meaning, but
		// keeping the mapping one-to-one makes a warning's line number
		// enough to locate its slot.
		copy(line, p)
		for i := r.Probe; i < slot; i++ {
			line[i] = 0
		}
		writeHexLine(&in, line)
	}

	cmd := exec.Command(r.MC, "--disassemble", "--show-encoding", "--triple="+r.Triple)
	cmd.Stdin = &in
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	// llvm-mc exits non-zero whenever it emitted a warning, which here is the
	// normal case: most of the encoding space is not instructions. The exit
	// status carries no information this caller wants, and the accounting
	// check in Parse is what actually validates the run.
	_ = cmd.Run()

	return Parse(stdout.Bytes(), stderr.Bytes(), len(probes), slot, r.Align)
}

func writeHexLine(b *bytes.Buffer, p []byte) {
	for i, by := range p {
		if i > 0 {
			b.WriteByte(' ')
		}
		b.WriteString("0x")
		b.WriteByte(hexDigit[by>>4])
		b.WriteByte(hexDigit[by&0xf])
	}
	b.WriteByte('\n')
}

const hexDigit = "0123456789abcdef"

// hexBytesPerCol is the width of one `0xNN ` token in the submitted hex, used
// to turn a warning's column into a byte offset within its line. Writing the
// input is this package's own job, so the width is known exactly rather than
// inferred.
const hexBytesPerCol = 5

var (
	encRe  = regexp.MustCompile(`^\s*(.*?)\s*; encoding: \[([^\]]*)\]\s*$`)
	warnRe = regexp.MustCompile(`^<stdin>:(\d+):(\d+): warning: `)
)

// Parse replays one llvm-mc invocation as a single byte stream and returns
// the verdict at each slot boundary.
//
// nslots probes were submitted, each occupying slot bytes, and a rejected
// encoding advances by align. See the package comment for why the stream is
// replayed globally rather than attributed per line, and why a realignment
// failure is fatal.
func Parse(stdout, stderr []byte, nslots, slot, align int) ([]Decode, error) {
	if align <= 0 || slot <= 0 {
		return nil, fmt.Errorf("slot and alignment must be positive, got %d and %d", slot, align)
	}

	// Absolute byte offsets llvm-mc tried to decode and could not. Line and
	// column are 1-based; the slot-per-line layout makes the arithmetic
	// exact.
	failed := map[int]bool{}
	sc := bufio.NewScanner(bytes.NewReader(stderr))
	sc.Buffer(make([]byte, 0, 1<<16), 1<<20)
	for sc.Scan() {
		m := warnRe.FindSubmatch(sc.Bytes())
		if m == nil {
			continue // the echoed source line and the caret under it
		}
		line, err := strconv.Atoi(string(m[1]))
		if err != nil {
			return nil, fmt.Errorf("unparsable warning line number %q", m[1])
		}
		col, err := strconv.Atoi(string(m[2]))
		if err != nil {
			return nil, fmt.Errorf("unparsable warning column %q", m[2])
		}
		if (col-1)%hexBytesPerCol != 0 {
			return nil, fmt.Errorf("warning at <stdin>:%d:%d is not on a byte boundary; "+
				"llvm-mc's diagnostic format is not what this parser assumes", line, col)
		}
		failed[(line-1)*slot+(col-1)/hexBytesPerCol] = true
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("reading llvm-mc stderr: %w", err)
	}

	// Every successful decode, in stream order.
	type dec struct {
		n    int
		text string
	}
	var decs []dec
	sc = bufio.NewScanner(bytes.NewReader(stdout))
	sc.Buffer(make([]byte, 0, 1<<16), 1<<20)
	for sc.Scan() {
		line := sc.Text()
		if strings.TrimSpace(line) == "" {
			continue
		}
		m := encRe.FindStringSubmatch(line)
		if m == nil {
			return nil, fmt.Errorf("llvm-mc stdout line has no encoding comment: %q "+
				"(is --show-encoding supported by this build?)", line)
		}
		decs = append(decs, dec{n: len(strings.Split(m[2], ",")), text: m[1]})
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("reading llvm-mc stdout: %w", err)
	}

	// Replay the stream from byte zero, recording only what happens at slot
	// boundaries. Everything between boundaries is padding or the tail of the
	// probe, and belongs to no probe's verdict.
	out := make([]Decode, nslots)
	seen := make([]bool, nslots)
	total := nslots * slot
	off, next := 0, 0
	for off < total {
		slotIdx, inSlot := off/slot, off%slot

		if failed[off] {
			if inSlot == 0 {
				out[slotIdx] = Decode{} // rejected at the probe's first byte
				seen[slotIdx] = true
			}
			off += align
			continue
		}
		if next >= len(decs) {
			return nil, fmt.Errorf("llvm-mc output ends at byte %d of %d: offset %d was neither "+
				"decoded nor reported as invalid", off, total, off)
		}
		d := decs[next]
		next++
		if inSlot == 0 {
			out[slotIdx] = Decode{Valid: true, Len: d.n, Text: d.text}
			seen[slotIdx] = true
		}
		off += d.n
	}
	if off != total {
		return nil, fmt.Errorf("stream replay ended at byte %d, expected %d: the last decode "+
			"overran the input", off, total)
	}
	if next != len(decs) {
		return nil, fmt.Errorf("llvm-mc produced %d decodes but the replay consumed %d",
			len(decs), next)
	}
	// The realignment guarantee, checked rather than assumed. A probe whose
	// first byte was never a decode boundary has no verdict, and reporting
	// one anyway is how a whole run turns into fiction.
	for i, ok := range seen {
		if !ok {
			return nil, fmt.Errorf("probe %d (byte %d) was never reached as an instruction "+
				"boundary: the zero padding did not realign the stream", i, i*slot)
		}
	}
	return out, nil
}
