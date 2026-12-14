// SPDX-License-Identifier: BlueOak-1.0.0

package main

import "testing"

// The CPU sweep's numbers are read out of a human-readable report. That is
// normally a mistake, and it is only acceptable because the parse is pinned
// here against the real output format -- including the two columns that
// previously fooled it.
//
// This fixture pins the FORMAT, not the counters. The values below are a
// frozen snapshot and are deliberately not updated when the sweep's verdicts
// change: nothing here re-runs the sweep, so this test cannot notice. It did
// not, either -- `holes` and `forced2` below are stale by 3,670,016 encodings,
// and the README quoted them for several releases because this looked like a
// measurement. The real counters are pinned in Rust, by
// `the_published_verdict_counts_are_what_the_sweep_produces` in
// crates/pi32v2-dis/src/sweep.rs, which actually sweeps all 2^32.
const cpuReport = `pi32v2 encoding-space sweep
  spec            e1bd0707874b77b759401555d24839ad43af1267
  forms           322
  halfword 0      0x0000..0x10000 (all)
  halfword 1      0x0000..0x10000 (all)
  halfword 2      held at 0; 0 forms constrain it, so the swept
                  space is the ISA's complete decision space
  threads         10
  neon            true

  encodings       4294967296
  elapsed         1.714s
  rate            2505.8 M encodings/s

  VERDICTS
    not an instruction     1123971072   26.17%
    forced 2-byte         2962620416   68.98%
    forced 4-byte          205075968    4.77%
    forced 6-byte            1333760    0.03%
    decided by tiebreak       1966080    0.05%
      widths differ; SLEIGH's most-constrained-pattern rule picks
      one. Determined, but by the rule rather than by the bits --
    UNDETERMINED                    0    0.00%

  FORM REACHABILITY
    reachable                     321 of 322
    unreachable                     1
      [299] sub            pi32v2_ins_para_arithops.sinc:11
`

func TestParseCPUSweepReadsEveryCounter(t *testing.T) {
	r, err := parseCPUSweep(cpuReport)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name      string
		got, want uint64
	}{
		{"encodings", r.Encodings, 4294967296},
		{"holes", r.Holes, 1123971072},
		{"forced2", r.Forced2, 2962620416},
		{"forced4", r.Forced4, 205075968},
		{"forced6", r.Forced6, 1333760},
		{"tiebreak", r.Tiebreak, 1966080},
		{"ambiguous", r.Ambiguous, 0},
	} {
		if c.got != c.want {
			t.Errorf("%s: got %d, want %d", c.name, c.got, c.want)
		}
	}
	// "reachable 321 of 322": the count is the *first* number on the line.
	// Taking the last one reported 322 and failed the cross-check against a
	// GPU that was right.
	if r.Reached != 321 {
		t.Errorf("reached: got %d, want 321", r.Reached)
	}
	if r.Forms != 322 {
		t.Errorf("forms: got %d, want 322", r.Forms)
	}
	if len(r.Unreached) != 1 || r.Unreached[0] != 299 {
		t.Errorf("unreached: got %v, want [299]", r.Unreached)
	}
	if r.Seconds != 1.714 {
		t.Errorf("seconds: got %v, want 1.714", r.Seconds)
	}
}

func TestParseCPUSweepIsNotFooledByThePercentageColumn(t *testing.T) {
	// A verdict line ends in a percentage. If that were parsed as the count,
	// every total would be wrong by orders of magnitude and the cross-check
	// would fail for the wrong reason.
	r, err := parseCPUSweep("  encodings       1000\n    not an instruction     250   25.00%\n")
	if err != nil {
		t.Fatal(err)
	}
	if r.Holes != 250 {
		t.Errorf("holes: got %d, want 250", r.Holes)
	}
}

func TestParseCPUSweepRejectsOutputItCannotRead(t *testing.T) {
	// Silently returning zeroes would make a broken sweep look like a clean
	// one that found nothing.
	if _, err := parseCPUSweep("pi32d: no such option\n"); err == nil {
		t.Error("expected an error for unparseable output")
	}
}

const gpuReport = `device=Apple M4
hw0_lo=0
hw0_hi=65536
encodings=4294967296
holes=1123971072
forced2=2962620416
forced4=205075968
forced6=1333760
tiebreak=1966080
ambiguous=0
forms=322
reached=321
seconds=0.494
rate_m_per_s=8691.5
witnesses_found=0
unreached=299
`

func TestParseGPUSweepReadsEveryCounter(t *testing.T) {
	r, err := parseGPUSweep(gpuReport)
	if err != nil {
		t.Fatal(err)
	}
	if r.Device != "Apple M4" {
		t.Errorf("device: got %q", r.Device)
	}
	if r.Encodings != 4294967296 || r.Holes != 1123971072 || r.Forced2 != 2962620416 {
		t.Errorf("counters misparsed: %+v", r)
	}
	if r.Reached != 321 || r.Forms != 322 {
		t.Errorf("reachability misparsed: %d of %d", r.Reached, r.Forms)
	}
	if len(r.Unreached) != 1 || r.Unreached[0] != 299 {
		t.Errorf("unreached: got %v, want [299]", r.Unreached)
	}
}

func TestParseGPUSweepRejectsOutputItCannotRead(t *testing.T) {
	if _, err := parseGPUSweep("no Metal device\n"); err == nil {
		t.Error("expected an error for unparseable output")
	}
}

// The whole point of running both implementations is that a difference is
// loud. These pin that down.
func TestMismatchReportsDifferingCounters(t *testing.T) {
	a := &sweepResult{Encodings: 100, Holes: 10, Forced2: 90, Reached: 5}
	b := &sweepResult{Encodings: 100, Holes: 11, Forced2: 89, Reached: 5}
	diffs := mismatch(a, b, true)
	if len(diffs) != 2 {
		t.Errorf("expected 2 differences, got %d: %v", len(diffs), diffs)
	}
}

func TestMismatchIsSilentWhenTheyAgree(t *testing.T) {
	a := &sweepResult{Encodings: 100, Holes: 10, Forced2: 90, Reached: 5}
	b := &sweepResult{Encodings: 100, Holes: 10, Forced2: 90, Reached: 5}
	if diffs := mismatch(a, b, true); len(diffs) != 0 {
		t.Errorf("expected no differences, got %v", diffs)
	}
}

func TestReachabilityIsOnlyComparedForAFullSweep(t *testing.T) {
	// Over a sub-range, "unreached" means "not reached here", and pi32d
	// declines to report it at all. Comparing it would fail on a difference
	// that is not one -- which it did, before this distinction existed.
	a := &sweepResult{Encodings: 100, Reached: 321}
	b := &sweepResult{Encodings: 100, Reached: 0}
	if diffs := mismatch(a, b, false); len(diffs) != 0 {
		t.Errorf("sub-range sweep compared reachability: %v", diffs)
	}
	if diffs := mismatch(a, b, true); len(diffs) != 1 {
		t.Errorf("full sweep must compare reachability, got %v", diffs)
	}
}

func TestParseHexAcceptsBothNotations(t *testing.T) {
	for _, c := range []struct {
		in   string
		want uint64
	}{
		{"0", 0}, {"0x0", 0}, {"0xff00", 0xff00}, {"0X10000", 0x10000},
		{"65536", 65536}, {"0xffff", 0xffff},
	} {
		got, err := parseHex(c.in)
		if err != nil {
			t.Errorf("%s: %v", c.in, err)
			continue
		}
		if got != c.want {
			t.Errorf("%s: got %#x, want %#x", c.in, got, c.want)
		}
	}
	if _, err := parseHex("banana"); err == nil {
		t.Error("expected an error for a non-number")
	}
}
