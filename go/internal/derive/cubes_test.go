// SPDX-License-Identifier: BlueOak-1.0.0

package derive

import (
	"math/rand"
	"testing"
)

// Exactness is the property that matters: the cubes must cover every member
// and claim nothing else. A cube that over-reaches becomes a form that
// decodes encodings belonging to another instruction.
func checkExact(t *testing.T, members []uint16, cubes []Cube) {
	t.Helper()
	in := map[uint16]bool{}
	for _, m := range members {
		in[m] = true
	}
	covered := map[uint16]bool{}
	for _, c := range cubes {
		n := 0
		for v := 0; v < 1<<16; v++ {
			if !c.Contains(uint16(v)) {
				continue
			}
			n++
			if !in[uint16(v)] {
				t.Fatalf("cube mask=%#04x value=%#04x claims %#04x, which is not a member",
					c.Mask, c.Value, v)
			}
			covered[uint16(v)] = true
		}
		if n != c.Size() {
			t.Errorf("cube mask=%#04x says size %d but covers %d", c.Mask, c.Size(), n)
		}
	}
	for _, m := range members {
		if !covered[m] {
			t.Errorf("member %#04x was not covered", m)
		}
	}
}

func TestCoverCubesFindsOneCubeForAContiguousField(t *testing.T) {
	// Every value of a 4-bit field: exactly one cube, four bits free.
	var members []uint16
	for i := 0; i < 16; i++ {
		members = append(members, 0x2020|uint16(i))
	}
	cubes := CoverCubes(members)
	if len(cubes) != 1 {
		t.Fatalf("got %d cubes, want 1: %+v", len(cubes), cubes)
	}
	if cubes[0].Free != 4 || cubes[0].Mask != 0xfff0 || cubes[0].Value != 0x2020 {
		t.Errorf("cube = %+v, want mask 0xfff0 value 0x2020 free 4", cubes[0])
	}
	checkExact(t, members, cubes)
}

// The case this exists for: an almost-complete set must not become one cube.
// Dropping a single member has to shrink the cover rather than round up.
func TestCoverCubesRefusesToRoundUpAnIncompleteSet(t *testing.T) {
	var members []uint16
	for i := 0; i < 16; i++ {
		if i == 7 {
			continue // the hole
		}
		members = append(members, 0x2020|uint16(i))
	}
	cubes := CoverCubes(members)
	for _, c := range cubes {
		if c.Contains(0x2027) {
			t.Fatalf("cube %+v claims the excluded value 0x2027", c)
		}
	}
	checkExact(t, members, cubes)
	if len(cubes) == 1 {
		t.Error("15 of 16 values became a single cube, so the hole was swallowed")
	}
}

func TestCoverCubesHandlesSplitFields(t *testing.T) {
	// Free bits 0..3 and 12..15, fixed in between: one cube, eight bits free.
	var members []uint16
	for lo := 0; lo < 16; lo++ {
		for hi := 0; hi < 16; hi++ {
			members = append(members, uint16(hi<<12)|0x0770|uint16(lo))
		}
	}
	cubes := CoverCubes(members)
	if len(cubes) != 1 {
		t.Fatalf("got %d cubes, want 1", len(cubes))
	}
	if cubes[0].Free != 8 || cubes[0].Mask != 0x0ff0 {
		t.Errorf("cube = %+v, want mask 0x0ff0 free 8", cubes[0])
	}
	checkExact(t, members, cubes)
}

func TestCoverCubesOnDisjointRuns(t *testing.T) {
	var members []uint16
	for i := 0; i < 16; i++ {
		members = append(members, 0x1000|uint16(i))
		members = append(members, 0x9000|uint16(i))
	}
	cubes := CoverCubes(members)
	checkExact(t, members, cubes)
	// 0x1000 and 0x9000 differ in one bit, so this is really one 5-bit cube.
	if len(cubes) != 1 || cubes[0].Free != 5 {
		t.Errorf("got %d cubes %+v, want one with 5 free bits", len(cubes), cubes)
	}
}

func TestCoverCubesOnASingleValue(t *testing.T) {
	cubes := CoverCubes([]uint16{0xff04})
	if len(cubes) != 1 || cubes[0].Free != 0 || cubes[0].Mask != 0xffff {
		t.Fatalf("cube = %+v, want a fully constrained single value", cubes)
	}
	checkExact(t, []uint16{0xff04}, cubes)
}

func TestCoverCubesOnTheEmptySet(t *testing.T) {
	if got := CoverCubes(nil); len(got) != 0 {
		t.Errorf("got %d cubes for no members", len(got))
	}
}

// Exactness has to hold for arbitrary sets, not just tidy ones.
func TestCoverCubesIsExactOnRandomSets(t *testing.T) {
	rng := rand.New(rand.NewSource(11))
	for trial := 0; trial < 20; trial++ {
		seen := map[uint16]bool{}
		var members []uint16
		// Small sets over a small window, so the exactness check stays cheap
		// while still producing ragged shapes.
		base := uint16(rng.Intn(1<<16)) &^ 0x00ff
		for i := 0; i < 1+rng.Intn(40); i++ {
			v := base | uint16(rng.Intn(0x100))
			if !seen[v] {
				seen[v] = true
				members = append(members, v)
			}
		}
		cubes := CoverCubes(members)
		in := map[uint16]bool{}
		for _, m := range members {
			in[m] = true
		}
		covered := map[uint16]bool{}
		for _, c := range cubes {
			for v := 0; v < 1<<16; v++ {
				if c.Contains(uint16(v)) {
					if !in[uint16(v)] {
						t.Fatalf("trial %d: cube %+v claims non-member %#04x", trial, c, v)
					}
					covered[uint16(v)] = true
				}
			}
		}
		for _, m := range members {
			if !covered[m] {
				t.Fatalf("trial %d: member %#04x uncovered", trial, m)
			}
		}
	}
}

func TestCoverCubesIsDeterministic(t *testing.T) {
	members := []uint16{0x2020, 0x2021, 0x2022, 0x2023, 0x9000, 0x9001}
	a := CoverCubes(members)
	// Same set, different input order.
	b := CoverCubes([]uint16{0x9001, 0x2022, 0x2020, 0x9000, 0x2023, 0x2021})
	if len(a) != len(b) {
		t.Fatalf("got %d and %d cubes for the same set", len(a), len(b))
	}
	for i := range a {
		if a[i] != b[i] {
			t.Errorf("cube %d differs: %+v vs %+v", i, a[i], b[i])
		}
	}
}
