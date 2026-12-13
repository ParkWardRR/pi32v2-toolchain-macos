// SPDX-License-Identifier: BlueOak-1.0.0

package derive

import "sort"

// A form's halfword-0 mask has to be exact. Too narrow and one instruction
// becomes dozens of near-duplicate forms; too wide and the form claims
// encodings that are a different instruction, or none at all.
//
// The members of a form are the halfword-0 values that render the same way,
// and the mask is whichever bits they all agree on. That is only a valid form
// if the members are *every* combination of the disagreeing bits — a complete
// hypercube. 512 members over 9 varying bits is one form; 500 members over 9
// varying bits is not, and treating it as one would claim 12 encodings that
// belong to something else.
//
// So the member set is decomposed into maximal complete subcubes, and each
// subcube becomes its own form.

// Cube is a set of halfword-0 values sharing fixed bits, with the remaining
// bits free in every combination.
type Cube struct {
	// Mask marks the fixed bits; Value gives them.
	Mask, Value uint16
	// Free counts the unconstrained bits, so the cube has 1<<Free members.
	Free int
}

// Size is how many halfword-0 values the cube covers.
func (c Cube) Size() int { return 1 << c.Free }

// Contains reports membership.
func (c Cube) Contains(v uint16) bool { return v&c.Mask == c.Value }

// CoverCubes decomposes a set of halfword-0 values into complete subcubes
// that cover it exactly: every member is in some cube, and no cube contains a
// non-member.
//
// Greedy, largest-first. For each uncovered member it grows a cube by taking
// free bits one at a time, keeping a bit only if every value the enlarged
// cube would then contain is also a member. That is what guarantees
// exactness, and it is why the result can be trusted as a form's mask without
// a separate completeness check afterwards.
//
// The decomposition is not guaranteed minimal — finding the fewest subcubes
// is the classic set-cover problem and is not worth solving here, since a few
// extra forms cost nothing but a slightly longer table.
func CoverCubes(members []uint16) []Cube {
	in := make(map[uint16]bool, len(members))
	for _, m := range members {
		in[m] = true
	}
	remaining := make(map[uint16]bool, len(in))
	for m := range in {
		remaining[m] = true
	}

	// Deterministic order, so the generated table does not reshuffle between
	// runs for no reason.
	ordered := append([]uint16(nil), members...)
	sort.Slice(ordered, func(i, j int) bool { return ordered[i] < ordered[j] })

	var cubes []Cube
	for _, seed := range ordered {
		if !remaining[seed] {
			continue
		}
		c := Cube{Mask: 0xffff, Value: seed}
		// Freeing a low bit first tends to find the operand fields, which sit
		// low far more often than not.
		for b := 0; b < 16; b++ {
			trial := c
			trial.Mask &^= 1 << b
			trial.Value = seed & trial.Mask
			if cubeIsSubset(trial, in) {
				trial.Free = c.Free + 1
				c = trial
			}
		}
		for v := range remaining {
			if c.Contains(v) {
				delete(remaining, v)
			}
		}
		cubes = append(cubes, c)
	}

	sort.Slice(cubes, func(i, j int) bool {
		if cubes[i].Free != cubes[j].Free {
			return cubes[i].Free > cubes[j].Free
		}
		return cubes[i].Value < cubes[j].Value
	})
	return cubes
}

// cubeIsSubset reports whether every value the cube covers is a member.
func cubeIsSubset(c Cube, in map[uint16]bool) bool {
	free := freeBitsOf(c.Mask)
	for combo := 0; combo < 1<<len(free); combo++ {
		v := c.Value
		for i, b := range free {
			if combo&(1<<i) != 0 {
				v |= 1 << b
			}
		}
		if !in[v] {
			return false
		}
	}
	return true
}

func freeBitsOf(mask uint16) []int {
	var bits []int
	for b := 0; b < 16; b++ {
		if mask&(1<<b) == 0 {
			bits = append(bits, b)
		}
	}
	return bits
}
