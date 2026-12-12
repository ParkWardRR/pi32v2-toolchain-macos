// SPDX-License-Identifier: BlueOak-1.0.0
//
// Exhaustive pi32v2 encoding-space sweep, on the GPU.
//
// The grid is two-dimensional: one thread per (halfword-0, halfword-1 chunk)
// pair, each thread sweeping `hw1PerThread` consecutive halfword-1 values.
// Sweeping halfword 2 is unnecessary -- no form in the specification
// constrains it -- so these 2^32 encodings are the ISA's complete decision
// space, not a sample.
//
// A one-dimensional grid of 65536 threads, each looping over all 65536
// halfword-1 values, was the obvious first version and ran no faster than
// ten CPU threads. Two reasons, both about occupancy rather than arithmetic:
// 65536 work items is too few to fill the machine, and the `anyHw0`
// early-out makes lanes within a SIMD group take wildly different amounts of
// time while they execute in lockstep, so a group costs whatever its slowest
// lane costs. Splitting halfword 1 across threads fixes both.
//
// This kernel must agree with `classify` in crates/pi32v2-dis/src/sweep.rs
// everywhere. That is not a hope: `pi32d --sweep --verify` runs both over the
// same range and compares, and the Go CLI's `sweep` subcommand does it as a
// matter of course. The Rust side is the reference; if they differ, this is
// wrong.
//
// The tables come from `pi32v2_isa::export::blob`, which serialises the very
// tables the Rust decoder uses, so the two cannot drift apart.

#include <metal_stdlib>
using namespace metal;

// Mirrors the `forms[]` record in pi32v2_isa::export. Twelve 32-bit words,
// every field widened to `uint` so that Rust's and Metal's alignment rules
// cannot disagree about the layout.
struct GForm {
    uint m0, m1, m2;
    uint v0, v1, v2;
    uint len;
    uint spec;
    uint extraOff, extraLen;
    uint guardOff, guardLen;
};

struct GExtra {
    uint token, lo, hi, isSigned, cmp;
    int  value;
};

struct GGuard {
    uint altOff, altLen;
};

struct GAlt {
    uint m0, m1, m2;
    uint v0, v1, v2;
};

struct GParams {
    uint nForms;
    uint bucketLo;
    uint bucketBits;
    uint bucketCount;
    uint hw0Lo;        // inclusive
    uint hw0Hi;        // exclusive
    uint witnessCap;
    uint hw1PerThread; // halfword-1 values each thread sweeps
};

// Verdict tallies, one set per thread. 65536 encodings per thread fits a
// uint with room to spare; the host widens to 64 bits when reducing.
struct GStats {
    uint holes;
    uint forced2;
    uint forced4;
    uint forced6;
    uint tiebreak;
    uint ambiguous;
};

struct GWitness {
    uint hw0;
    uint hw1;
    uint chosen;
    uint other;
};

// ExtraCmp, in the order the Rust enum declares it.
enum : uint { CMP_NE = 0, CMP_LT = 1, CMP_LE = 2, CMP_GT = 3, CMP_GE = 4 };

// Words needed for the per-thread reachability bitmap. Sized for 512 forms
// against the specification's 322, so adding forms upstream does not
// silently truncate it; the host checks the real count fits.
#define MAX_REACHED_WORDS 16

// Extracts a token field, sign-extending when the specification says the
// field is signed. Mirrors `extras_hold` in pi32v2-dis.
static inline int fieldValue(thread const uint *hw, const GExtra e)
{
    uint width = e.hi - e.lo + 1;
    uint mask  = (width >= 32) ? 0xFFFFFFFFu : ((1u << width) - 1u);
    uint raw   = (hw[e.token] >> e.lo) & mask;
    if (e.isSigned != 0 && width < 32 && (raw & (1u << (width - 1))) != 0) {
        return int(raw | ~mask);
    }
    return int(raw);
}

static inline bool extrasHold(thread const uint *hw,
                              const device GExtra *extras,
                              const GForm f)
{
    for (uint i = 0; i < f.extraLen; ++i) {
        const GExtra e = extras[f.extraOff + i];
        int got = fieldValue(hw, e);
        bool ok;
        switch (e.cmp) {
            case CMP_NE: ok = (got != e.value); break;
            case CMP_LT: ok = (got <  e.value); break;
            case CMP_LE: ok = (got <= e.value); break;
            case CMP_GT: ok = (got >  e.value); break;
            case CMP_GE: ok = (got >= e.value); break;
            // An unknown comparison must not quietly pass: a form that
            // cannot be evaluated is a form that does not match.
            default:     ok = false;            break;
        }
        if (!ok) {
            return false;
        }
    }
    return true;
}

// A form invoking a subtable matches only if some production of that
// subtable matches. Omitting this is what let `or [eregA+offset],
// #packedimm12` swallow encodings belonging to a 6-byte compare-and-branch.
static inline bool guardsHold(thread const uint *hw,
                              const device GGuard *guards,
                              const device GAlt *alts,
                              const GForm f)
{
    for (uint g = 0; g < f.guardLen; ++g) {
        const GGuard gd = guards[f.guardOff + g];
        bool any = false;
        for (uint a = 0; a < gd.altLen && !any; ++a) {
            const GAlt al = alts[gd.altOff + a];
            any = ((hw[0] & al.m0) == al.v0)
               && ((hw[1] & al.m1) == al.v1)
               && ((hw[2] & al.m2) == al.v2);
        }
        if (!any) {
            return false;
        }
    }
    return true;
}

static inline bool formMatches(thread const uint *hw,
                               const device GExtra *extras,
                               const device GGuard *guards,
                               const device GAlt *alts,
                               const GForm f)
{
    return ((hw[0] & f.m0) == f.v0)
        && ((hw[1] & f.m1) == f.v1)
        && ((hw[2] & f.m2) == f.v2)
        && extrasHold(hw, extras, f)
        && guardsHold(hw, guards, alts, f);
}

// Group from the halfword-0 prefix. Mirrors `Group::from_prefix`: prefix 6 is
// group 0 (and parallel), prefix 7 stays group 7, anything below 6 is its own
// group. Only the group index matters to a sweep; the parallel flag affects
// how a listing is framed, not which forms match.
static inline uint groupIndex(uint hw0)
{
    uint prefix = (hw0 >> 13) & 0x7u;
    if (prefix < 6)  { return prefix; }
    if (prefix == 6) { return 0; }
    return 7;
}

kernel void sweep_hw0(device const GForm   *forms    [[buffer(0)]],
                      device const uint2   *candSpan [[buffer(1)]],
                      device const uint    *candIds  [[buffer(2)]],
                      device const GExtra  *extras   [[buffer(3)]],
                      device const GGuard  *guards   [[buffer(4)]],
                      device const GAlt    *alts     [[buffer(5)]],
                      constant GParams     &p        [[buffer(6)]],
                      device GStats        *stats    [[buffer(7)]],
                      device atomic_uint   *reached  [[buffer(8)]],
                      device atomic_uint   *wCount   [[buffer(9)]],
                      device GWitness      *wBuf     [[buffer(10)]],
                      uint2 gid [[thread_position_in_grid]],
                      uint2 gsize [[threads_per_grid]])
{
    uint hw0 = p.hw0Lo + gid.x;
    uint tid = gid.y * gsize.x + gid.x;
    if (hw0 >= p.hw0Hi) {
        return;
    }

    GStats s = {0, 0, 0, 0, 0, 0};
    // Reachability is accumulated per thread and published once at the end.
    // Testing the shared bitmap inside the innermost loop meant a device
    // memory read per match -- 3.2e9 of them -- to learn something that
    // stops changing almost immediately.
    uint mine[MAX_REACHED_WORDS];
    for (uint i = 0; i < MAX_REACHED_WORDS; ++i) {
        mine[i] = 0;
    }
    uint hw1Lo = gid.y * p.hw1PerThread;
    uint hw1Hi = min(hw1Lo + p.hw1PerThread, 65536u);

    uint bucket = (hw0 >> p.bucketLo) & ((1u << p.bucketBits) - 1u);
    uint2 span  = candSpan[groupIndex(hw0) * p.bucketCount + bucket];
    uint start  = span.x;
    uint count  = span.y;

    // A halfword-0 value no candidate can match is 65536 holes with no
    // per-halfword-1 work at all. Exact, not a heuristic: the test is the
    // same mask comparison the full match would make first.
    bool anyHw0 = false;
    for (uint i = 0; i < count && !anyHw0; ++i) {
        const GForm f = forms[candIds[start + i]];
        anyHw0 = ((hw0 & f.m0) == f.v0);
    }
    if (!anyHw0) {
        s.holes = hw1Hi - hw1Lo;
        stats[tid] = s;
        return;
    }

    for (uint hw1 = hw1Lo; hw1 < hw1Hi; ++hw1) {
        uint hw[3] = {hw0, hw1, 0u};

        uint chosen = 0, otherWidth = 0, bestSpec = 0, bestWidth = 0;
        bool tiedAcrossWidths = false;

        // Candidates arrive most-specific-first, so the first match is the
        // one the Rust decoder returns.
        for (uint i = 0; i < count; ++i) {
            uint id = candIds[start + i];
            const GForm f = forms[id];
            if (!formMatches(hw, extras, guards, alts, f)) {
                continue;
            }

            mine[id >> 5] |= 1u << (id & 31u);

            if (chosen == 0) {
                chosen = f.len;
            } else if (f.len != chosen) {
                otherWidth = f.len;
            }
            if (f.spec > bestSpec) {
                bestSpec = f.spec;
                bestWidth = f.len;
                tiedAcrossWidths = false;
            } else if (f.spec == bestSpec && f.len != bestWidth) {
                tiedAcrossWidths = true;
            }
        }

        if (chosen == 0) {
            s.holes++;
        } else if (otherWidth == 0) {
            if (chosen == 2)      { s.forced2++; }
            else if (chosen == 4) { s.forced4++; }
            else if (chosen == 6) { s.forced6++; }
            // A width the generator never emits is counted where it will be
            // noticed rather than dropped.
            else                  { s.ambiguous++; }
        } else if (tiedAcrossWidths) {
            s.ambiguous++;
            uint slot = atomic_fetch_add_explicit(wCount, 1u, memory_order_relaxed);
            if (slot < p.witnessCap) {
                GWitness w;
                w.hw0 = hw0; w.hw1 = hw1; w.chosen = chosen; w.other = otherWidth;
                wBuf[slot] = w;
            }
        } else {
            s.tiebreak++;
        }
    }

    stats[tid] = s;
    for (uint i = 0; i < MAX_REACHED_WORDS; ++i) {
        if (mine[i] != 0) {
            atomic_fetch_or_explicit(&reached[i], mine[i], memory_order_relaxed);
        }
    }
}
