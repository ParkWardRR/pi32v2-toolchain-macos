// SPDX-License-Identifier: BlueOak-1.0.0
//! Semantics for instructions the specification does not describe correctly,
//! or at all.
//!
//! # Why a second module and not [`crate::divergence`]
//!
//! `divergence` has a deliberately narrow contract: every entry is a *swap
//! between two specification forms*, so what executes is always the spec's own
//! p-code. That rules out the cases here, where there is no form to borrow
//! because the specification has no production at all.
//!
//! The split mirrors the decoder's own: `pi32v2_isa::ext` renders the derived
//! forms, this renders — executes — them. Both are measurements of the vendor
//! toolchain, not readings of the specification, and both are off under
//! [`crate::Emu::faithful`].
//!
//! # The conditional-block grid
//!
//! The vendor's group-7 conditional blocks form a regular table. `ins0411`
//! splits into a condition (bits 3..=7) and an operand kind (bits 0..=1):
//!
//! ```text
//! kind 0   ... goto <target>   -- a relative branch, not a block
//! kind 1   eregC               -- halfword-1 bits 8..=11
//! kind 2   #packedimm12        -- halfword-1 bits 0..=11
//! kind 3   a flat 12-bit immediate, halfword-1 bits 0..=11
//! ```
//!
//! Measured by disassembling all 256 values of `ins0411` at group 7 with
//! `llvm-mc --disassemble --triple=pi32v2`, which yields exactly eleven
//! condition rows (ten comparisons and one bit test) and, for each, all four
//! kinds. Of the resulting 33 block forms the specification has 24, writes 6
//! of those against the wrong operand, and has no production for 9:
//!
//! ```text
//!            kind 1 (eregC)   kind 2 (packed)   kind 3 (flat)
//! ==   0x8_      0x81              0x82             0x83
//! !=   0x8_8     0x89           0x8a MISSING     0x8b WRONG FIELD
//! >=   0x9_      0x91              0x92             0x93
//! <    0x9_8     0x99           0x9a MISSING     0x9b MISSING
//! &    0xa_      0xa1           0xa2 WRONG SENSE 0xa3
//! >    0xc_      0xc1           0xc2 MISSING     0xc3 WRONG KIND
//! <=   0xc_8     0xc9           0xca MISSING     0xcb WRONG KIND
//! s>=  0xd_      0xd1              0xd2          0xd3 WRONG SIGN
//! s<   0xd_8     0xd9              0xda             0xdb
//! s>   0xe_   0xe1 MISSING      0xe2 MISSING     0xe3 MISSING
//! s<=  0xe_8     0xe9           0xea MISSING     0xeb WRONG KIND
//! ```
//!
//! The `ifs >` row matters: `clang --target=pi32v2 -O1` emits `0xe1` and
//! `0xe3` for an ordinary `a > b` or `a > 1619`, so without this table the
//! emulator cannot run compiled C at all.
//!
//! The defective forms are listed in [`DEFECTS`], with a witness each, and two
//! tests keep that table honest: one sweeps every encoding of every family
//! here through both the specification's p-code and this module and fails on
//! any disagreement the table does not name, and the other fails on any entry
//! whose witness does not actually disagree.
//!
//! Two cells are missing from that table on purpose.
//!
//! At `ins0411=0xa2` the specification's display line is a copy of 0xa3's, so
//! it names two forms `if ((regA & #packedimm12) != 0)` and none `== 0`. Its
//! *body*, though, sets `cres` on the zero case and so implements `== 0`
//! correctly, which is what the vendor reads there. A listing misleads and
//! nothing executes differently: a display defect, like the `lsl`/`qasl`
//! mnemonics `crate::divergence` records.
//!
//! at `ins0411=0x8b` the
//! specification reads the eight-bit `imm1623` and demands `imm2427=0`, where
//! the vendor reads the full twelve-bit signed field its `==` sibling at 0x83
//! reads. On the one encoding in sixteen the specification can still decode,
//! the two readings coincide — the field it reads is the whole immediate
//! there, and bit 11 is clear so there is nothing to sign-extend. So this is a
//! *decode* defect, not a semantic one: fifteen encodings in sixteen are not
//! decodable at all, which is the family `go/internal/xcheck/specdefect.go`
//! already tracks, and the sixteenth runs correctly either way.
//!
//! # What this does not do
//!
//! The derived form table has thousands of entries. This covers the
//! conditional-block, long-jump and compare-and-branch grids, the min/max
//! family, the sixty-four-bit shifts and divide, the carry chain, the
//! sign-extending stack halfword load, the inline `bitmask` constant and all
//! five register-list rows the specification left half-written — everything
//! `clang --target=pi32v2` was measured to emit at `-O0`, `-O1`, `-O2`,
//! `-O3`, `-Os` and `-Oz`, over fourteen seeds of generated programs. Any
//! other derived form still raises [`crate::Trap::NoSemantics`], naming the
//! instruction, which is the honest answer rather than a guess.

use pi32v2_isa::ATTACH_LOC;
use pi32v2_isa::exec::{Flow, Machine};

use crate::regs;

/// Attach group 2 is the sixteen general registers, `r0`..`r15`, four bytes
/// each from offset zero. `eregA`, `eregB`, `eregC` and `regA` all use it.
const GPR: usize = 2;

/// One specification form this module overrides, and why.
#[derive(Clone, Copy, Debug)]
pub struct Defect {
    /// The specification source line of the form being overridden.
    pub spec_src: &'static str,
    /// An encoding where the disagreement shows, as a listing prints it.
    pub witness: &'static str,
    /// What `pi32d --classify --pure-sleigh` prints for `witness`.
    pub spec_says: &'static str,
    /// What `llvm-mc --disassemble --triple=pi32v2` prints for it.
    pub vendor_says: &'static str,
    pub kind: &'static str,
}

/// The specification forms whose operand or sense is wrong, so the grid below
/// runs instead of their p-code.
///
/// Each `witness` uses `regA=0`, `ifcnt=0`, `elsecnt=0` and halfword-1 bits
/// 0..=11 set to `0x653`, so the three operand kinds read, respectively, `r6`,
/// the packed constant `0xd300000`, and the flat constant 1619.
pub static DEFECTS: &[Defect] = &[
    Defect {
        spec_src: "pi32v2_ins_ifthenelse.sinc:199",
        witness: "30 ec 53 06",
        spec_says: "if (r0 > #0xd300000) {",
        vendor_says: "if (r0 > 1619) {",
        kind: "`ins0411=0xC3` is kind 3 and reads a flat twelve-bit \
               immediate; the specification reads a packedimm12 there, which \
               is kind 2's operand",
    },
    Defect {
        spec_src: "pi32v2_ins_ifthenelse.sinc:178",
        witness: "b0 ec 53 06",
        spec_says: "if (r0 <= #0xd300000) {",
        vendor_says: "if (r0 <= 1619) {",
        kind: "the same confusion at ins0411=0xCB",
    },
    Defect {
        spec_src: "pi32v2_ins_ifthenelse.sinc:72",
        witness: "b0 ee 53 06",
        spec_says: "ifs (r0 <= #0xd300000) {",
        vendor_says: "ifs (r0 <= 1619) {",
        kind: "the same confusion at ins0411=0xEB",
    },
    Defect {
        spec_src: "pi32v2_ins_loadimm.sinc:40",
        witness: "42 e0 bb ff",
        spec_says: "movz r2, #0xffbb",
        vendor_says: "r2 = -69",
        kind: "`movz regA, #imm1631` at ins0411=0x004 zero-extends, as its \
               name says; the vendor sign-extends. The compiler's own \
               lowering settles it: this is the instruction `clang \
               --target=pi32v2 -O1` emits to put the C constant -69 in a \
               register, and nothing after it touches the high half",
    },
    Defect {
        spec_src: "pi32v2_ins_ifthenelse.sinc:115",
        witness: "30 ed ff 0f",
        spec_says: "ifs (r0 >= #0xfff) {",
        vendor_says: "ifs (r0 >= -1) {",
        kind: "`ins0411=0xD3` compares signed against a zero-extended \
               immediate; the vendor sign-extends it, as the specification \
               itself does for the `ifs <` sibling at 0xDB",
    },
    Defect {
        spec_src: "pi32v2_ins_progflow.sinc:675",
        witness: "50 e8 09 00",
        spec_says: "jmnz r0, #0x0, 0x00000016",
        vendor_says: "if ((r0 & 1) == 0) goto 18",
        kind: "the four-byte bit test reads a bit *index* in halfword-1 bits \
               11..=15 and its sense from bit 9; the specification reads bits \
               9..=15 as a mask and hard-codes `!= 0`, so `switch (a & 1)` \
               takes a branch that can never be taken and falls through to \
               `default`",
    },
    // ───────────── the long conditional jumps, ins0012=0x1f__ ────────────
    //
    // Found by `the_override_agrees_with_the_specification_except_where_listed`
    // rather than by reading: the sweep runs every encoding of both grids
    // through the specification's own p-code and through the table here, and
    // these are the forms where the two part company.
    // ────────────── the rotate called `lslr`, ins0011=0x1c4 ─────────────
    Defect {
        spec_src: "pi32v2_ins_shiftrot.sinc:193",
        witness: "c4 e1 07 01",
        spec_says: "lslr r0, r0, #0x17",
        vendor_says: "r0 = r0 <> 23",
        kind: "`lslr eregA, eregB, #imm6` is a rotate, and the specification \
               writes `(eregB << imm6) >> imm6` -- a mask. `unsigned f(unsigned \
               a) { return (a << 9) | (a >> 23); }` compiles to this one \
               instruction, so the C says which it is",
    },
    // ───── the scaled register-indexed halfword loads, ins0011=0xdd8 ─────
    Defect {
        spec_src: "pi32v2_ins_loadstore.sinc:265",
        witness: "d8 ed 28 11",
        spec_says: "lh.z r1, [r2 + r1]",
        vendor_says: "r1 = h[r2+r1<<1] (u)",
        kind: "`imm1619=8` is the same access as `imm1619=0` with the index \
               register scaled by two, and the specification's production for \
               it is a copy of the unscaled one -- the shift appears only in \
               the comment above it. Its own `sh` at `imm1619=9` does write \
               `eregB + eregC<<1`, so the omission is not a convention",
    },
    Defect {
        spec_src: "pi32v2_ins_loadstore.sinc:310",
        witness: "d8 ed 2a 11",
        spec_says: "lh.s r1, [r2 + r1]",
        vendor_says: "r1 = h[r2+r1<<1] (s)",
        kind: "the same omission at imm1619=0xa",
    },
    Defect {
        spec_src: "pi32v2_ins_progflow.sinc:553",
        witness: "00 ff ff 0f 08 00",
        spec_says: "je r0, #0xfff, 0x00000016",
        vendor_says: "if (r0 == -1) goto 16",
        kind: "`je eregA, #imm1627` at ins0012=0x1f00 compares against a \
               zero-extended twelve-bit immediate; the vendor sign-extends it",
    },
    Defect {
        spec_src: "pi32v2_ins_progflow.sinc:562",
        witness: "01 ff ff 0f 08 00",
        spec_says: "jne r0, #0xfff, 0x00000016",
        vendor_says: "if (r0 != -1) goto 16",
        kind: "the same at ins0012=0x1f01",
    },
    Defect {
        spec_src: "pi32v2_ins_progflow.sinc:481",
        witness: "0b ff c4 08 08 00",
        spec_says: "jb r0, #0x8c4, 0x00000016",
        vendor_says: "ifs (r0 < -1852) goto 16",
        kind: "`jb eregA, #imm1627` at ins0012=0x1f0b compares *signed* -- the \
               body is `s<` and the comment reads `ifs` -- against a \
               zero-extended immediate. This is the one `clang \
               --target=pi32v2 -O0` emits for `if (a >= -1852)`, so it is \
               reached by ordinary compiled C",
    },
    Defect {
        spec_src: "pi32v2_ins_progflow.sinc:713",
        witness: "0d ff 53 06 08 00",
        spec_says: "jbe r0, #0xd300000, 0x00000016",
        vendor_says: "ifs (r0 <= 1619) goto 16",
        kind: "`jbe eregA, #packedimm12` at ins0012=0x1f0d reads a \
               packedimm12, but bit 5 of ins0012 is what selects the packed \
               operand and it is clear here: the vendor reads the flat \
               twelve-bit field, as it does for the other nine codes of the \
               same column",
    },
    Defect {
        spec_src: "pi32v2_ins_progflow.sinc:449",
        witness: "4a ff 00 0f 08 00",
        spec_says: "jg r0, r0, 0x00000016",
        vendor_says: "ifs (r0 >= r15) goto 16",
        kind: "`jg eregA, eregB` at ins0012=0x1f4a reads eregB, halfword-1 \
               bits 4..=7, for its second operand. The vendor reads eregC, \
               bits 8..=11 -- as the specification's own 0x1f40 through \
               0x1f43 and 0x1f48 and 0x1f49 do. The comparison itself is \
               right; only the field is misplaced",
    },
    Defect {
        spec_src: "pi32v2_ins_progflow.sinc:458",
        witness: "4b ff 00 0f 08 00",
        spec_says: "jg r0, r0, 0x00000016",
        vendor_says: "ifs (r0 < r15) goto 16",
        kind: "the same misplaced field at ins0012=0x1f4b",
    },
    Defect {
        spec_src: "pi32v2_ins_progflow.sinc:440",
        witness: "4c ff 00 0f 08 00",
        spec_says: "jg r0, r0, 0x00000016",
        vendor_says: "ifs (r0 > r15) goto 16",
        kind: "the same misplaced field at ins0012=0x1f4c",
    },
    Defect {
        spec_src: "pi32v2_ins_progflow.sinc:467",
        witness: "4d ff 00 0f 08 00",
        spec_says: "jg r0, r0, 0x00000016",
        vendor_says: "ifs (r0 <= r15) goto 16",
        kind: "the same misplaced field at ins0012=0x1f4d",
    },
    Defect {
        spec_src: "pi32v2_ins_progflow.sinc:237",
        witness: "c0 fc 08 5c",
        spec_says: "jbe r0, 0x22e, 0x00000014",
        vendor_says: "if (r0 <= 558) goto 16",
        kind: "`jbe` renders `<=` and executes `>=`: its body is a copy of \
               `jae`'s at line 215. The mnemonic, the operand and the target \
               are all right, so a listing of a loop bounded above reads \
               correctly and runs inverted — taken for every input where the \
               two differ, which is every input but equality",
    },
    Defect {
        spec_src: "pi32v2_ins_progflow.sinc:190",
        witness: "40 f8 08 5c",
        spec_says: "je r0, 0x22e, 0x00000014",
        vendor_says: "if (r0 == -466) goto 16",
        kind: "`je` reads the immediate's high three bits through `imm0406` \
               where its `jne` sibling at line 251 reads `imm0406s`, so the \
               ten-bit field is zero-extended instead of sign-extended and \
               every comparison against a negative constant tests the wrong \
               one — 558 here, where the vendor tests -466. Sixty-four of the \
               128 encodings in the row are affected: every one with bit 9 of \
               the immediate set. `if (a == -1504)` in a generated program is \
               what found it",
    },
    Defect {
        spec_src: "pi32v2_ins_move.sinc:109",
        witness: "60 e0 04 31",
        spec_says: "mov r3, #0x4000400",
        vendor_says: "r3 = 0x40004",
        kind: "the inline `bitmask` action splices the eight-bit payload at \
               bits 24 and 8 where the vendor splices it at 16 and 0, so \
               selector 1 of this form produces selector 2's constant — the \
               same off-by-one-byte as `packedimm12`, in a form that does not \
               use `packedimm12`. A factor of 256 on every constant it loads",
    },
    Defect {
        spec_src: "pi32v2_ins_stack.sinc:229",
        witness: "35 04",
        spec_says: "pop {rets, r5,r4}",
        vendor_says: "{rets, r5, r4} = [sp++]",
        kind: "`popreg(rets)` runs *before* the list, so rets is read from \
               the lowest address of the frame -- where the matching \
               `push {rets, r5-r4}` at line 288 stored r4. The specification's \
               own `poppcregs` builds the list first and reads pc last, which \
               is the order that mirrors a push; this row is the one that \
               does not, so a prologue and epilogue pair rotates r4, r5 and \
               rets instead of restoring them. Finding 12b",
    },
    Defect {
        spec_src: "pi32v2_ins_arithops.sinc:90",
        witness: "30 e1 d0 04",
        spec_says: "add r0, r0, #0x4d0",
        vendor_says: "r0 = r0 + -2864",
        kind: "rows 0x10..=0x13 of this family are the four quarters of one \
               signed fourteen-bit immediate, whose high two bits are \
               halfword-0 bits 4..=5. The 0x12 row at line 99 splices them \
               and is right; this row reaches for the stock `imm1627s` \
               subtable instead, which sign-extends twelve bits and so drops \
               the quarter it is in. Off by exactly +4096 on every immediate \
               with bit 11 clear, which is half the row -- 524,288 of its \
               1,048,576 encodings. `r - 716` in a generated program is what \
               found it: clang emits it as `+ -2864` after folding a shift. \
               Finding 13",
    },
    // The eight single-register shifts. The count field is biased -- it
    // carries 1..=31 and spends its zero on 32, the one count it could not
    // otherwise reach -- and all eight forms read it raw, so a full-width
    // shift executes as an identity. One entry per form, because the sweep
    // reports one per form; the defect is one line of `define`.
    Defect {
        spec_src: "pi32v2_ins_shiftrot.sinc:26",
        witness: "03 a0",
        spec_says: "lsl r3, r0, 0x0",
        vendor_says: "r3 = r0 << 32",
        kind: "the five-bit count in halfword-0 bits 8..=12 is biased: 1..=31 \
               direct, and zero means 32. Read raw it shifts by nothing where \
               the hardware shifts the register out entirely. 64 of group \
               5's 2048 `lsl` encodings. Finding 14a",
    },
    Defect {
        spec_src: "pi32v2_ins_shiftrot.sinc:81",
        witness: "83 a0",
        spec_says: "lsr r3, r0, 0x0",
        vendor_says: "r3 = r0 >> 32",
        kind: "the same biased count as line 26, in the logical right shift. \
               Finding 14a",
    },
    Defect {
        spec_src: "pi32v2_ins_shiftrot.sinc:132",
        witness: "0b a0",
        spec_says: "qasl r3, r0, 0x0",
        vendor_says: "r3 = r0 <<< 32",
        kind: "the same biased count as line 26, in the saturating left \
               shift. Finding 14a",
    },
    Defect {
        spec_src: "pi32v2_ins_shiftrot.sinc:163",
        witness: "8b a0",
        spec_says: "qasr r3, r0, 0x0",
        vendor_says: "r3 = r0 >>> 32",
        kind: "the same biased count as line 26, in the arithmetic right \
               shift -- where the answer is not zero but the sign bit \
               replicated, so an identity is wrong in a second way. \
               Finding 14a",
    },
    Defect {
        spec_src: "pi32v2_ins_shiftrot.sinc:50",
        witness: "c0 e1 00 30",
        spec_says: "lsl r3, r0, 0x0",
        vendor_says: "r3 = r0 << 32",
        kind: "the four-byte form's count, spliced as `(imm2425 << 4) | \
               imm1619`, is the same biased field: `imm2425` only reaches \
               {0,1} -- 2 and 3 are `pfetch` and `rep` -- so zero means 32 \
               here too. 256 encodings per operator at each of 0xe1c0 and \
               0xf1c0. Finding 14a",
    },
    Defect {
        spec_src: "pi32v2_ins_shiftrot.sinc:140",
        witness: "c0 e1 40 34",
        spec_says: "qasl r3, r4, 0x0",
        vendor_says: "r3 = r4 <<< 32",
        kind: "the same biased count as line 50, at `imm2627=1`. Finding 14a",
    },
    Defect {
        spec_src: "pi32v2_ins_shiftrot.sinc:89",
        witness: "c0 e1 80 38",
        spec_says: "lsl r3, r8, 0x0",
        vendor_says: "r3 = r8 >> 32",
        kind: "the same biased count as line 50, at `imm2627=2`. This \
               constructor is also *named* `lsl` while its body is `>>`, so \
               every encoding of this operator -- not only the zero count -- \
               lists as a left shift. Finding 14a and 14b",
    },
    Defect {
        spec_src: "pi32v2_ins_shiftrot.sinc:179",
        witness: "c0 e1 c0 3c",
        spec_says: "qasl r3, r12, 0x0",
        vendor_says: "r3 = r12 >>> 32",
        kind: "the same biased count as line 50, at `imm2627=3`, and the same \
               mis-naming as line 89: declared `qasl`, body `s>>`. \
               Finding 14a and 14b",
    },
    Defect {
        spec_src: "pi32v2_ins_logicops.sinc:272",
        witness: "b0 e1 ed 30",
        spec_says: "sextra r0, r3, 0x1, 0x1b",
        vendor_says: "r0 = sextra(r3, p:1, l:27)",
        kind: "the signed bitfield extract is its unsigned twin's body with \
               one `sext` added, and that `sext` does nothing: its operand is \
               already four bytes and so is the destination register, so the \
               two constructors compile to the same p-code. The bit that \
               needs extending is `len - 1` of the extracted field, which no \
               width in the expression mentions. `clang -O1` lowers \
               `((a * c) << 4) >> 5` to exactly this instruction, so the \
               compiler's own lowering says it sign-extends. Finding 15",
    },
];

/// Whether the semantics below should run in place of a specification form's
/// own p-code.
pub fn overrides(spec_src: &str) -> bool {
    DEFECTS.iter().any(|d| d.spec_src == spec_src)
}

/// Execute one instruction the specification does not describe correctly.
///
/// Returns `None` when this module has nothing for the encoding, which the
/// caller turns into [`crate::Trap::NoSemantics`] for a derived form, or into
/// the specification's own p-code for a form that has some.
pub fn exec(hw: &[u16; 3], next: u32, m: &mut dyn Machine) -> Option<Flow> {
    // Everything below is in group 7 but the register lists, which are in
    // group 0; each handler tests the group it wants, so dispatch cheaply on
    // the two that exist here rather than filtering once for all of them.
    match hw[0] >> 13 {
        0 => return stack_list(hw, m),
        5 => return short_shift(hw, m),
        7 => {}
        _ => return None,
    }
    if_block(hw, m)
        .or_else(|| jump_grid(hw, next, m))
        .or_else(|| min_max(hw, m))
        .or_else(|| indexed_halfword(hw, m))
        .or_else(|| rotate(hw, m))
        .or_else(|| stack_half_signed(hw, m))
        .or_else(|| movz_is_signed(hw, m))
        .or_else(|| add_imm14_quarter(hw, m))
        .or_else(|| long_shift(hw, m))
        .or_else(|| signed_extract(hw, m))
        .or_else(|| carry_chain(hw, m))
        .or_else(|| pair_divide(hw, m))
        .or_else(|| pair_shift(hw, m))
        .or_else(|| bit_test_branch(hw, next, m))
        .or_else(|| compare_branch(hw, next, m))
        .or_else(|| move_bitmask(hw, m))
}

/// `mov eregA, #<replicated byte>` at `ins0011=96`, selector 1.
///
/// The form at `pi32v2_ins_move.sinc:109` builds its constant inline rather
/// than through `packedimm12`, and makes the same mistake that subtable makes:
/// it splices the payload one byte too high, and lands on its neighbour's
/// value.
///
/// ```text
/// imm2425  imm2627   specification                vendor
///    1        0      (p << 24) | (p << 8)         (p << 16) | p
///    2        0      (p << 24) | (p << 8)         (p << 24) | (p << 8)
/// ```
///
/// Measured over all four `imm2425` values against all four `imm2627` values
/// with four payloads each: 4 of those 64 disagree and they are exactly this
/// cell. `clang --target=pi32v2 -O1` reaches it compiling `(u64)c << 18`,
/// where it wants `0x00040004` and the specification hands it `0x04000400` —
/// a factor of 256, carried silently into the rest of the function.
///
/// This is finding 1's defect in a third place; the two in `packedimm12`
/// itself go through [`Machine::packed_imm`], which this form does not use.
fn move_bitmask(hw: &[u16; 3], m: &mut dyn Machine) -> Option<Flow> {
    if hw[0] & 0x1fff != 96 || hw[1] & 0x0f00 != 0x0100 {
        return None;
    }
    let p = (hw[1] & 0xff) as u64;
    gpr_write(m, hw[1] >> 12, (p << 16) | p);
    Some(Flow::Next)
}

/// `pushreg` on `mult_addr`: pre-decrement, then store.
fn push_word(m: &mut dyn Machine, v: u64) {
    let addr = (m.reg_read(regs::MULT_ADDR, 4) as u32).wrapping_sub(4);
    m.reg_write(regs::MULT_ADDR, 4, addr as u64);
    m.mem_write(addr, 4, v);
}

/// `popreg` on `mult_addr`: load, then post-increment.
fn pop_word(m: &mut dyn Machine) -> u64 {
    let addr = m.reg_read(regs::MULT_ADDR, 4) as u32;
    let v = m.mem_read(addr, 4);
    m.reg_write(regs::MULT_ADDR, 4, addr.wrapping_add(4) as u64);
    v
}

/// The register-list rows the specification left half-written.
///
/// Each row of the table needs two productions, because the list shape is
/// chosen by the instruction's low nibble: `…reglist3` counts from that nibble
/// up to r3 and needs it ≤ 3, `…reglist4` counts from r4 up to it and needs it
/// ≥ 4. No row has both.
///
/// ```text
/// ins0412  row     specification has           nibbles with no production
///   67     0x43_   popreglist4  (+ rets)        0..=3    (4)
///   68     0x44_   popreglist3                  4..=15  (12)
///   69     0x45_   popreglist4  (+ pc,          0..=3    (4)
///                  via poppcregs)
///   70     0x46_   pushreglist3, and only       0, 4..=15  (13)
///                  for a non-zero nibble
///   71     0x47_   pushreglist4 (+ rets,        0..=3    (4)
///                  via pshretsregs)
/// ```
///
/// Those thirty-seven encodings are holes: Ghidra decodes nothing there, which
/// `pi32v2ctl verify -with-ghidra` confirms instruction by instruction, so the
/// defect is upstream and not in this decoder's reading. They are also not
/// rare. `clang --target=pi32v2 -O1` opens any function that uses r4 and above
/// with `[--sp] = {r6-r4}` — `66 04`, row `0x46_`, nibble 6 — and closes it
/// with the matching pop. Before this, `pi32d` read that as `push {r3}`, the
/// list-of-three production clamped at its floor, and the emulator pushed one
/// register where the epilogue would pop three: a stack frame off by eight
/// bytes, and a return through whatever happened to be there.
///
/// Row `0x46_` has the extra quirk that its one production carries
/// `ins0003 > 0`, so nibble 0 — `[--sp] = {r3-r0}`, a whole-low-half push —
/// falls through it as well, while its `pop` twin `0x44_` nibble 0 decodes.
///
/// The framing is the specification's own, copied from the sibling rows:
/// `mult_addr = sp`, the list, then `sp = mult_addr`.
///
/// # Where rets and pc go, and why row `0x43_` is run from here for *every*
/// nibble
///
/// `pushreg` pre-decrements, `popreg` post-increments, so the register a push
/// row stores *first* lands at the highest address of the frame, and a pop row
/// mirroring it must read that register *last*. The specification's own
/// `poppcregs` does exactly that — `build popreglist4; popreg(pc)` — and it is
/// why `push {rets, r4-rX}` / `pop {pc, r4-rX}`, a compiler's prologue and
/// epilogue, work at all.
///
/// Row `0x43_` is written the other way round: `popreg(rets); build
/// popreglist4`, reading `rets` from the *lowest* address, which is where its
/// `push` sibling put r4. So `push {rets, r4-r5}` followed by `pop {rets,
/// r4-r5}` does not restore the three registers; it rotates them. That is
/// filed as finding 12b (`docs/UPSTREAM-FINDINGS.md`), and it is why
/// this function claims all sixteen nibbles of row `0x43_` rather than only
/// the four the specification leaves empty: the twelve it does cover, it
/// covers wrongly, and the pin for that is
/// `the_rets_lists_mirror_each_other` below.
///
/// Row `0x47_`, the push side, is claimed for all sixteen nibbles too, but
/// only so that the pair can be tested through one entry point: for nibbles
/// 4..=15 this reproduces `pshretsregs` instruction for instruction, and
/// `the_override_agrees_with_the_specification_except_where_listed` sweeps
/// every nibble of all five rows to hold that to it.
fn stack_list(hw: &[u16; 3], m: &mut dyn Machine) -> Option<Flow> {
    if hw[0] >> 13 != 0 {
        return None;
    }
    let n = hw[0] & 0xf;
    let row = (hw[0] >> 4) & 0x1ff;
    use pi32v2_isa::semexec as sx;
    let list: fn(&[u16; 3], &mut dyn Machine) -> Option<Flow> = match (row, n) {
        (67, 0..=3) | (69, 0..=3) => sx::build_popreglist3,
        (67, 4..=15) | (68, 4..=15) => sx::build_popreglist4,
        (70, 0) | (71, 0..=3) => sx::build_pushreglist3,
        (70, 4..=15) | (71, 4..=15) => sx::build_pushreglist4,
        _ => return None,
    };
    let sp = m.reg_read(regs::SP, 4);
    m.reg_write(regs::MULT_ADDR, 4, sp);
    // The push row stores rets first, so it ends at the top of the frame; the
    // pop rows read their extra register last, from that same address.
    if row == 71 {
        let rets = m.reg_read(regs::RETS, 4);
        push_word(m, rets);
    }
    list(hw, m);
    match row {
        67 => {
            let rets = pop_word(m);
            m.reg_write(regs::RETS, 4, rets);
        }
        69 => {
            let pc = pop_word(m);
            m.reg_write(regs::PC, 4, pc);
        }
        _ => {}
    }
    let end = m.reg_read(regs::MULT_ADDR, 4);
    m.reg_write(regs::SP, 4, end);
    match row {
        69 => Some(Flow::Return(m.reg_read(regs::PC, 4) as u32)),
        _ => Some(Flow::Next),
    }
}

/// The compare-and-branch family — `ins0712` 48..=61, halfword 0 in
/// `0xf800..=0xfeff`.
///
/// Fourteen rows of 128 encodings, and the backbone of every `if` and loop
/// `clang --target=pi32v2` compiles. Ten of them compare a register against a
/// ten-bit immediate and branch; four test a register against another register
/// and branch:
///
/// ```text
/// 48 je    == imm10s     52 jmz   (rA & rB) == 0     56 ja    >  imm10
/// 49 jne   != imm10s     53 jmz   (rA & rB) == 0     57 jbe   <= imm10
/// 50 jae   >= imm10      54 jmnz  (rA & rB) != 0     58 jge   s>= imm10s
/// 51 jb    <  imm10      55 jmnz  (rA & rB) != 0     59 jl    s<  imm10s
///                                                    60 jg    s>  imm10s
///                                                    61 jle   s<= imm10s
/// ```
///
/// `ins0712 - 48` is exactly [`compare`]'s code for the ten immediate rows, and
/// [`code_is_signed`] already draws the sign line in the right place: the
/// equality and `ifs` rows sign-extend the immediate, the four unsigned
/// inequalities zero-extend it. That is measured, not assumed — at `hw1=0x5c08`
/// and `imm0406=4`, `llvm-mc` prints `== -466` for row 48 and `>= 558` for row
/// 50 from the same ten bits.
///
/// Why this is here rather than left to the specification's own p-code, which
/// has all fourteen rows:
///
/// * **`jbe` runs the wrong comparison.** `pi32v2_ins_progflow.sinc:237`
///   displays `jbe regA, imm10, jaddr9e` and its body is
///   `if (regA >= imm10) goto jaddr9e` — a copy of `jae`'s. Rendering is right
///   and execution is backwards for every input where `<=` and `>=` differ.
/// * **`je` reads the immediate unsigned.** Line 190 takes `imm0406` where its
///   `jne` sibling at line 251 takes `imm0406s`, so `je` compares against 558
///   where the vendor compares against -466. Sixty-four encodings per register
///   are affected — every one with bit 9 of the immediate set, which is every
///   comparison against a negative constant. `if (a == -1504)` in a fuzz
///   program is what found it.
/// * **358 of the 1792 encodings never reach their form at all**, because a
///   neighbour that does not constrain halfword-0 bit 12 outranks it; see
///   `pi32v2_dis::compare_branch_family`, which is the decode half of this fix.
///
/// Field layout, all measured against `llvm-mc --disassemble`:
///
/// ```text
/// halfword 0   12.. 7   ins0712, the row
///               6.. 4   the immediate's high three bits (rows 48..=51, 56..=61)
///                       or regB (rows 52..=55)
///               3.. 0   regA
/// halfword 1   15.. 9   the immediate's low seven bits (immediate rows)
///               8.. 0   a nine-bit signed halfword count from the next
///                       instruction (immediate rows)
///              15.. 0   a sixteen-bit signed halfword count (rows 52..=55)
/// ```
fn compare_branch(hw: &[u16; 3], next: u32, m: &mut dyn Machine) -> Option<Flow> {
    if hw[0] >> 13 != 7 {
        return None;
    }
    let code = match (hw[0] >> 7) & 0x3f {
        row @ 48..=61 => (row - 48) as u8,
        _ => return None,
    };
    let a = gpr_read(m, hw[0]);
    // Rows 52..=55 are the register bit test, with a sixteen-bit target
    // instead of a nine-bit one. Codes 4 and 5 are `== 0`, 6 and 7 `!= 0`;
    // the low bit of the pair is not part of the condition.
    let (taken, off) = match code {
        4..=7 => {
            let b = gpr_read(m, hw[0] >> 4);
            ((a & b != 0) == (code >= 6), (hw[1] as i16) as i32 * 2)
        }
        _ => {
            let imm = (((hw[0] >> 4) & 7) << 7) | (hw[1] >> 9);
            let b = match code_is_signed(code) {
                true => (((imm << 6) as i16) >> 6) as i32 as u32 as u64,
                false => imm as u64,
            };
            let off = (((hw[1] & 0x1ff) << 7) as i16 >> 7) as i32 * 2;
            (compare(code, a, b)?, off)
        }
    };
    match taken {
        true => Some(Flow::Goto(next.wrapping_add(off as u32))),
        false => Some(Flow::Next),
    }
}

/// `if ((rA & (1 << n)) == 0) goto target` — halfword-0 bits 4..=12 equal
/// `0x085`.
///
/// The specification reads this one wrong in three separate ways at once, and
/// because it is a *branch* the cost is a silently different execution path
/// rather than a wrong value in a register:
///
/// ```text
///                        specification                 vendor
///   the test operand     imm2531, bits 9..=15,         bits 11..=15, a bit
///                        taken as a mask               *index*
///   the sense            always `!= 0`                 bit 9: 0 is `== 0`
///   halfword-1 bit 10    swallowed into the mask       a different opcode
///   the target           bits 0..=8, signed, x2        the same
/// ```
///
/// `50 e8 09 00` is the witness and the way this was found. `clang
/// --target=pi32v2 -O0` emits it for `switch (a & 1)`; the vendor reads it as
/// `if ((r0 & 1) == 0) goto +18` and the specification as `jmnz r0, #0x0`,
/// whose mask of zero can never be non-zero, so the branch is never taken and
/// every such switch falls through to its `default`.
///
/// Measured over all 65536 halfword-1 values at `0xe850`: 33758 decode, the
/// bit index is `hw1 >> 11` (the vendor prints masks 1, 2, 4, 16, 256, 65536
/// for indices 0, 1, 2, 4, 8, 16), and bit 10 set is `ifs2ns goto (c)`, an
/// instruction with its own shape that is refused here rather than guessed.
/// Of the eight neighbouring rows with bit 2 of `ins0411` set — `0x8d`,
/// `0x95`, `0x9d` and the rest — none is another bit test; they are loads,
/// stores and register-list moves, so this is one opcode and not a grid.
fn bit_test_branch(hw: &[u16; 3], next: u32, m: &mut dyn Machine) -> Option<Flow> {
    if (hw[0] >> 4) & 0x1ff != 0x085 || hw[1] & 0x0400 != 0 {
        return None;
    }
    let set = gpr_read(m, hw[0]) >> ((hw[1] >> 11) & 0x1f) & 1 != 0;
    let want_set = hw[1] & 0x0200 != 0;
    if set != want_set {
        return Some(Flow::Next);
    }
    // A nine-bit signed halfword count, as `jaddr9e` reads it -- the one
    // field the specification gets right here.
    let off = (((hw[1] & 0x1ff) << 7) as i16 >> 7) as i32 * 2;
    Some(Flow::Goto(next.wrapping_add(off as u32)))
}

/// The sixty-four-bit shifts — `ins0011=0x1d0` by an immediate and `0x1d8` by
/// a register.
///
/// Two bits pick the operator, and the vendor's spelling is the opposite of
/// Java's: `>>` is the logical shift and `>>>` the arithmetic one. That is
/// measured, not assumed — `unsigned long long >> 5` compiles to `>>=` and
/// `long long >> 5` to `>>>=`, and the thirty-two-bit pair at `r1 >> 5` /
/// `r1 >>> 5` says the same thing for single registers.
///
/// ```text
/// halfword 1   15..13  the pair, source and destination both
///                  12  zero
///              11..10  operator, for the immediate form: 0 <<, 1 <<<, 2 >>, 3 >>>
///               9.. 8  the shift count's high two bits (immediate form)
///              11.. 8  the register holding the count (register form)
///               7.. 4  zero
///               3.. 0  the shift count's low four bits (immediate form)
///               1.. 0  operator, for the register form
/// ```
///
/// Only the two `<<<`/`>>>` cells of the immediate form are claimed here. The
/// specification has `<<` and `>>` — with the two *swapped*, which
/// [`crate::divergence`] already corrects by running the other form — and
/// taking those over as well would mean reimplementing a pair that is already
/// handled and tested.
///
/// The register form has no specification production at all, so all four of
/// its cells are here.
///
/// # What is measured and what is inferred
///
/// Measured against `llvm-mc` over all 65536 halfword-1 values at both
/// opcodes: which encodings decode (1966 and 490), the field layout, and the
/// four operator spellings. Measured against compiled C: that `>>` is logical
/// and `>>>` arithmetic, for both the immediate and the register form.
///
/// Inferred: that `<<<` is the plain left shift. Nothing distinguishes an
/// "arithmetic" left shift from a logical one in two's complement — a left
/// shift has no sign to extend and discards its high bits either way — and
/// the compiler never selects `<<<`, so there is no C that would tell the two
/// apart. The alternative to this inference is refusing the instruction, and
/// a trap on a shift that almost certainly behaves the obvious way is worse
/// than an inference written down.
///
/// Also inferred: an encoded count of zero shifts by 64, because that is what
/// `llvm-mc` prints for it — `r1_r0 <<= 64`, not `<<= 0`. A six-bit field
/// holds 0..=63, so a vendor that prints 64 for the zero encoding is saying
/// the hardware reads it that way. The specification's own `<<` and `>>`
/// productions read the field bare and so shift by nothing there; they are
/// left alone, since compiled code never encodes a no-op shift and the two
/// cells belong to `divergence`.
fn pair_shift(hw: &[u16; 3], m: &mut dyn Machine) -> Option<Flow> {
    let by_reg = match hw[0] & 0xfff {
        0x1d0 => false,
        0x1d8 => true,
        _ => return None,
    };
    if hw[1] & 0x10f0 != 0 {
        return None;
    }
    let (op, count) = if by_reg {
        (hw[1] & 3, gpr_read(m, hw[1] >> 8) as u32 & 63)
    } else {
        let op = (hw[1] >> 10) & 3;
        // The specification owns these two, with the swap `divergence` fixes.
        if op == 0 || op == 2 {
            return None;
        }
        let imm6 = (((hw[1] >> 8) & 3) << 4) | (hw[1] & 0xf);
        (op, if imm6 == 0 { 64 } else { imm6 as u32 })
    };
    let v = pair_read(m, hw[1] >> 13);
    let shifted = match op {
        // `<<` and `<<<`: a left shift either way; see above.
        0 | 1 => v.checked_shl(count).unwrap_or(0),
        2 => v.checked_shr(count).unwrap_or(0),
        _ => {
            let s = v as i64;
            match count {
                0..=63 => (s >> count) as u64,
                _ => (s >> 63) as u64,
            }
        }
    };
    pair_write(m, hw[1] >> 13, shifted);
    Some(Flow::Next)
}

/// A pair register, read and written as the eight bytes it is.
///
/// `r0_r1` is declared at r0's offset with size 8, so pair `k` is at `k * 8`
/// and the halves follow for free — the same reason [`crate::regs`] models a
/// byte-addressed space instead of a list of slots.
#[inline]
fn pair_read(m: &mut dyn Machine, n: u16) -> u64 {
    m.reg_read(regs::R0 + (n & 7) as u32 * 8, 8)
}

#[inline]
fn pair_write(m: &mut dyn Machine, n: u16, v: u64) {
    m.reg_write(regs::R0 + (n & 7) as u32 * 8, 8, v);
}

/// The 64-by-32 divide — `ins0011=0x1f6`, which the specification has no form
/// for at all.
///
/// `clang --target=pi32v2` emits it for every `long long` division, and for
/// the remainder too: `a % b` becomes this divide, a multiply and a subtract.
/// Without it a program that divides a `long long` stops dead, because the
/// derived extension layer can reconstruct the *encoding* from the vendor
/// assembler but has no p-code to run.
///
/// ```text
/// halfword 1   15..13  destination pair      (edregA)
///                  12  0 unsigned, 1 signed
///              11.. 8  divisor, a single register   (eregC)
///               7.. 5  dividend pair         (edregB)
///               4.. 0  zero
/// ```
///
/// Measured by disassembling all 65536 halfword-1 values at this opcode with
/// `llvm-mc`: exactly 2048 decode, and they are precisely the ones with bits
/// 0..=4 clear — eight dividend pairs by sixteen divisors by two signednesses
/// by eight destination pairs. The quotient is 64 bits wide and the remainder
/// is not kept, which is why the compiler recomputes it rather than reading a
/// second register: `r5_r4 = r1_r0 / r2; r2 *= r4; r0 = r0 - r2`.
///
/// Division by zero yields zero, matching `pi32v2_isa::exec::div` and so the
/// thirty-two-bit `div` the specification does describe. Neither is a claim
/// about the hardware; it is a claim about not differing from the rest of this
/// emulator for no reason.
fn pair_divide(hw: &[u16; 3], m: &mut dyn Machine) -> Option<Flow> {
    if hw[0] & 0xfff != 0x1f6 || hw[1] & 0x1f != 0 {
        return None;
    }
    let dividend = pair_read(m, hw[1] >> 5);
    let divisor = gpr_read(m, hw[1] >> 8);
    let signed = hw[1] & 0x1000 != 0;
    let q = if signed {
        let d = divisor as u32 as i32 as i64;
        match d {
            0 => 0,
            _ => (dividend as i64).wrapping_div(d) as u64,
        }
    } else {
        match divisor {
            0 => 0,
            _ => dividend / divisor,
        }
    };
    pair_write(m, hw[1] >> 13, q);
    Some(Flow::Next)
}

/// `addc` and `subc` — `ins0011=0x0b8`, the two instructions that *read* the
/// carry.
///
/// The specification gives both of them the bodies of `add` and `sub`:
///
/// ```text
/// addc:  eregA = eregB + eregC;      (pi32v2_ins_arithops.sinc:159)
/// subc:  eregA = eregB - eregC;      (pi32v2_ins_arithops.sinc:240)
/// ```
///
/// identical, character for character, to `add` and `sub` nine lines above
/// each. The carry is simply absent. `llvm-mc` names it in the mnemonic
/// itself — `r2 = r0 + r1 + c` and `r2 = r0 - r1 - !c` — and the consequence
/// is not subtle: every 64-bit addition clang emits is a word-wide `add`
/// followed by an `addc`, so without this the emulator gets the high word of
/// every `long long` wrong by one, with nothing to trap on.
///
/// `- !c` is what fixes the convention for the *producing* side too, which is
/// why `pi32v2_isa::carry_out` reports a subtraction's carry as "no borrow":
/// chaining `a - b - !c` across words is only correct if a borrow-free
/// subtraction leaves 1.
///
/// The other fourteen values of `imm1619` at this opcode are left alone —
/// `llvm-mc` rejects every one of them, so there is nothing to be right
/// about.
fn carry_chain(hw: &[u16; 3], m: &mut dyn Machine) -> Option<Flow> {
    if hw[0] & 0xfff != 0x0b8 {
        return None;
    }
    let sub = match hw[1] & 0xf {
        0 => false,
        2 => true,
        _ => return None,
    };
    let cin = (m.reg_read(regs::PSR, 4) >> 1) & 1;
    let b = gpr_read(m, hw[1] >> 4);
    let c = gpr_read(m, hw[1] >> 8);
    let (value, carry) = if sub {
        // `eregB - eregC - !c`, and the flag out is again "no borrow".
        let take = c + (1 - cin);
        (b.wrapping_sub(take) & 0xffff_ffff, b >= take)
    } else {
        let full = b + c + cin;
        (full & 0xffff_ffff, full > 0xffff_ffff)
    };
    gpr_write(m, hw[1] >> 12, value);
    let psr = m.reg_read(regs::PSR, 4);
    m.reg_write(regs::PSR, 4, (psr & !0b10) | ((carry as u64) << 1));
    Some(Flow::Next)
}

/// `rA = rB <> #imm6` — `ins0011=0x1c4`, a rotate.
///
/// The specification calls this one `lslr` and writes `(eregB << imm6) >>
/// imm6`, which clears the top `imm6` bits instead of bringing them round. The
/// vendor prints `<>`, and `unsigned f(unsigned a) { return (a << 9) | (a >>
/// 23); }` compiles to exactly this instruction with `imm6 = 23` — a rotation
/// the C spells out, which is what fixes the direction as *right* by `imm6`.
///
/// `imm2627` — halfword-1 bits 10..=11 — is unconstrained in the
/// specification's pattern and the vendor decodes two of its four values: 0 is
/// this rotate and 2 prints `<c>`, a rotate through a carry bit that nothing
/// in this emulator models. That one is refused rather than guessed.
fn rotate(hw: &[u16; 3], m: &mut dyn Machine) -> Option<Flow> {
    if hw[0] & 0xfff != 0x1c4 {
        return None;
    }
    match (hw[1] >> 10) & 3 {
        0 => {}
        2 => return Some(Flow::Unimplemented),
        _ => return None,
    }
    // `imm6 = (imm2425 << 4) | imm1619` — halfword-1 bits 8..=9 and 0..=3.
    // Only the low five bits can matter to a 32-bit rotation and no evidence
    // says what the sixth does, so it is masked rather than assumed.
    let imm6 = (((hw[1] >> 8) & 3) << 4) | (hw[1] & 0xf);
    let v = gpr_read(m, hw[1] >> 4) as u32;
    gpr_write(m, hw[1] >> 12, v.rotate_right(imm6 as u32 & 31) as u64);
    Some(Flow::Next)
}

/// The register-indexed halfword accesses — `ins0011=0xdd8`.
///
/// `imm1619` is a four-bit selector: bits 0..=1 pick the operation and bit 3
/// scales the index register by two. Bit 2 is not part of it — `imm1619`
/// 4..=7 and 12..=15 decode as a byte post-increment access instead.
///
/// ```text
/// imm1619   0  rA = h[rB+rC] (u)      8  rA = h[rB+rC<<1] (u)
///           1  h[rB+rC] = rA          9  h[rB+rC<<1] = rA
///           2  rA = h[rB+rC] (s)      a  rA = h[rB+rC<<1] (s)
///           3  h[rB+rC] = rA.h        b  h[rB+rC<<1] = rA.h
/// ```
///
/// The specification has six of the eight and scales in only one of the four
/// that should: `sh` at `imm1619=9` computes `eregB + eregC<<1`, while the two
/// scaled loads at 8 and 0xa are byte-for-byte copies of their unscaled
/// siblings, with the shift left in the comment. `clang --target=pi32v2 -O1`
/// lowers a four-way `switch` to a jump table read with `imm1619=8`, so this
/// is reached by ordinary compiled C.
fn indexed_halfword(hw: &[u16; 3], m: &mut dyn Machine) -> Option<Flow> {
    if hw[0] & 0xfff != 0xdd8 || hw[1] & 0b100 != 0 {
        return None;
    }
    let sel = hw[1] & 0xf;
    let base = gpr_read(m, hw[1] >> 4) as u32;
    let index = gpr_read(m, hw[1] >> 8) as u32;
    let addr = base.wrapping_add(index << ((sel >> 3) & 1));
    match sel & 0b11 {
        0 => {
            let v = m.mem_read(addr, 2);
            gpr_write(m, hw[1] >> 12, v);
        }
        2 => {
            let v = m.mem_read(addr, 2) as u16 as i16 as i32 as u32 as u64;
            gpr_write(m, hw[1] >> 12, v);
        }
        1 => {
            let v = gpr_read(m, hw[1] >> 12) & 0xffff;
            m.mem_write(addr, 2, v);
        }
        _ => {
            let v = (gpr_read(m, hw[1] >> 12) >> 16) & 0xffff;
            m.mem_write(addr, 2, v);
        }
    }
    Some(Flow::Next)
}

/// One of the ten comparisons the two conditional families share.
///
/// They share more than the list: they share its *order*. The long-jump
/// family selects a comparison with `ins0012` bits 0..=3, and the
/// conditional-block family with `ins0411` bits 3..=7 — and `(row >> 3) & 0xf`
/// of a block opcode is the jump family's code for the same comparison, for
/// all ten. Codes 4..=7, 0xe and 0xf are decoded by the vendor but printed
/// `??`, so nothing is known about them and nothing is executed.
fn compare(code: u8, a: u64, b: u64) -> Option<bool> {
    let (sa, sb) = (a as u32 as i32, b as u32 as i32);
    Some(match code {
        0x0 => a == b,
        0x1 => a != b,
        0x2 => a >= b,
        0x3 => a < b,
        0x8 => a > b,
        0x9 => a <= b,
        0xa => sa >= sb,
        0xb => sa < sb,
        0xc => sa > sb,
        0xd => sa <= sb,
        _ => return None,
    })
}

/// Whether a comparison code reads a flat immediate sign-extended.
///
/// The signed comparisons do, and so do the two equality codes, where the
/// comparison itself does not care but the constant does: `llvm-mc` prints
/// `-1` for those six and `4095` for the four unsigned inequalities, given the
/// same twelve bits.
fn code_is_signed(code: u8) -> bool {
    matches!(code, 0x0 | 0x1 | 0xa..=0xd)
}

/// The group-7 long conditional jumps — `ins0012 = 0x1f00 | kind<<5 | code`.
///
/// Six bytes: the condition in halfword 0, the operand in halfword 1, and a
/// halfword-counted signed displacement in halfword 2. Swept the same way as
/// the block grid, over `ins0012` 0x1f00..=0x1f7f, which gives four operand
/// kinds against the same ten comparison codes:
///
/// ```text
/// kind 0   a flat twelve-bit immediate, halfword-1 bits 0..=11
/// kind 1   #packedimm12
/// kind 2   eregC, halfword-1 bits 8..=11
/// kind 3   a bit test against #packedimm12; only codes 0 and 1 exist,
///          as `== 0` and `!= 0`
/// ```
///
/// Bit 4 is not part of the grid: `0x1f10`..=`0x1f1f` and `0x1f30`..=`0x1f3f`
/// decode as halfword stores.
fn jump_grid(hw: &[u16; 3], next: u32, m: &mut dyn Machine) -> Option<Flow> {
    let ins = hw[0] & 0x1fff;
    if ins & 0x1f90 != 0x1f00 {
        return None;
    }
    let code = (ins & 0xf) as u8;
    let kind = (ins >> 5) & 3;
    let a = gpr_read(m, hw[1] >> 12);
    let taken = if kind == 3 {
        match code {
            0 => a & packed(hw) == 0,
            1 => a & packed(hw) != 0,
            _ => return None,
        }
    } else {
        let b = match kind {
            0 => flat12(hw[1], code_is_signed(code)),
            1 => packed(hw),
            _ => gpr_read(m, hw[1] >> 8),
        };
        compare(code, a, b)?
    };
    if !taken {
        return Some(Flow::Next);
    }
    // `jaddr16e: res is imm3247s [ res = imm3247s * 2 + inst_next; ]`
    // (pi32v2.slaspec:383) — halfwords, signed, from the following
    // instruction.
    let delta = (hw[2] as i16 as i32).wrapping_mul(2);
    Some(Flow::Goto(next.wrapping_add(delta as u32)))
}

/// `movz regA, #imm1631` — `ins0411=0x004`.
///
/// The one instruction here whose specification form is wrong in its p-code
/// rather than in its operands: it zero-extends a sixteen-bit immediate into a
/// thirty-two-bit register, and the vendor sign-extends. `llvm-mc` prints
/// `r2 = -69` where the specification prints `movz r2, #0xffbb`; the two
/// differ for every immediate with bit 15 set, which is 32768 of the 65536.
fn movz_is_signed(hw: &[u16; 3], m: &mut dyn Machine) -> Option<Flow> {
    if (hw[0] >> 4) & 0xff != 0x04 {
        return None;
    }
    gpr_write(m, hw[0], hw[1] as i16 as i32 as u32 as u64);
    Some(Flow::Next)
}

/// `add regA, eregA, #imm` — `ins0411=0x13`, one quarter of a wider field.
///
/// Rows 0x10..=0x13 of this family are the four quarters of a single signed
/// fourteen-bit immediate: the low twelve bits are halfword-1 bits 0..=11 and
/// the high two are halfword-0 bits 4..=5, which is to say the low two bits of
/// `ins0411` itself. Measured against `llvm-mc` with the field at 0x400:
///
/// ```text
/// ins0411  bits 4..=5  vendor         specification
///   0x10       00      +0x400         imm1627                   agrees
///   0x11       01      +0x1400        imm1627 + 4096            agrees
///   0x12       10      -0x1c00        spliced from imm0405      agrees
///   0x13       11      -0xc00         imm1627s                  WRONG
/// ```
///
/// Line 99 builds its quarter the general way, out of `imm1627 | imm0405<<12`,
/// and is right. Line 90 reaches for the stock `imm1627s` subtable instead,
/// which sign-extends twelve bits and so throws away the quarter the row is
/// in. That is accidentally correct for the half of the row with bit 11 set --
/// there `sext12(imm)` and `imm - 4096` are the same number -- and off by
/// exactly +4096 for the other half.
///
/// The field is a quarter, not a sign: the correct value is `imm - 4096`, in
/// the range -4096..=-1, and never positive. `llvm-mc` reads `30 e1 d0 04` as
/// `r0 = r0 + -2864`; real Ghidra, like the specification, reads
/// `add r0, r0, #0x4d0`. Finding 13.
///
/// The three other `imm1627s` uses in this specification -- the `+=` to memory
/// at `arithops.sinc:128` and the two conditional-block rows -- were swept the
/// same way and are genuinely twelve-bit signed, so the claim here is this one
/// row.
fn add_imm14_quarter(hw: &[u16; 3], m: &mut dyn Machine) -> Option<Flow> {
    if (hw[0] >> 4) & 0xff != 0x13 {
        return None;
    }
    let imm = ((hw[1] & 0xfff) as u32).wrapping_sub(4096);
    let v = gpr_read(m, hw[1] >> 12) as u32;
    gpr_write(m, hw[0], v.wrapping_add(imm) as u64);
    Some(Flow::Next)
}

/// `sextra regA, eregA, pos, len` — `ins0411=0x1b` with `imm1617=1`.
///
/// The signed bitfield extract. Its body is its unsigned twin's with one
/// `sext` added:
///
/// ```text
/// :uextra ...  { ... regA =      (eregA & smask) >> imm2327;  }
/// :sextra ...  { ... regA = sext((eregA & smask) >> imm2327); }
/// ```
///
/// and that `sext` does nothing. SLEIGH's `sext` extends to the size its
/// context demands, and here the operand is already four bytes and the
/// destination is a four-byte register — so the two constructors compile to
/// the same p-code, and the signed extract returns its field zero-extended.
/// What needs extending is bit `len - 1` of the *field*, which no width in the
/// expression mentions.
///
/// Not an inference. `clang --target=pi32v2 -O1` lowers
/// `((a * c) << 4) >> 5` — an arithmetic shift in C — to a single
/// `sextra(r0, p:1, l:27)`, so the compiler's own choice of this instruction
/// says it sign-extends. With `a = 1`, `c = -2` the host returns -1 and the
/// specification's reading returns 0x07ffffff: every bit above the field is
/// wrong whenever the field's top bit is set, which is half the inputs.
/// Finding 15.
///
/// ```text
/// halfword 1   15..12  source
///              11.. 7  pos
///               6.. 2  len
///               1.. 0  1 for `sextra`, 0 for `uextra`
/// ```
///
/// A `len` of zero is left to the specification: the field is empty, there is
/// no bit to extend from, and whether the hardware reads zero as zero or as
/// the full width is not something any oracle here can answer.
fn signed_extract(hw: &[u16; 3], m: &mut dyn Machine) -> Option<Flow> {
    if hw[0] & 0xff0 != 0x1b0 || hw[1] & 3 != 1 {
        return None;
    }
    let len = ((hw[1] >> 2) & 0x1f) as u32;
    if len == 0 {
        return None;
    }
    let pos = ((hw[1] >> 7) & 0x1f) as u32;
    let v = gpr_read(m, hw[1] >> 12) as u32;
    let field = (v >> pos) & (((1u64 << len) - 1) as u32);
    let sh = 32 - len;
    gpr_write(m, hw[0], ((((field << sh) as i32) >> sh) as u32) as u64);
    Some(Flow::Next)
}

/// One single-register shift, by a count that has already been debiased.
///
/// `right` and `arith` are the two selector bits the encoding carries. A left
/// shift has no arithmetic variant to distinguish — two's complement discards
/// its high bits either way — so `arith` only reaches the right shifts.
#[inline]
fn shift_by(v: u32, count: u32, right: bool, arith: bool) -> u32 {
    match (right, arith) {
        (false, _) => v.checked_shl(count).unwrap_or(0),
        (true, false) => v.checked_shr(count).unwrap_or(0),
        (true, true) => match count {
            0..=31 => ((v as i32) >> count) as u32,
            _ => ((v as i32) >> 31) as u32,
        },
    }
}

/// The two-byte shifts — all of group 5 — with an encoded count of zero.
///
/// The five-bit count in halfword-0 bits 8..=12 is *biased*: it carries 1..=31
/// directly and spends its zero on 32, the one count a five-bit field could
/// not otherwise reach. The specification reads it raw, so every encoding with
/// the field at zero shifts by nothing where the hardware shifts the register
/// out entirely — an identity where the answer is 0.
///
/// ```text
/// $ llvm-mc --disassemble --triple=pi32v2   # 13 a0
/// r3 = r1 << 32
/// $ pi32d                                   # and real Ghidra
/// lsl r3, r1, 0x0
/// ```
///
/// Group 5 is four forms and nothing else: halfword-0 bit 7 picks the
/// direction and bit 3 the arithmetic variant, which between them cover all
/// four of `lsl`/`lsr`/`qasl`/`qasr`. So the affected set is exactly
/// `0xa000..=0xa0ff` — 256 encodings, eight destinations by eight sources by
/// four operators. Every other count in the group is read correctly, which is
/// why only the zero row is claimed. Finding 14a.
fn short_shift(hw: &[u16; 3], m: &mut dyn Machine) -> Option<Flow> {
    if hw[0] >> 13 != 5 || (hw[0] >> 8) & 0x1f != 0 {
        return None;
    }
    let v = gpr_read(m, (hw[0] >> 4) & 7) as u32;
    let r = shift_by(v, 32, (hw[0] >> 7) & 1 == 1, (hw[0] >> 3) & 1 == 1);
    gpr_write(m, hw[0] & 7, r as u64);
    Some(Flow::Next)
}

/// The four-byte shift by an immediate — `ins0011=0x1c0` — with its count at
/// zero.
///
/// The same biased field as [`short_shift`], assembled from two pieces:
/// `imm6 = (imm2425 << 4) | imm1619`, halfword-1 bits 8..=9 and 0..=3. Only
/// `imm2425` in {0,1} is a shift at all — 2 and 3 are `pfetch` and `rep` — so
/// the field is the same 1..=31-plus-32 as the two-byte form rather than the
/// six bits it is spliced out of.
///
/// ```text
/// halfword 1   15..12  destination
///              11..10  operator: 0 <<, 1 <<<, 2 >>, 3 >>>
///               9.. 8  the count's high bit (2 and 3 are other instructions)
///               7.. 4  source
///               3.. 0  the count's low four bits
/// ```
///
/// 1024 encodings at `0xe1c0` and the same 1024 at `0xf1c0`, halfword-0 bit 12
/// being free. Finding 14a.
fn long_shift(hw: &[u16; 3], m: &mut dyn Machine) -> Option<Flow> {
    if hw[0] & 0xfff != 0x1c0 || hw[1] & 0x030f != 0 {
        return None;
    }
    let (right, arith) = match (hw[1] >> 10) & 3 {
        0 | 1 => (false, false),
        2 => (true, false),
        _ => (true, true),
    };
    let v = gpr_read(m, (hw[1] >> 4) & 0xf) as u32;
    let r = shift_by(v, 32, right, arith);
    gpr_write(m, hw[1] >> 12, r as u64);
    Some(Flow::Next)
}

#[inline]
fn gpr_read(m: &mut dyn Machine, n: u16) -> u64 {
    let (off, size) = ATTACH_LOC[GPR][(n & 0xf) as usize];
    m.reg_read(off, size)
}

#[inline]
fn gpr_write(m: &mut dyn Machine, n: u16, v: u64) {
    let (off, size) = ATTACH_LOC[GPR][(n & 0xf) as usize];
    m.reg_write(off, size, v);
}

/// The flat twelve-bit immediate, halfword-1 bits 0..=11.
///
/// `ifcnt` and `elsecnt` take bits 12..=15, so the field is exactly the low
/// twelve. The `if` rows read it unsigned and the `ifs` and equality rows
/// sign-extend it; `llvm-mc` prints 4095 for the first and -1 for the second,
/// which is how the two were told apart.
#[inline]
fn flat12(hw1: u16, signed: bool) -> u64 {
    let v = (hw1 & 0xfff) as u32;
    if signed {
        (((v << 20) as i32) >> 20) as u32 as u64
    } else {
        v as u64
    }
}

#[inline]
fn packed(hw: &[u16; 3]) -> u64 {
    pi32v2_isa::sub::packedimm12_vendor_value(hw) as u32 as u64
}

/// The group-7 conditional-block grid.
fn if_block(hw: &[u16; 3], m: &mut dyn Machine) -> Option<Flow> {
    let op = ((hw[0] >> 4) & 0xff) as u8;
    let kind = op & 0b11;
    // Kind 0 is the relative-branch form of the same condition, which is an
    // ordinary instruction with a target and not a block. The specification
    // has all of those.
    // Every block row has bit 7 set — the sweep found the grid in
    // `ins0411` 0x80..=0xef and nowhere below — and bit 2 is not part of it at
    // all: `0x85`, `0x8d`, `0x94` and the rest are other instructions. Both
    // tests are needed, because the comparison code below is `(row >> 3) &
    // 0xf`, which cannot tell `0x40` from `0xc0`.
    if kind == 0 || op & 0b1000_0100 != 0b1000_0000 {
        return None;
    }
    // Halfword-0 bit 12 is not part of `ins0411` and is not part of this
    // grid: the whole grid was measured with it clear. Set, the same eight
    // bits belong to the compare-and-branch family, which constrains bits
    // 7..=12 instead — `a0 f9 05 6a` is `if (r0 < 309) goto +10`, four bytes,
    // and reading it as a block both skipped the branch and clobbered `cres`.
    // That cost a wrong answer out of `pi32v2ctl exec` and nothing else:
    // nothing traps when a taken branch is quietly not taken.
    if hw[0] & 0x1000 != 0 {
        return None;
    }
    let row = op & 0xf8;
    let a = gpr_read(m, hw[0]);

    // The bit-test row has its own shape: kinds 2 and 3 are the two
    // polarities of the same test rather than two operand widths, and kind 1
    // takes its polarity from bit 7 of imm1623.
    if row == 0xa0 {
        let cres = match kind {
            1 => {
                let b = gpr_read(m, hw[1] >> 8);
                match hw[1] & 0xff {
                    0x00 => a & b == 0,
                    0x80 => a & b != 0,
                    // `llvm-mc` prints `if (rA ?? rB)` for every other value:
                    // it decodes the opcode but has no name for the operand.
                    // Nothing is known, so nothing is executed.
                    _ => return None,
                }
            }
            2 => a & packed(hw) == 0,
            3 => a & packed(hw) != 0,
            _ => return None,
        };
        m.reg_write(regs::CRES, 4, cres as u64);
        return Some(Flow::Next);
    }

    let code = (row >> 3) & 0xf;
    let b = match kind {
        1 => gpr_read(m, hw[1] >> 8),
        2 => packed(hw),
        _ => flat12(hw[1], code_is_signed(code)),
    };
    let cres = compare(code, a, b)?;
    m.reg_write(regs::CRES, 4, cres as u64);
    Some(Flow::Next)
}

/// `umax`, `smax`, and the aliases of all four of the family.
///
/// The specification has `umin`/`smin` at `ins0011=0x435` with `imm1619`
/// selecting signed, and nothing at `0x434`. Disassembling `ins0011` 0x434
/// through 0x437 against `imm1619` 0..=3 shows the family is four opcodes
/// wide only in appearance: bit 1 of `ins0011` and bits 1..=3 of `imm1619`
/// are ignored, so `0x436`/`0x437` alias `0x434`/`0x435` and every odd
/// `imm1619` is the signed form. The bodies mirror the specification's own
/// `umin`/`smin` with the comparison reversed.
fn min_max(hw: &[u16; 3], m: &mut dyn Machine) -> Option<Flow> {
    let ins = hw[0] & 0xfff;
    if ins & 0xffc != 0x434 {
        return None;
    }
    let min = ins & 1 == 1;
    let signed = hw[1] & 1 == 1;
    let b = gpr_read(m, hw[1] >> 4);
    let c = gpr_read(m, hw[1] >> 8);
    let take_b = match (min, signed) {
        (true, true) => (b as u32 as i32) <= (c as u32 as i32),
        (true, false) => b <= c,
        (false, true) => (b as u32 as i32) >= (c as u32 as i32),
        (false, false) => b >= c,
    };
    gpr_write(m, hw[1] >> 12, if take_b { b } else { c });
    Some(Flow::Next)
}

/// `rA = h[sp+imm12] (s)` — `ins0011=0x9d9`.
///
/// The specification has the unsigned load and the store at `0x9d8`, where
/// bit 16 — the offset field's low bit, which an even offset never needs —
/// chooses between them. `0x9d9` is the sign-extending load; the vendor
/// rejects it with bit 16 set, so there is no signed store and this does not
/// invent one.
fn stack_half_signed(hw: &[u16; 3], m: &mut dyn Machine) -> Option<Flow> {
    if hw[0] & 0xfff != 0x9d9 || hw[1] & 1 != 0 {
        return None;
    }
    let sp = m.reg_read(regs::SP, 4) as u32;
    let addr = sp.wrapping_add((hw[1] & 0xffe) as u32);
    let v = m.mem_read(addr, 2) as u16 as i16 as i32 as u32 as u64;
    gpr_write(m, hw[1] >> 12, v);
    Some(Flow::Next)
}

#[cfg(test)]
mod tests {
    use super::*;
    use pi32v2_isa::{FORMS, REGISTERS};

    /// A machine with nothing but registers, for the arithmetic.
    struct Bare {
        regs: crate::regs::Regs,
        /// A small flat memory, so that an instruction reading or writing the
        /// wrong address is visible rather than silently reading zero.
        mem: Vec<u8>,
    }

    impl Default for Bare {
        fn default() -> Self {
            // Filled with a pattern, so a two-byte read says where it came
            // from and a sign-extending load has something to sign-extend.
            let mut mem = vec![0u8; 0x1000];
            for (i, b) in mem.iter_mut().enumerate() {
                *b = (0x80 | (i & 0x7f)) as u8;
            }
            Self {
                regs: crate::regs::Regs::new(),
                mem,
            }
        }
    }

    impl Machine for Bare {
        fn reg_read(&mut self, off: u32, size: u8) -> u64 {
            self.regs.read(off, size)
        }
        fn reg_write(&mut self, off: u32, size: u8, value: u64) {
            self.regs.write(off, size, value);
        }
        fn mem_read(&mut self, addr: u32, size: u8) -> u64 {
            let mut v = 0u64;
            for i in 0..size as usize {
                let a = (addr as usize).wrapping_add(i) % self.mem.len();
                v |= (self.mem[a] as u64) << (i * 8);
            }
            v
        }
        fn mem_write(&mut self, addr: u32, size: u8, value: u64) {
            for i in 0..size as usize {
                let a = (addr as usize).wrapping_add(i) % self.mem.len();
                self.mem[a] = (value >> (i * 8)) as u8;
            }
        }
        fn userop(&mut self, _name: &'static str, _args: &[u64]) {}
        fn delay_slot(&mut self, _n: u32) {
            unreachable!("no form here declares a delay slot")
        }
    }

    fn cres_of(hw0: u16, hw1: u16, r: &[(u32, u32)]) -> Option<bool> {
        let mut m = Bare::default();
        for (n, v) in r {
            m.regs.set_gpr(*n, *v);
        }
        let flow = exec(&[hw0, hw1, 0], 0, &mut m)?;
        assert!(matches!(flow, Flow::Next));
        Some(m.regs.read(regs::CRES, 4) != 0)
    }

    fn ite(op: u8) -> u16 {
        0xe000 | ((op as u16) << 4)
    }

    #[test]
    fn attach_group_two_is_the_sixteen_general_registers() {
        assert_eq!(ATTACH_LOC[GPR].len(), 16);
        for (i, (off, size)) in ATTACH_LOC[GPR].iter().enumerate() {
            assert_eq!(*size, 4);
            assert_eq!(*off, regs::R0 + 4 * i as u32);
            let want = format!("r{i}");
            assert!(
                REGISTERS
                    .iter()
                    .any(|(n, o, s)| *n == want && *o == *off && *s == 4),
                "{want} is not a four-byte register at {off:#x}"
            );
        }
    }

    /// Where a specification form and this module disagree, if they do.
    ///
    /// Runs both against the same bits on the same machine and compares
    /// everything an instruction of either grid can change: `cres` and the
    /// control flow.
    fn disagreement(id: u16, hw: [u16; 3], a: u32, b: u32) -> Option<String> {
        const NEXT: u32 = 0x1006;
        let run = |semext: bool| {
            let mut m = Bare::default();
            m.regs.set_gpr((hw[0] & 0xf).into(), a);
            m.regs.set_gpr((hw[1] >> 12).into(), a);
            m.regs.set_gpr(((hw[1] >> 8) & 0xf).into(), b);
            let flow = if semext {
                exec(&hw, NEXT, &mut m)?
            } else {
                pi32v2_isa::exec_form(id, &hw, NEXT - 6, NEXT, &mut m)
            };
            let pc = match flow {
                Flow::Next => NEXT,
                Flow::Goto(t) | Flow::Call(t) | Flow::Return(t) => t,
                Flow::Unimplemented => return None,
            };
            Some((
                m.regs.read(regs::CRES, 4),
                pc,
                (0..64u32)
                    .map(|i| m.regs.read(i * 4, 4))
                    .collect::<Vec<_>>(),
                m.mem,
            ))
        };
        let (mine, theirs) = (run(true)?, run(false)?);
        if mine == theirs {
            return None;
        }
        Some(format!(
            "{} {:04x} {:04x} {:04x} a={a:#010x} b={b:#010x}: spec cres={} pc={:#x}, \
             measured cres={} pc={:#x}{}",
            FORMS[id as usize].src,
            hw[0],
            hw[1],
            hw[2],
            theirs.0,
            theirs.1,
            mine.0,
            mine.1,
            match (mine.2 != theirs.2, mine.3 != theirs.3) {
                (true, true) => " (registers and memory differ too)",
                (true, false) => " (registers differ too)",
                (false, true) => " (memory differs too)",
                (false, false) => "",
            }
        ))
    }

    /// Every encoding of the two measured grids, with a spread of operands.
    ///
    /// The encodings are swept rather than rebuilt from `FormDef`, so what is
    /// compared is whatever the *decoder* says each one is -- which is the
    /// thing the stepper will actually run.
    fn grid_encodings() -> Vec<([u16; 3], u8)> {
        const HW1: &[u16] = &[
            0x0000, 0x0001, 0x0653, 0x0fff, 0x0355, 0x08c4, 0x0f00, 0x1653,
        ];
        let mut out = Vec::new();
        // The conditional-block grid, with halfword-0 bit 12 both clear and
        // set. Set, these eight bits are not the grid at all but the
        // compare-and-branch family, which constrains bits 7..=12; sweeping
        // only the clear half is how `if_block` came to claim `jb`, decide
        // its condition from the wrong operand and drop the branch. The
        // encodings are here so that any future widening of the claim has to
        // argue with a failing test rather than with a comment.
        for op in 0x80u16..=0xefu16 {
            for &hw1 in HW1 {
                out.push(([0xe000 | (op << 4), hw1, 0], 4));
                out.push(([0xf000 | (op << 4), hw1, 0], 4));
            }
        }
        // The long conditional jumps.
        for ins in 0x1f00u16..=0x1f7fu16 {
            for &hw1 in HW1 {
                out.push(([0xe000 | ins, hw1, 0x0008], 6));
            }
        }
        // The other families, each over its whole selector range and with
        // register fields that are distinct from one another, so a misread
        // field shows up as a wrong register rather than by luck.
        for ins in [
            0x434u16, 0x435, 0x436, 0x437, 0xdd8, 0x9d8, 0x9d9, 0x1c0, 0x1c4, 0x1c8,
        ] {
            for sel in 0u16..16 {
                out.push(([0xe000 | ins, (1 << 12) | (2 << 8) | (3 << 4) | sel, 0], 4));
            }
            for off in [0x0000u16, 0x0002, 0x0004, 0x0ffe] {
                out.push(([0xe000 | ins, (1 << 12) | off, 0], 4));
            }
        }
        // The sixty-four-bit shifts and the pair divide, whose selectors sit
        // in halfword-1 bits 10..=11 and 0..=4 rather than in the low nibble
        // the loop above sweeps.
        for ins in [0x1d0u16, 0x1d8, 0x1f4, 0x1f6] {
            for pair in [0u16, 1, 3] {
                for sel in 0u16..16 {
                    for count in [0u16, 1, 0x0f, 0x31f] {
                        let hw1 = (pair << 13) | (sel << 8) | count;
                        out.push(([0xe000 | ins, hw1, 0], 4));
                        out.push(([0xe000 | ins, hw1 | (sel << 10), 0], 4));
                    }
                }
            }
        }
        // The inline `bitmask` constant at `ins0011=96`, over both of its
        // selectors and several payloads: `imm2425` and `imm2627` sit in
        // halfword-1 bits 8..=9 and 10..=11, which no other loop here
        // reaches.
        for s2425 in 0u16..4 {
            for s2627 in 0u16..4 {
                for payload in [0x00u16, 0x01, 0x04, 0x7f, 0x80, 0xff] {
                    let hw1 = (3 << 12) | (s2627 << 10) | (s2425 << 8) | payload;
                    out.push(([0xe000 | 96, hw1, 0], 4));
                }
            }
        }
        // All four quarters of the group-7 add-immediate's fourteen-bit
        // field, with a destination register (r5) distinct from the sources
        // `HW1` names. Only the top quarter is wrong, so the other three are
        // here to hold `add_imm14_quarter` to the one row it claims.
        for op in 0x10u16..=0x13 {
            for &hw1 in HW1 {
                out.push(([0xe000 | (op << 4) | 5, hw1, 0], 4));
            }
        }
        // The single-register shifts, both widths, at the zero count and at
        // non-zero ones. Group 5 is four forms and nothing else: halfword-0
        // bit 7 picks the direction and bit 3 the arithmetic variant, so this
        // loop is the whole group. Only the zero count is claimed, and the
        // non-zero neighbours are here to say so.
        for right in 0u16..2 {
            for arith in 0u16..2 {
                let sel = (right << 7) | (arith << 3);
                for &(a, b) in &[(3u16, 1u16), (5, 2), (7, 0)] {
                    let regs = (b << 4) | a;
                    out.push(([0xa000 | sel | regs, 0, 0], 2)); // count 32
                    out.push(([0xa100 | sel | regs, 0, 0], 2)); // count 1
                    out.push(([0xb000 | sel | regs, 0, 0], 2)); // count 16
                }
            }
        }
        for op in 0u16..4 {
            for count in [0x0000u16, 0x0001, 0x0100, 0x000f] {
                let hw1 = 0x3010 | (op << 10) | count;
                out.push(([0xe1c0, hw1, 0], 4));
                out.push(([0xf1c0, hw1, 0], 4));
            }
        }
        // Both bitfield extracts, over every position and length and both
        // signednesses. The unsigned one is correct and must stay untouched;
        // sweeping the whole field rather than the signed half is what holds
        // `signed_extract` to the selector bit it tests.
        for signed in 0u16..2 {
            for pos in 0u16..32 {
                for len in 0u16..32 {
                    let hw1 = (3 << 12) | (pos << 7) | (len << 2) | signed;
                    out.push(([0xe1b0, hw1, 0], 4));
                }
            }
        }
        // `movz` and its `movl`/`movh` neighbours.
        for op in 0x00u16..=0x0f {
            for &hw1 in &[0x0000u16, 0x0001, 0x7fff, 0x8000, 0xffbb, 0xffff] {
                out.push(([0xe000 | (op << 4) | 2, hw1, 0], 4));
            }
        }
        // The five register-list rows, every nibble. These are group 0, not
        // group 7, and two bytes rather than four; the sweep reaches them so
        // that `stack_list`'s claim over row 0x43_ -- where the specification
        // does have a production, and gets the order wrong -- is held to the
        // same standard as the grids above.
        for row in 67u16..=71 {
            for n in 0u16..16 {
                out.push(([(row << 4) | n, 0, 0], 2));
            }
        }
        out
    }

    /// The override must change nothing except at the listed defects.
    ///
    /// This module claims whole opcode *grids*, specification forms included,
    /// because the vendor's table is regular and the specification's is not --
    /// so no bit in the encoding says "the spec is wrong here". That is only
    /// safe if the claim is provably a no-op everywhere else, which is what
    /// this checks: every encoding of both grids that the specification can
    /// decode is run both ways, over operands that reach both outcomes of
    /// every comparison, signed and unsigned. Any form that differs must be
    /// named in [`DEFECTS`].
    #[test]
    fn the_override_agrees_with_the_specification_except_where_listed() {
        let operands: &[(u32, u32)] = &[
            (0, 0),
            (1, 0),
            (0, 1),
            (5, 7),
            (7, 5),
            (0xffff_ffff, 1),
            (1, 0xffff_ffff),
            (0x8000_0000, 0x7fff_ffff),
            (1619, 1619),
            (1620, 1619),
            (0x5555_5555, 0x5555_5555),
            // The two readings of the compare-and-branch immediate at
            // `hw1 = 0x0653` and `imm0406 = 4`: the specification's 515 and
            // the vendor's -509. Without an operand equal to one of them,
            // `je`'s unsigned field is invisible -- the branch is simply not
            // taken either way.
            (515, 0),
            (0xffff_fe03, 0),
        ];
        let mut found: std::collections::BTreeSet<&str> = Default::default();
        let mut report = Vec::new();
        let mut compared = 0usize;
        for (hw, len) in grid_encodings() {
            let mut bytes = [0u8; 6];
            for (i, h) in hw.iter().enumerate() {
                bytes[2 * i..2 * i + 2].copy_from_slice(&h.to_le_bytes());
            }
            let Some(insn) = pi32v2_dis::decode_pure(&bytes[..len as usize], 0x1000) else {
                continue;
            };
            let Some(pi32v2_dis::FormRef::Spec(id)) = insn.form else {
                continue;
            };
            if insn.len != len {
                continue;
            }
            for &(a, b) in operands {
                compared += 1;
                if let Some(d) = disagreement(id, hw, a, b) {
                    found.insert(FORMS[id as usize].src);
                    if report.len() < 30 {
                        report.push(d);
                    }
                }
            }
        }
        assert!(
            compared > 2000,
            "only {compared} comparisons: the sweep is not reaching the grids"
        );
        let listed: std::collections::BTreeSet<&str> = DEFECTS.iter().map(|d| d.spec_src).collect();
        let unlisted: Vec<_> = found.difference(&listed).copied().collect();
        assert!(
            unlisted.is_empty(),
            "{} specification form(s) disagree with the measured grids but are \
             not in DEFECTS:\n  {}\n\nwitnesses:\n  {}",
            unlisted.len(),
            unlisted.join("\n  "),
            report.join("\n  ")
        );
    }

    /// Every entry's witness must actually disagree.
    ///
    /// The dual of the sweep above: that one proves the table is not too
    /// short, this proves it is not too long. Without it an entry could
    /// outlive the defect it names -- if upstream fixes one, or if a witness
    /// is mistranscribed -- and go on excusing an override that is doing
    /// nothing.
    #[test]
    fn every_defect_is_visible_at_its_own_witness() {
        let operands: &[(u32, u32)] = &[
            (0, 0),
            (1, 0),
            (0, 1),
            (5, 7),
            (7, 5),
            (0xffff_ffff, 1),
            (1619, 1619),
            (1620, 1619),
            (0xffff_f7bb, 3),
            // `je`'s witness compares against 558 unsigned and -466 signed.
            (558, 0),
            (0xffff_fe2e, 0),
        ];
        for d in DEFECTS {
            let bytes: Vec<u8> = d
                .witness
                .split_whitespace()
                .map(|b| u8::from_str_radix(b, 16).expect("witness is hex bytes"))
                .collect();
            // Address zero, so a pc-relative target renders the way
            // `pi32d --classify` prints it, which is where `spec_says` was
            // copied from.
            let insn = pi32v2_dis::decode_pure(&bytes, 0).unwrap_or_else(|| {
                panic!(
                    "{}: the specification cannot decode its own witness \
                    `{}`",
                    d.spec_src, d.witness
                )
            });
            let Some(pi32v2_dis::FormRef::Spec(id)) = insn.form else {
                panic!(
                    "{}: `{}` is not a specification form",
                    d.spec_src, d.witness
                );
            };
            assert_eq!(
                FORMS[id as usize].src, d.spec_src,
                "`{}` decodes as {} , not as the form the entry names",
                d.witness, FORMS[id as usize].src
            );
            assert_eq!(
                insn.len as usize,
                bytes.len(),
                "{}: `{}` is {} bytes but decodes as {}",
                d.spec_src,
                d.witness,
                bytes.len(),
                insn.len
            );
            assert_eq!(
                insn.text(),
                d.spec_says,
                "{}: the entry misquotes what the specification says",
                d.spec_src
            );
            let hw = insn.halfwords();
            assert!(
                operands
                    .iter()
                    .any(|&(a, b)| disagreement(id, hw, a, b).is_some()),
                "{}: the specification and this module agree at `{}` for every \
                 operand tried, so the entry has nothing to excuse",
                d.spec_src,
                d.witness
            );
        }
    }

    /// The add-immediate is one fourteen-bit field, not four unrelated rows.
    ///
    /// Rows 0x10..=0x13 were swept against `llvm-mc` with the twelve-bit field
    /// at 0x400, and the four answers are a single signed fourteen-bit number
    /// whose high bits are the low two bits of `ins0411`. This pins both
    /// halves of that claim: the arithmetic, and the fact that only the top
    /// quarter needs the override -- a handler that widened to the whole
    /// family would silently re-break the three rows the specification gets
    /// right.
    #[test]
    fn the_add_immediate_is_one_fourteen_bit_field() {
        // (ins0411, twelve-bit field, what `llvm-mc` prints), measured.
        let measured: &[(u16, u16, i32)] = &[
            (0x10, 0x0400, 1024),
            (0x11, 0x0400, 5120),
            (0x12, 0x0400, -7168),
            (0x13, 0x0400, -3072),
            (0x13, 0x0000, -4096),
            (0x13, 0x0001, -4095),
            (0x13, 0x07ff, -2049),
            (0x13, 0x0800, -2048),
            (0x13, 0x0fff, -1),
            (0x13, 0x04d0, -2864),
        ];
        for &(op, field, want) in measured {
            let raw = (((op & 3) as i32) << 12) | field as i32;
            assert_eq!(
                (raw << 18) >> 18,
                want,
                "ins0411={op:#x} field={field:#x} is not the same field"
            );
            let hw = [0xe000 | (op << 4) | 5, field, 0];
            let mut m = Bare::default();
            m.regs.set_gpr(0, 100);
            let claimed = exec(&hw, 0, &mut m).is_some();
            assert_eq!(
                claimed,
                op == 0x13,
                "ins0411={op:#x}: this module claims the wrong set of rows"
            );
            if claimed {
                assert_eq!(
                    m.regs.gpr(5),
                    100i32.wrapping_add(want) as u32,
                    "ins0411={op:#x} field={field:#x}"
                );
            }
        }
    }

    /// A shift count of zero shifts by the whole width, in both widths.
    ///
    /// Measured from `llvm-mc`, which prints `r3 = r0 << 32` for `03 a0` and
    /// `r3 = r0 << 1` for `03 a1`: the five-bit field carries 1..=31 and
    /// spends its zero on the count it could not otherwise reach. What the
    /// *result* of a full-width shift is cannot be measured — no oracle
    /// executes pi32v2 and no compiler emits the encoding — so the three
    /// answers below are the barrel-shifter reading the encoding implies, and
    /// are inferred, exactly as the 64-bit pair shift's already are.
    #[test]
    fn a_shift_count_of_zero_shifts_by_the_whole_width() {
        // (selector bits in halfword 0, source, expected destination)
        let two_byte: &[(u16, u32, u32)] = &[
            (0x000, 0x8000_0001, 0),           // lsl
            (0x080, 0x8000_0001, 0),           // lsr
            (0x008, 0x8000_0001, 0),           // qasl
            (0x088, 0x8000_0001, 0xffff_ffff), // qasr, sign replicated
            (0x088, 0x4000_0001, 0),           // qasr, positive
        ];
        for &(sel, src, want) in two_byte {
            let mut m = Bare::default();
            m.regs.set_gpr(0, src);
            // regAl = 3, regBl = 0, count field zero.
            assert!(exec(&[0xa000 | sel | 3, 0, 0], 0, &mut m).is_some());
            assert_eq!(m.regs.gpr(3), want, "two-byte shift sel={sel:#05x}");
            // The same operator one count up is the specification's.
            let mut m = Bare::default();
            assert!(exec(&[0xa100 | sel | 3, 0, 0], 0, &mut m).is_none());
        }
        // (imm2627, source register, expected destination)
        let four_byte: &[(u16, u32, u32)] = &[
            (0, 0x8000_0001, 0),           // <<
            (1, 0x8000_0001, 0),           // <<<
            (2, 0x8000_0001, 0),           // >>
            (3, 0x8000_0001, 0xffff_ffff), // >>>
            (3, 0x4000_0001, 0),
        ];
        for &(op, src, want) in four_byte {
            for base in [0xe1c0u16, 0xf1c0] {
                let mut m = Bare::default();
                m.regs.set_gpr(1, src);
                // destination r3, source r1, count field zero.
                let hw1 = 0x3010 | (op << 10);
                assert!(exec(&[base, hw1, 0], 0, &mut m).is_some());
                assert_eq!(
                    m.regs.gpr(3),
                    want,
                    "four-byte shift op={op} at {base:#06x}"
                );
                // Count 1 belongs to the specification.
                let mut m = Bare::default();
                assert!(exec(&[base, hw1 | 1, 0], 0, &mut m).is_none());
            }
        }
    }

    /// The signed extract sign-extends and its unsigned twin does not.
    ///
    /// The first row is the measured one: `clang -O1` compiles
    /// `((a * c) << 4) >> 5` to `sextra(r0, p:1, l:27)`, and for `a = 1`,
    /// `c = -2` the register holds `0xfffffffe` and the host returns -1.
    #[test]
    fn the_signed_extract_extends_from_the_fields_top_bit() {
        // (pos, len, source, signed result, unsigned result)
        let cases: &[(u16, u16, u32, u32, u32)] = &[
            (1, 27, 0xffff_fffe, 0xffff_ffff, 0x07ff_ffff),
            (0, 1, 1, 0xffff_ffff, 1),
            (0, 1, 0, 0, 0),
            (0, 8, 0x0000_0080, 0xffff_ff80, 0x80),
            (0, 8, 0x0000_007f, 0x7f, 0x7f),
            (8, 8, 0x0000_8000, 0xffff_ff80, 0x80),
            (0, 31, 0x7fff_ffff, 0xffff_ffff, 0x7fff_ffff),
            (0, 31, 0x3fff_ffff, 0x3fff_ffff, 0x3fff_ffff),
        ];
        for &(pos, len, src, signed, unsigned) in cases {
            let hw1 = (3 << 12) | (pos << 7) | (len << 2);
            // The signed form is this module's.
            let mut m = Bare::default();
            m.regs.set_gpr(3, src);
            assert!(exec(&[0xe1b0, hw1 | 1, 0], 0, &mut m).is_some());
            assert_eq!(
                m.regs.gpr(0),
                signed,
                "sextra(p:{pos}, l:{len}) of {src:#010x}"
            );
            // The unsigned form is the specification's, and correct.
            let mut m = Bare::default();
            m.regs.set_gpr(3, src);
            assert!(exec(&[0xe1b0, hw1, 0], 0, &mut m).is_none());
            let flow =
                pi32v2_isa::exec_form(form_of(&[0xe1b0, hw1, 0]), &[0xe1b0, hw1, 0], 0, 4, &mut m);
            assert!(matches!(flow, Flow::Next));
            assert_eq!(
                m.regs.gpr(0),
                unsigned,
                "uextra(p:{pos}, l:{len}) of {src:#010x}"
            );
        }
    }

    /// The specification form id a given encoding decodes to.
    fn form_of(hw: &[u16; 3]) -> u16 {
        let mut bytes = [0u8; 6];
        for (i, h) in hw.iter().enumerate() {
            bytes[2 * i..2 * i + 2].copy_from_slice(&h.to_le_bytes());
        }
        let insn = pi32v2_dis::decode_pure(&bytes[..4], 0).expect("decodes");
        match insn.form {
            Some(pi32v2_dis::FormRef::Spec(id)) => id,
            _ => panic!("not a specification form"),
        }
    }

    #[test]
    fn every_defect_names_a_real_specification_form() {
        for d in DEFECTS {
            assert!(
                FORMS.iter().any(|f| f.src == d.spec_src),
                "{} is not a form in the specification",
                d.spec_src
            );
            assert!(overrides(d.spec_src));
        }
    }

    #[test]
    fn movz_sign_extends_its_immediate() {
        // The witness, and the boundary either side of bit 15.
        for (imm, want) in [
            (0xffbbu16, 0xffff_ffbbu32),
            (0x7fff, 0x0000_7fff),
            (0x8000, 0xffff_8000),
            (0xffff, 0xffff_ffff),
            (0x0361, 0x0000_0361),
        ] {
            let mut m = Bare::default();
            exec(&[0xe042, imm, 0], 0, &mut m).expect("movz is executed");
            assert_eq!(m.regs.gpr(2), want, "{imm:#06x}");
        }
        // `movl` and `movh` at 0x000 and 0x001 write a half each and are not
        // affected; the grid must not claim them.
        let mut m = Bare::default();
        assert!(exec(&[0xe002, 0xffbb, 0], 0, &mut m).is_none(), "movl");
        assert!(exec(&[0xe012, 0xffbb, 0], 0, &mut m).is_none(), "movh");
    }

    #[test]
    fn a_correct_specification_form_is_not_overridden() {
        // 0xDB is the `ifs <` flat form, which reads imm1627s and agrees with
        // the vendor. Its neighbour 0xD3 does not, and is listed.
        assert!(!overrides("pi32v2_ins_ifthenelse.sinc:157"));
        assert!(overrides("pi32v2_ins_ifthenelse.sinc:115"));
        assert!(!overrides("pi32v2_ins_logicops.sinc:94"));
    }

    // ───────────────────── the conditional-block grid ────────────────────

    #[test]
    fn the_register_rows_compare_the_right_way_round() {
        // r0 = 5, r6 = 7, with the operand kind 1 (eregC = 6).
        let regs = [(0, 5), (6, 7)];
        let hw1 = 6 << 8;
        for (op, want) in [
            (0x81u8, false), // ==
            (0x89, true),    // !=
            (0x91, false),   // >=
            (0x99, true),    // <
            (0xc1, false),   // >
            (0xc9, true),    // <=
            (0xd1, false),   // ifs >=
            (0xd9, true),    // ifs <
            (0xe1, false),   // ifs >
            (0xe9, true),    // ifs <=
        ] {
            assert_eq!(cres_of(ite(op), hw1, &regs), Some(want), "{op:#04x}");
        }
    }

    #[test]
    fn the_signed_rows_differ_from_the_unsigned_ones_on_a_negative() {
        // r0 = -1, r6 = 1. Unsigned: 0xffffffff > 1. Signed: -1 < 1.
        let regs = [(0, 0xffff_ffff), (6, 1)];
        let hw1 = 6 << 8;
        assert_eq!(cres_of(ite(0xc1), hw1, &regs), Some(true), "if >");
        assert_eq!(cres_of(ite(0xe1), hw1, &regs), Some(false), "ifs >");
        assert_eq!(cres_of(ite(0x99), hw1, &regs), Some(false), "if <");
        assert_eq!(cres_of(ite(0xd9), hw1, &regs), Some(true), "ifs <");
    }

    #[test]
    fn the_flat_immediate_is_signed_only_for_the_rows_that_print_it_signed() {
        // halfword 1 = 0x0fff: `llvm-mc` prints 4095 for the `if` rows and -1
        // for the `ifs` and equality rows.
        let regs = [(0, 0xffff_ffff)];
        // -1 == -1 only if the immediate is sign-extended.
        assert_eq!(cres_of(ite(0x83), 0x0fff, &regs), Some(true), "==");
        assert_eq!(cres_of(ite(0x8b), 0x0fff, &regs), Some(false), "!=");
        // 0xffffffff >= 4095 unsigned.
        assert_eq!(cres_of(ite(0x93), 0x0fff, &regs), Some(true), "if >=");
        // -1 >= -1 signed.
        assert_eq!(cres_of(ite(0xd3), 0x0fff, &regs), Some(true), "ifs >=");
        // -1 > -1 is false, where -1 > 4095 unsigned would be true.
        assert_eq!(cres_of(ite(0xe3), 0x0fff, &regs), Some(false), "ifs >");
        assert_eq!(cres_of(ite(0xc3), 0x0fff, &regs), Some(true), "if >");
    }

    #[test]
    fn the_flat_rows_read_the_witness_constant() {
        // Every witness in DEFECTS uses halfword-1 = 0x0653, which kind 3
        // reads as 1619.
        assert_eq!(cres_of(ite(0xe3), 0x0653, &[(0, 1620)]), Some(true));
        assert_eq!(cres_of(ite(0xe3), 0x0653, &[(0, 1619)]), Some(false));
        assert_eq!(cres_of(ite(0xc3), 0x0653, &[(0, 1620)]), Some(true));
        assert_eq!(cres_of(ite(0xcb), 0x0653, &[(0, 1619)]), Some(true));
        assert_eq!(cres_of(ite(0xeb), 0x0653, &[(0, 1620)]), Some(false));
    }

    #[test]
    fn the_packed_rows_read_the_vendors_expansion() {
        // halfword 1 = 0x0355: imm1623 = 0x55, selector 3, replicated to four
        // bytes. The specification reads the same bits as the flat 0x355.
        assert_eq!(
            pi32v2_isa::sub::packedimm12_vendor_value(&[0, 0x0355, 0]) as u32,
            0x5555_5555
        );
        assert_eq!(
            cres_of(ite(0x82), 0x0355, &[(0, 0x5555_5555)]),
            Some(true),
            "== packed"
        );
        assert_eq!(cres_of(ite(0x82), 0x0355, &[(0, 0x355)]), Some(false));
    }

    #[test]
    fn the_bit_test_row_has_both_polarities() {
        // kind 1 takes the polarity from bit 7 of imm1623.
        let regs = [(0, 0b1010), (6, 0b0100)];
        let hw1 = 6 << 8;
        assert_eq!(cres_of(ite(0xa1), hw1, &regs), Some(true), "(a & b) == 0");
        assert_eq!(
            cres_of(ite(0xa1), hw1 | 0x80, &regs),
            Some(false),
            "(a & b) != 0"
        );
        // An imm1623 the vendor cannot name is not executed.
        assert_eq!(cres_of(ite(0xa1), hw1 | 0x53, &regs), None);
        // kinds 2 and 3 are the two polarities of the packed test. This is
        // the one the specification gets wrong: it gives both to `!= 0`.
        assert_eq!(cres_of(ite(0xa2), 0x0355, &[(0, 0)]), Some(true));
        assert_eq!(cres_of(ite(0xa3), 0x0355, &[(0, 0)]), Some(false));
        assert_eq!(cres_of(ite(0xa2), 0x0355, &[(0, 0x5555_5555)]), Some(false));
        assert_eq!(cres_of(ite(0xa3), 0x0355, &[(0, 0x5555_5555)]), Some(true));
    }

    #[test]
    fn the_branch_kind_is_left_to_the_specification() {
        // Kind 0 of every row is `if (rA ? rB) goto target`, an ordinary
        // instruction the specification has. This module must not claim it.
        for row in [0x80u8, 0x88, 0x90, 0x98, 0xc0, 0xc8, 0xd0, 0xd8, 0xe0, 0xe8] {
            let mut m = Bare::default();
            assert!(
                exec(&[ite(row), 0x0653, 0], 0, &mut m).is_none(),
                "{row:#04x} is a branch, not a block"
            );
        }
    }

    #[test]
    fn a_row_the_vendor_does_not_define_is_not_executed() {
        // 0xb_ decodes as a register-list move, not a block; 0x84 is not a
        // block form at all. Neither must reach the grid.
        let mut m = Bare::default();
        assert!(exec(&[ite(0xb1), 0x0653, 0], 0, &mut m).is_none());
        assert!(exec(&[ite(0x85), 0x0653, 0], 0, &mut m).is_none());
    }

    #[test]
    fn only_the_three_groups_with_defects_are_claimed() {
        let mut m = Bare::default();
        // Group 0 holds the register lists and group 5 the two-byte shifts;
        // everything else here is group 7. Groups 1..=4 and 6 must be refused
        // whatever the rest of the encoding says, so this sweeps every
        // halfword-0 value of each rather than one sample -- the earlier
        // version of this test probed a single pattern and passed for
        // groups 0 and 5 by landing outside both claims, which is exactly the
        // reassurance it was supposed to provide and did not.
        for g in [1u16, 2, 3, 4, 6] {
            for low in 0..0x2000u16 {
                let hw = [(g << 13) | low, 0x0653, 0];
                assert!(
                    exec(&hw, 0, &mut m).is_none(),
                    "group {g} claimed at {:#06x}",
                    hw[0]
                );
            }
        }
        // And within the two that are claimed, only the rows that need it:
        // group 0 outside the five register-list rows, and group 5 at a
        // non-zero shift count.
        assert!(exec(&[0x0120, 0, 0], 0, &mut m).is_none());
        assert!(exec(&[0xa103, 0, 0], 0, &mut m).is_none());
        assert!(exec(&[0xa003, 0, 0], 0, &mut m).is_some());
    }

    // ────────────────────────── min and max ──────────────────────────────

    #[test]
    fn max_and_min_pick_the_right_operand() {
        // eregA = 1 (dest), eregC = 2, eregB = 3.
        let hw1 = (1 << 12) | (2 << 8) | (3 << 4);
        for (ins, sel, b, c, want) in [
            (0x434u16, 0u16, 5u32, 7u32, 7u32), // umax
            (0x434, 1, 5, 7, 7),                // smax
            (0x435, 0, 5, 7, 5),                // umin
            (0x435, 1, 5, 7, 5),                // smin
            // -1 is the unsigned maximum and the signed minimum.
            (0x434, 0, 0xffff_ffff, 7, 0xffff_ffff),
            (0x434, 1, 0xffff_ffff, 7, 7),
            (0x435, 0, 0xffff_ffff, 7, 7),
            (0x435, 1, 0xffff_ffff, 7, 0xffff_ffff),
            // Bit 1 of ins0011 and bits 1..=3 of imm1619 are ignored.
            (0x436, 0, 5, 7, 7),
            (0x437, 0, 5, 7, 5),
            (0x434, 0b1110, 0xffff_ffff, 7, 0xffff_ffff),
            (0x434, 0b1111, 0xffff_ffff, 7, 7),
        ] {
            let mut m = Bare::default();
            m.regs.set_gpr(3, b);
            m.regs.set_gpr(2, c);
            let flow = exec(&[0xe000 | ins, hw1 | sel, 0], 0, &mut m);
            assert!(flow.is_some(), "{ins:#05x}/{sel} was not executed");
            assert_eq!(m.regs.gpr(1), want, "{ins:#05x}/{sel}");
        }
    }

    #[test]
    fn the_specifications_own_min_opcode_is_still_claimed_by_this_table() {
        // 0x435 is in the specification and correct there, so the stepper
        // never routes it here -- but the arithmetic must agree if it did,
        // which `max_and_min_pick_the_right_operand` checks above. This pins
        // the one thing that would silently diverge: which register is the
        // destination.
        let mut m = Bare::default();
        m.regs.set_gpr(3, 9);
        m.regs.set_gpr(2, 4);
        exec(&[0xe435, (1 << 12) | (2 << 8) | (3 << 4), 0], 0, &mut m).unwrap();
        assert_eq!(m.regs.gpr(1), 4);
        assert_eq!(m.regs.gpr(2), 4, "the sources are not written");
        assert_eq!(m.regs.gpr(3), 9);
    }

    /// Push then pop every list the specification is missing, and get every
    /// register back.
    ///
    /// These twenty-eight encodings are holes in the specification, so the
    /// grid sweep above cannot reach them: it only compares against forms
    /// `decode_pure` can match, and here it matches none. They need a test of
    /// their own, and the property to test is the one the compiler relies on
    /// — the prologue and the epilogue have to mirror exactly, or every
    /// function that saves r4 upwards returns through rubbish.
    #[test]
    fn the_missing_register_lists_round_trip() {
        for x in 4u16..16 {
            let mut m = Bare::default();
            m.regs.write(regs::SP, 4, 0x800);
            for i in 0..16 {
                m.regs.set_gpr(i, 0x1000 + i);
            }
            // `[--sp] = {rX-r4}` — row 0x46_.
            assert_eq!(exec(&[0x0460 | x, 0, 0], 0, &mut m), Some(Flow::Next));
            let pushed = 0x800 - m.regs.read(regs::SP, 4);
            assert_eq!(
                pushed,
                4 * (x as u64 - 3),
                "x={x}: pushed {pushed} bytes for r4..=r{x}"
            );
            for i in 4..=x {
                m.regs.set_gpr(i as u32, 0);
            }
            // `{rX-r4} = [sp++]` — row 0x44_.
            assert_eq!(exec(&[0x0440 | x, 0, 0], 0, &mut m), Some(Flow::Next));
            assert_eq!(m.regs.read(regs::SP, 4), 0x800, "x={x}: stack unbalanced");
            for i in 4..=x {
                assert_eq!(
                    m.regs.gpr(i as u32),
                    0x1000 + i as u32,
                    "x={x}: r{i} was not restored"
                );
            }
        }
    }

    /// Row `0x45_` for the four nibbles the specification does not cover:
    /// the list of three, then the program counter, then a return through it.
    #[test]
    fn the_missing_pop_with_pc_returns_through_the_stack() {
        for x in 0u16..4 {
            let mut m = Bare::default();
            m.regs.write(regs::SP, 4, 0x800);
            // `[--sp] = {r3-rX}` is in the specification for x in 1..=3, and
            // for x = 0 it is `pshmap`; build the frame by hand instead, so
            // this test depends on nothing but `stack_list`.
            let n = 4 - x as u64;
            let base = 0x800 - 4 * (n + 1);
            for i in 0..n {
                let v = 0x1000 + x as u64 + i;
                m.mem_write((base + 4 * i) as u32, 4, v);
            }
            m.mem_write((base + 4 * n) as u32, 4, 0x4242);
            m.regs.write(regs::SP, 4, base);
            let flow = exec(&[0x0450 | x, 0, 0], 0, &mut m);
            assert_eq!(flow, Some(Flow::Return(0x4242)), "x={x}");
            assert_eq!(m.regs.read(regs::SP, 4), 0x800, "x={x}: stack unbalanced");
            for i in 0..n {
                assert_eq!(
                    m.regs.gpr((x as u64 + i) as u32),
                    0x1000 + x as u32 + i as u32,
                    "x={x}: r{} was not restored",
                    x as u64 + i
                );
            }
        }
    }

    /// `push {rets, …}` then `pop {rets, …}` must restore all of it.
    ///
    /// Rows `0x47_` and `0x43_`, over both list shapes: nibbles 0..=3, where
    /// neither row has a production at all, and 4..=15, where both do and the
    /// pop side reads `rets` from the wrong end. The pin for finding 12b.
    #[test]
    fn the_rets_lists_mirror_each_other() {
        for x in 0u16..16 {
            let mut m = Bare::default();
            m.regs.write(regs::SP, 4, 0x800);
            m.regs.write(regs::RETS, 4, 0xfeed_face);
            for i in 0..16 {
                m.regs.set_gpr(i, 0x1000 + i);
            }
            // `[--sp] = {rets, …}` — row 0x47_.
            assert_eq!(exec(&[0x0470 | x, 0, 0], 0, &mut m), Some(Flow::Next));
            let pushed = 0x800 - m.regs.read(regs::SP, 4);
            // rets, plus r3 down to rX, or r4 up to rX.
            let listed = match x {
                0..=3 => 4 - x as u64,
                _ => x as u64 - 3,
            };
            assert_eq!(pushed, 4 * (listed + 1), "x={x}: {pushed} bytes pushed");
            m.regs.write(regs::RETS, 4, 0);
            for i in 0..16 {
                m.regs.set_gpr(i, 0);
            }
            // `{rets, …} = [sp++]` — row 0x43_.
            assert_eq!(exec(&[0x0430 | x, 0, 0], 0, &mut m), Some(Flow::Next));
            assert_eq!(m.regs.read(regs::SP, 4), 0x800, "x={x}: stack unbalanced");
            assert_eq!(
                m.regs.read(regs::RETS, 4),
                0xfeed_face,
                "x={x}: rets was not restored"
            );
            let listed_regs: Vec<u32> = match x {
                0..=3 => (x as u32..=3).collect(),
                _ => (4..=x as u32).collect(),
            };
            for i in listed_regs {
                assert_eq!(m.regs.gpr(i), 0x1000 + i, "x={x}: r{i} was not restored");
            }
        }
    }

    /// Row `0x46_` nibble 0 — `[--sp] = {r3-r0}`, which the specification's
    /// one production for the row excludes with `ins0003 > 0` while its `pop`
    /// twin `0x44_` nibble 0 decodes.
    #[test]
    fn the_whole_low_half_pushes_and_pops() {
        let mut m = Bare::default();
        m.regs.write(regs::SP, 4, 0x800);
        for i in 0..4 {
            m.regs.set_gpr(i, 0x2000 + i);
        }
        assert_eq!(exec(&[0x0460, 0, 0], 0, &mut m), Some(Flow::Next));
        assert_eq!(m.regs.read(regs::SP, 4), 0x800 - 16);
        // r0 at the lowest address, as `{r3-r0}` and every other list here.
        for i in 0..4u32 {
            assert_eq!(m.mem_read(0x800 - 16 + 4 * i, 4), u64::from(0x2000 + i));
        }
    }

    /// The inline `bitmask` constant, against the vendor's own splice.
    #[test]
    fn the_inline_bitmask_replicates_the_payload_the_vendors_way() {
        for payload in [0x00u16, 0x01, 0x04, 0x7f, 0x80, 0xff] {
            let mut m = Bare::default();
            let hw1 = (3 << 12) | (1 << 8) | payload;
            assert_eq!(exec(&[0xe060, hw1, 0], 0, &mut m), Some(Flow::Next));
            let p = payload as u64;
            assert_eq!(
                u64::from(m.regs.gpr(3)),
                (p << 16) | p,
                "payload {payload:#04x}"
            );
        }
    }
}
