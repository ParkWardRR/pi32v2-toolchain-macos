/* SPDX-License-Identifier: BlueOak-1.0.0
 *
 * Deliberately varied input for verify.sh. Each function exists to make the
 * compiler emit a different instruction class, so the cross-check covers more
 * than arithmetic:
 *
 *   add/mul      2-byte forms
 *   shifts       immediate shift encodings
 *   cmps         smin -- a 4-byte form
 *   stores/loads memory operands with offsets, and a 6-byte immediate load
 *   loop         a branch, and a 64-bit multiply into a register PAIR (the
 *                case where the two decoders name the pair in opposite order
 *                -- see docs/GOTCHAS.md)
 *   crit         lockset/csync/lockclr, pi32v2's critical-section primitives,
 *                which do not appear in compiler output at all unless asked
 *                for by inline asm
 */
/* Instruction variety on purpose: arithmetic, logic, shifts, compares,
   branches, loads/stores, calls, and the lock instructions. */
volatile unsigned *const REG = (unsigned *)0x1c08000;
unsigned add(unsigned a, unsigned b) { return a + b; }
unsigned mul(unsigned a, unsigned b) { return a * b; }
unsigned shifts(unsigned a) { return (a << 3) ^ (a >> 5); }
int cmps(int a, int b) { return a < b ? a : b; }
void stores(unsigned v) { REG[0] = v; REG[1] = v >> 8; }
unsigned loads(void) { return REG[0] + REG[2]; }
unsigned loop(unsigned n) { unsigned s = 0; for (unsigned i = 0; i < n; i++) s += i * 3; return s; }
void crit(void) { __asm__ volatile("lockset;" ::: "memory"); __asm__ volatile("csync;"); __asm__ volatile("lockclr;" ::: "memory"); }
