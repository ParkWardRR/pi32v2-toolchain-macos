# Gotchas

Things that cost an afternoon, so they shouldn't cost you one. All are encoded
in the scripts; this is the explanation.

## Ghidra

### Project paths cannot contain a dot-prefixed element

```
ERROR Abort due to Headless analyzer error:
      Path element starting with '.' is not permitted
```

So `~/.cache/pi32v2-verify` is rejected — which is the first place anyone would
put a scratch directory. Nothing in the message points at the path, and the
stack trace lands in `ProjectLocator`, so it reads like a bug in your
invocation. `verify.sh` defaults to `~/pi32v2-verify` for this reason alone.

### Script bundles resolve through a real path

Run `analyzeHeadless` with `-scriptPath /tmp/...` on macOS and you get:

```
ERROR Failed to find script in any script directory: /private/tmp/.../DumpAsm.java
      ... ClassNotFoundException: Failed to find source bundle containing script
```

`/tmp` is a symlink to `/private/tmp`; Ghidra canonicalises the path and then
fails to match it against the script directory it was given. The error says
"class could not be found", which sends you looking for a Java compile problem
that does not exist. Work outside `/tmp`.

### A raw-binary import contains no instructions

Importing a `.bin` with `-processor pi32v2:LE:32:default` and letting analysis
run reports "Analysis succeeded" — and a script that iterates
`getListing().getInstructions(true)` finds **nothing**. The analyzer did not
mark the bytes as code, because for a headerless blob it has no entry point to
believe in.

`ghidra/DumpAsm.java` therefore walks the memory block and calls
`disassemble(addr)` at each undefined address, rather than trusting the
analyzer to have done it.

### `-noanalysis` with a missing project directory

`analyzeHeadless` will not create its own project parent:

```
ERROR Abort due to error: Directory not found: .../proj
```

`mkdir -p` it first.

## The two decoders

### Syntax differs by design — don't normalise it

| bytes | llvm-objdump | ghidra |
|---|---|---|
| `10 1c` | `r0 = r1 + r0` | `add r0,r1,r0` |
| `81 a5` | `r1 = r0 >> 5` | `lsr r1,r0,0x5` |
| `90 60` | `[r1+0] = r0` | `sw r0,[r1 + 0x0]` |
| `00 4f` | `if (r0 == 0) goto 30` | `jz r0,0x00000052` |

LLVM's pi32v2 backend prints assignment-style; Ghidra's SLEIGH module prints
mnemonic-style. Both are faithful. A cross-check that tried to map one spelling
onto the other would be encoding one tool's opinion of the other and would stop
being independent evidence — so `verify.sh` compares **boundaries and
operands** and prints the text side by side for a human.

### Register pairs are written in opposite order

A 64-bit multiply result:

```
f8 e1 20 21    llvm:   r3_r2 = r2 * r1 (u)
               ghidra: mul r2_r3,r2,r1
```

Same instruction, same bytes, same registers — `r3_r2` vs `r2_r3`. Neither is
wrong; they name the pair high-first and low-first respectively. Worth knowing
before you conclude the two disagree.

### Instruction widths are 2, 4 and 6 bytes

In one small sample: `80 00` (2), `35 e4 01 01` (4), `c1 ff 00 80 c0 01` (6).
This is *why* boundary agreement is the property worth testing. A decoder that
takes a 6-byte instruction for a 4-byte one does not emit one wrong line — it
resynchronises mid-instruction and produces a completely fictional listing that
still looks like plausible code.

## The compiler

### `--print-targets` is the quick sanity check

```
$ clang --print-targets | grep pi32
    pi32v2 - JieLi pi32v2
```

An ordinary LLVM build will not list it, which is the fastest way to tell you
picked up the wrong `clang` from `PATH`.

### It is a cross compiler with no target libc

`-ffreestanding` is not optional. There is no libc, no libm and no CRT in the
toolchain; the vendor SDK supplies a newlib built for pi32v2 separately. For a
`-c` compile this does not matter, which is all `verify.sh` needs.
