// SPDX-License-Identifier: BlueOak-1.0.0
//
// pi32v2-sweep-metal — runs the encoding-space sweep on an Apple GPU.
//
// usage:
//   pi32v2-sweep-metal <tables.bin> [hw0_lo hw0_hi] [witness_cap]
//
// `tables.bin` is written by `pi32d --export-tables`. It holds the very
// tables the Rust decoder was generated with, so the GPU and the CPU cannot
// be looking at different specifications.
//
// Output is one `key=value` per line on stdout, for the caller to parse. The
// caller is `pi32v2ctl sweep`, which runs the Rust sweep over the same range
// and fails if the two disagree. Being a separate process is deliberate: it
// keeps Metal out of the Rust build, so `cargo build` needs no Apple
// frameworks, no Objective-C toolchain and no extra crates.
//
// Objective-C rather than Swift because this is ~300 lines of buffer
// plumbing around one kernel, and clang is already a build dependency.

#import <Foundation/Foundation.h>
#import <Metal/Metal.h>

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

static const char kMagic[8] = {'P','3','2','S','W','E','E','P'};
static const uint32_t kVersion = 1;

// Must match pi32v2_isa::export.
enum { FORM_WORDS = 12, EXTRA_WORDS = 6, GUARD_WORDS = 2, ALT_WORDS = 6 };

typedef struct {
    uint32_t nForms, bucketLo, bucketBits, bucketCount, hw0Lo, hw0Hi, witnessCap;
    uint32_t hw1PerThread;
} GParams;

typedef struct {
    uint32_t holes, forced2, forced4, forced6, tiebreak, ambiguous;
} GStats;

typedef struct {
    uint32_t hw0, hw1, chosen, other;
} GWitness;

static void die(NSString *msg)
{
    fprintf(stderr, "pi32v2-sweep-metal: %s\n", [msg UTF8String]);
    exit(1);
}

// Reads one little-endian u32 at a word offset past the 8-byte magic.
static uint32_t hdr(const uint8_t *b, size_t i)
{
    const uint8_t *p = b + 8 + i * 4;
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

int main(int argc, const char *argv[])
{
    @autoreleasepool {
        if (argc < 2) {
            die(@"usage: pi32v2-sweep-metal <tables.bin> [hw0_lo hw0_hi] [witness_cap]");
        }
        uint32_t hw0Lo = 0, hw0Hi = 0x10000, witnessCap = 64;
        if (argc >= 4) {
            hw0Lo = (uint32_t)strtoul(argv[2], NULL, 0);
            hw0Hi = (uint32_t)strtoul(argv[3], NULL, 0);
        }
        if (argc >= 5) {
            witnessCap = (uint32_t)strtoul(argv[4], NULL, 0);
        }
        if (hw0Lo >= hw0Hi || hw0Hi > 0x10000) {
            die(@"halfword-0 range must satisfy 0 <= lo < hi <= 0x10000");
        }

        NSData *blob = [NSData dataWithContentsOfFile:@(argv[1])];
        if (!blob) {
            die([NSString stringWithFormat:@"cannot read %s", argv[1]]);
        }
        const uint8_t *b = blob.bytes;
        if (blob.length < 8 + 9 * 4 || memcmp(b, kMagic, 8) != 0) {
            die(@"not a pi32v2 sweep table file");
        }
        if (hdr(b, 0) != kVersion) {
            die([NSString stringWithFormat:
                @"table format version %u, this binary speaks %u; rebuild both",
                hdr(b, 0), kVersion]);
        }

        const uint32_t nForms  = hdr(b, 1);
        const uint32_t nCand   = hdr(b, 2);
        const uint32_t nExtras = hdr(b, 3);
        const uint32_t nGuards = hdr(b, 4);
        const uint32_t nAlts   = hdr(b, 5);
        const uint32_t bucketLo    = hdr(b, 6);
        const uint32_t bucketBits  = hdr(b, 7);
        const uint32_t bucketCount = hdr(b, 8);
        const uint32_t nSpans = 8 * bucketCount;

        // Offsets, in bytes, of each section. Checked against the file
        // length before anything is uploaded: a short read would make the
        // kernel decode whatever followed in memory.
        size_t off = 8 + 9 * 4;
        size_t offForms  = off;                              off += (size_t)nForms * FORM_WORDS * 4;
        size_t offSpans  = off;                              off += (size_t)nSpans * 2 * 4;
        size_t offCand   = off;                              off += (size_t)nCand * 4;
        size_t offExtras = off;                              off += (size_t)nExtras * EXTRA_WORDS * 4;
        size_t offGuards = off;                              off += (size_t)nGuards * GUARD_WORDS * 4;
        size_t offAlts   = off;                              off += (size_t)nAlts * ALT_WORDS * 4;
        if (off != blob.length) {
            die([NSString stringWithFormat:
                @"table file is %lu bytes, header describes %zu", (unsigned long)blob.length, off]);
        }

        id<MTLDevice> dev = MTLCreateSystemDefaultDevice();
        if (!dev) {
            die(@"no Metal device; this needs an Apple GPU");
        }

        // The kernel is compiled from source at run time. That costs about a
        // tenth of a second and removes a build step, a .metallib to ship,
        // and any chance of the shipped library being stale.
        NSString *shaderPath = [@(argv[0]) stringByDeletingLastPathComponent];
        shaderPath = [shaderPath stringByAppendingPathComponent:@"sweep.metal"];
        NSString *src = [NSString stringWithContentsOfFile:shaderPath
                                                  encoding:NSUTF8StringEncoding
                                                     error:nil];
        if (!src) {
            // Fall back to the source directory, so running from a build
            // tree works without copying the shader next to the binary.
            src = [NSString stringWithContentsOfFile:@"metal/sweep.metal"
                                           encoding:NSUTF8StringEncoding
                                              error:nil];
        }
        if (!src) {
            die([NSString stringWithFormat:@"cannot find sweep.metal next to %s "
                                            "or at metal/sweep.metal", argv[0]]);
        }

        NSError *err = nil;
        id<MTLLibrary> lib = [dev newLibraryWithSource:src options:nil error:&err];
        if (!lib) {
            die([NSString stringWithFormat:@"compiling sweep.metal: %@",
                 err.localizedDescription]);
        }
        id<MTLFunction> fn = [lib newFunctionWithName:@"sweep_hw0"];
        if (!fn) {
            die(@"sweep.metal has no sweep_hw0 kernel");
        }
        id<MTLComputePipelineState> pipe =
            [dev newComputePipelineStateWithFunction:fn error:&err];
        if (!pipe) {
            die([NSString stringWithFormat:@"building pipeline: %@",
                 err.localizedDescription]);
        }

        const uint32_t nThreads = hw0Hi - hw0Lo;

        // Shared storage throughout: on Apple silicon the GPU and CPU share
        // physical memory, so there is nothing to copy either way.
        const MTLResourceOptions shared = MTLResourceStorageModeShared;
        id<MTLBuffer> (^upload)(size_t, size_t) = ^(size_t offset, size_t len) {
            // A zero-length section would make newBufferWithBytes fail, and
            // some tables legitimately have none.
            if (len == 0) {
                return [dev newBufferWithLength:4 options:shared];
            }
            return [dev newBufferWithBytes:b + offset length:len options:shared];
        };

        id<MTLBuffer> bForms  = upload(offForms,  (size_t)nForms * FORM_WORDS * 4);
        id<MTLBuffer> bSpans  = upload(offSpans,  (size_t)nSpans * 2 * 4);
        id<MTLBuffer> bCand   = upload(offCand,   (size_t)nCand * 4);
        id<MTLBuffer> bExtras = upload(offExtras, (size_t)nExtras * EXTRA_WORDS * 4);
        id<MTLBuffer> bGuards = upload(offGuards, (size_t)nGuards * GUARD_WORDS * 4);
        id<MTLBuffer> bAlts   = upload(offAlts,   (size_t)nAlts * ALT_WORDS * 4);

        // Halfword 1 is split across the grid's second dimension so that the
        // machine is actually full and a slow SIMD lane holds up less work.
        // Measured on an M4, sweeping the whole space: 16 slices 0.531s,
        // 64 slices 0.493s, 256 slices 0.497s, 1024 slices 0.586s. 64 it is.
        // Overridable so the measurement can be repeated on other hardware.
        const uint32_t hw1Slices = (getenv("PI32_HW1_SLICES") != NULL)
            ? (uint32_t)strtoul(getenv("PI32_HW1_SLICES"), NULL, 0) : 64;
        const uint32_t hw1PerThread = 65536 / hw1Slices;

        GParams params = {
            .nForms = nForms, .bucketLo = bucketLo, .bucketBits = bucketBits,
            .bucketCount = bucketCount, .hw0Lo = hw0Lo, .hw0Hi = hw0Hi,
            .witnessCap = witnessCap, .hw1PerThread = hw1PerThread,
        };
        id<MTLBuffer> bParams = [dev newBufferWithBytes:&params
                                                length:sizeof(params)
                                               options:shared];

        const uint32_t reachedWords = (nForms + 31) / 32;
        // The kernel's per-thread bitmap is fixed-size; a larger table would
        // be silently truncated, losing reachability bits.
        if (reachedWords > 16) {
            die([NSString stringWithFormat:
                @"%u forms need %u bitmap words, but sweep.metal's "
                 "MAX_REACHED_WORDS is 16; raise both together",
                nForms, reachedWords]);
        }
        const size_t nSlots = (size_t)nThreads * hw1Slices;
        id<MTLBuffer> bStats   = [dev newBufferWithLength:nSlots * sizeof(GStats)
                                                 options:shared];
        id<MTLBuffer> bReached = [dev newBufferWithLength:(size_t)reachedWords * 4
                                                 options:shared];
        id<MTLBuffer> bWCount  = [dev newBufferWithLength:4 options:shared];
        id<MTLBuffer> bWBuf    = [dev newBufferWithLength:
                                    (size_t)(witnessCap ? witnessCap : 1) * sizeof(GWitness)
                                                 options:shared];
        memset(bStats.contents,   0, bStats.length);
        memset(bReached.contents, 0, bReached.length);
        memset(bWCount.contents,  0, bWCount.length);

        id<MTLCommandQueue> q = [dev newCommandQueue];
        id<MTLCommandBuffer> cmd = [q commandBuffer];
        id<MTLComputeCommandEncoder> enc = [cmd computeCommandEncoder];
        [enc setComputePipelineState:pipe];
        [enc setBuffer:bForms  offset:0 atIndex:0];
        [enc setBuffer:bSpans  offset:0 atIndex:1];
        [enc setBuffer:bCand   offset:0 atIndex:2];
        [enc setBuffer:bExtras offset:0 atIndex:3];
        [enc setBuffer:bGuards offset:0 atIndex:4];
        [enc setBuffer:bAlts   offset:0 atIndex:5];
        [enc setBuffer:bParams offset:0 atIndex:6];
        [enc setBuffer:bStats  offset:0 atIndex:7];
        [enc setBuffer:bReached offset:0 atIndex:8];
        [enc setBuffer:bWCount offset:0 atIndex:9];
        [enc setBuffer:bWBuf   offset:0 atIndex:10];

        // A threadgroup laid out along halfword 0 keeps neighbouring lanes
        // on neighbouring opcodes, which usually share a candidate list and
        // so take the same branches.
        NSUInteger tgx = pipe.threadExecutionWidth;
        NSUInteger tgy = pipe.maxTotalThreadsPerThreadgroup / tgx;
        if (tgy < 1) {
            tgy = 1;
        }
        if (tgy > hw1Slices) {
            tgy = hw1Slices;
        }
        [enc dispatchThreads:MTLSizeMake(nThreads, hw1Slices, 1)
      threadsPerThreadgroup:MTLSizeMake(tgx, tgy, 1)];
        [enc endEncoding];

        NSDate *t0 = [NSDate date];
        [cmd commit];
        [cmd waitUntilCompleted];
        double elapsed = -[t0 timeIntervalSinceNow];

        if (cmd.status != MTLCommandBufferStatusCompleted) {
            die([NSString stringWithFormat:@"kernel did not complete: %@",
                 cmd.error.localizedDescription ?: @"(no error given)"]);
        }

        // Reduce. Per-thread counters are 32-bit; the totals are not.
        const GStats *st = bStats.contents;
        uint64_t holes = 0, f2 = 0, f4 = 0, f6 = 0, tb = 0, amb = 0;
        for (size_t i = 0; i < nSlots; ++i) {
            holes += st[i].holes;
            f2    += st[i].forced2;
            f4    += st[i].forced4;
            f6    += st[i].forced6;
            tb    += st[i].tiebreak;
            amb   += st[i].ambiguous;
        }

        const uint32_t *reached = bReached.contents;
        uint32_t nReached = 0;
        for (uint32_t i = 0; i < nForms; ++i) {
            if (reached[i >> 5] & (1u << (i & 31))) {
                nReached++;
            }
        }

        uint64_t total = holes + f2 + f4 + f6 + tb + amb;
        printf("device=%s\n", [dev.name UTF8String]);
        printf("hw0_lo=%u\nhw0_hi=%u\n", hw0Lo, hw0Hi);
        printf("encodings=%llu\n", total);
        printf("holes=%llu\n", holes);
        printf("forced2=%llu\nforced4=%llu\nforced6=%llu\n", f2, f4, f6);
        printf("tiebreak=%llu\n", tb);
        printf("ambiguous=%llu\n", amb);
        printf("forms=%u\nreached=%u\n", nForms, nReached);
        printf("seconds=%.6f\n", elapsed);
        if (elapsed > 0) {
            printf("rate_m_per_s=%.1f\n", (double)total / elapsed / 1e6);
        }

        const uint32_t seen = *(const uint32_t *)bWCount.contents;
        printf("witnesses_found=%u\n", seen);
        const GWitness *w = bWBuf.contents;
        uint32_t show = seen < witnessCap ? seen : witnessCap;
        for (uint32_t i = 0; i < show; ++i) {
            printf("witness=%04x,%04x,%u,%u\n", w[i].hw0, w[i].hw1, w[i].chosen, w[i].other);
        }

        // Unreachable forms, so the caller need not re-derive them.
        for (uint32_t i = 0; i < nForms; ++i) {
            if (!(reached[i >> 5] & (1u << (i & 31)))) {
                printf("unreached=%u\n", i);
            }
        }
        return 0;
    }
}
