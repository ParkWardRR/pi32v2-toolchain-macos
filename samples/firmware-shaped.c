/* SPDX-License-Identifier: BlueOak-1.0.0
 *
 * A region of code shaped like the thing the firmware layer has to find.
 *
 * `instruction-variety.c` exists to make the compiler emit one of everything,
 * which is what a decoder cross-check wants. This file exists for the
 * opposite reason: it is meant to be *ordinary*. The region classifier in
 * `crates/pi32v2-fw/src/class.rs` and the function recovery in `cfg.rs` are
 * both measured against it, and measuring them against a deliberately exotic
 * sample would flatter them — a region stuffed with six-byte forms and
 * critical-section primitives is easy to tell from data.
 *
 * So what is here is what firmware is mostly made of: a panel-style driver
 * writing a command/data sequence at a device window, a polling wait, a
 * CRC, a checksum over a buffer, a small state machine, a string table and
 * the lookups into it, and a top-level routine that calls the rest. Enough
 * call depth for a call graph to have shape, enough branches for basic
 * blocks to exist, and a static table so that `.rodata` lands next to
 * `.text` the way it does in a real image.
 *
 * Built into `crates/pi32v2-fw/testdata/` by `samples/build-testdata.sh`,
 * which records the compiler version and the linker layout it used.
 */

typedef unsigned char u8;
typedef unsigned short u16;
typedef unsigned int u32;

/* A device window, at the address the differential runner already uses for
   one (`go/cmd/pi32v2ctl/exec.go`), so the MMIO annotation in `mmio.rs` has
   something inside a known window to annotate. */
#define BUS ((volatile u32 *)0x1c08000)
#define BUS_CMD 0
#define BUS_DAT 1
#define BUS_STATUS 2
#define BUS_BUSY 0x80u

static u32 ticks;

/* Poll a status bit with a bounded wait: the single most common shape in a
   driver, and a two-block loop for the CFG to recover. */
static int wait_idle(u32 limit) {
  for (u32 i = 0; i < limit; i++) {
    if ((BUS[BUS_STATUS] & BUS_BUSY) == 0) return 0;
    ticks++;
  }
  return -1;
}

static void send_cmd(u32 c) {
  BUS[BUS_CMD] = c;
}

static void send_data(u32 d) {
  BUS[BUS_DAT] = d;
}

/* A fixed initialisation sequence. Written as a table rather than as a run
   of stores so that the static bus-sequence extraction has a table to find
   and the dynamic one has a loop to execute. */
static const u8 init_seq[] = {
    0x01, 0x07, 0x07, 0x3f, 0x3f, 0x00, 0x06, 0x17, 0x17, 0x17,
    0x04, 0x00, 0x61, 0x03, 0x20, 0x01, 0xe0, 0x15, 0x00, 0x50,
    0x11, 0x07, 0x60, 0x22, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00,
};

int panel_init(void) {
  if (wait_idle(10000) != 0) return -1;
  for (unsigned i = 0; i < sizeof init_seq; i += 2) {
    send_cmd(init_seq[i]);
    send_data(init_seq[i + 1]);
    if (wait_idle(1000) != 0) return -2;
  }
  send_cmd(0x04);
  return wait_idle(50000);
}

/* CRC-16/CCITT, bitwise: a shift-and-xor inner loop, which is a different
   basic-block shape from the polling wait. */
u16 crc16(const u8 *p, u32 n) {
  u16 crc = 0xFFFF;
  for (u32 i = 0; i < n; i++) {
    crc ^= (u16)p[i] << 8;
    for (int b = 0; b < 8; b++)
      crc = (crc & 0x8000) ? (u16)((crc << 1) ^ 0x1021) : (u16)(crc << 1);
  }
  return crc;
}

u32 checksum(const u8 *p, u32 n) {
  u32 s = 0;
  for (u32 i = 0; i < n; i++) s = (s << 1) + p[i] + (s >> 31);
  return s;
}

/* A string table and the lookup into it: gives the string extractor
   something to find and the xref pass a data reference to resolve. */
static const char *const messages[] = {
    "battery low",
    "charging",
    "panel busy timeout",
    "update verified",
    "update rejected: bad checksum",
    "ready",
};

const char *message(unsigned i) {
  if (i >= sizeof messages / sizeof *messages) return "unknown";
  return messages[i];
}

/* A state machine: a dense switch, which the compiler may or may not turn
   into a table branch. Either way is useful — if it emits `tbb`/`tbh` the
   recovery layer gets an indirect transfer to report honestly, and if it
   emits a compare chain it gets a long run of conditional branches. */
enum { S_IDLE, S_WAKE, S_DRAW, S_SLEEP, S_FAULT };

int step_state(int s, u32 ev) {
  switch (s) {
    case S_IDLE: return ev & 1 ? S_WAKE : S_IDLE;
    case S_WAKE: return panel_init() == 0 ? S_DRAW : S_FAULT;
    case S_DRAW: return ev & 2 ? S_SLEEP : S_DRAW;
    case S_SLEEP: return ev & 4 ? S_WAKE : S_SLEEP;
    case S_FAULT: return ev == 0xDEAD ? S_IDLE : S_FAULT;
    default: return S_FAULT;
  }
}

/* Pack eight one-bit pixels into a byte, which is the inner loop of every
   mono-panel frame push: a shift, a mask and a store, repeated. */
u32 pack_mono(const u8 *src, u8 *dst, u32 pixels) {
  u32 out = 0;
  for (u32 i = 0; i < pixels; i += 8) {
    u8 b = 0;
    for (u32 k = 0; k < 8; k++)
      if (i + k < pixels && src[i + k] >= 128) b |= (u8)(0x80u >> k);
    dst[out++] = b;
  }
  return out;
}

/* Ordered dither to one bit: a table lookup indexed by two low bits of each
   coordinate, so there is a second read-only table for xrefs to find. */
static const u8 bayer4[16] = {0,  8,  2,  10, 12, 4, 14, 6,
                              3,  11, 1,  9,  15, 7, 13, 5};

void dither(const u8 *src, u8 *dst, u32 w, u32 h) {
  for (u32 y = 0; y < h; y++)
    for (u32 x = 0; x < w; x++) {
      u32 t = (u32)bayer4[((y & 3) << 2) | (x & 3)] * 16u + 8u;
      dst[y * w + x] = src[y * w + x] > t ? 255 : 0;
    }
}

/* Push a frame: the routine a driver recovery is actually looking for, and
   the one whose bus writes the dynamic sequence extractor should see. */
int send_frame(const u8 *fb, u32 bytes) {
  if (wait_idle(20000) != 0) return -1;
  send_cmd(0x13);
  for (u32 i = 0; i < bytes; i++) send_data(fb[i]);
  send_cmd(0x12);
  return wait_idle(60000);
}

/* A fixed-capacity ring buffer: pointer arithmetic and wraparound, which is
   a different shape again from the counted loops above. */
#define RING 64
static u8 ring[RING];
static u32 ring_head, ring_tail;

int ring_push(u8 v) {
  u32 next = (ring_head + 1) % RING;
  if (next == ring_tail) return -1;
  ring[ring_head] = v;
  ring_head = next;
  return 0;
}

int ring_pop(void) {
  if (ring_head == ring_tail) return -1;
  u8 v = ring[ring_tail];
  ring_tail = (ring_tail + 1) % RING;
  return v;
}

/* Parse `key=value` out of a buffer: byte compares and a bounded scan, the
   shape every configuration reader in a firmware image has. */
int kv_find(const char *buf, u32 n, const char *key, char *out, u32 cap) {
  u32 i = 0;
  while (i < n) {
    u32 start = i;
    while (i < n && buf[i] != '=' && buf[i] != '\n') i++;
    if (i >= n || buf[i] != '=') {
      while (i < n && buf[i] != '\n') i++;
      i++;
      continue;
    }
    u32 klen = i - start;
    u32 k = 0;
    while (k < klen && key[k] && buf[start + k] == key[k]) k++;
    if (k == klen && !key[k]) {
      i++;
      u32 o = 0;
      while (i < n && buf[i] != '\n' && o + 1 < cap) out[o++] = buf[i++];
      out[o] = 0;
      return (int)o;
    }
    while (i < n && buf[i] != '\n') i++;
    i++;
  }
  return -1;
}

int verify_blob(const u8 *p, u32 n, u16 want) {
  if (n == 0) return -1;
  if (crc16(p, n) != want) return -2;
  return (int)(checksum(p, n) & 0x7FFFFFFF);
}

static u8 scratch_in[64];
static u8 scratch_out[64];
static char kvbuf[32];

int main(void) {
  int s = S_IDLE;
  for (u32 ev = 0; ev < 32; ev++) s = step_state(s, ev);
  const char *m = message((unsigned)s);
  u32 acc = 0;
  for (const char *q = m; *q; q++) acc = acc * 31 + (u8)*q;
  acc += (u32)verify_blob(init_seq, sizeof init_seq, 0x1234);

  dither(init_seq, scratch_in, 8, 4);
  acc += pack_mono(scratch_in, scratch_out, 32);
  acc += (u32)send_frame(scratch_out, 4);

  for (u32 i = 0; i < 40; i++) acc += (u32)ring_push((u8)i);
  for (u32 i = 0; i < 40; i++) acc += (u32)ring_pop();
  acc += (u32)kv_find("panel=uc8179\nrev=3\n", 19, "rev", kvbuf, sizeof kvbuf);

  return (int)(acc + ticks);
}
