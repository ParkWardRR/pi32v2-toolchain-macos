// SPDX-License-Identifier: BlueOak-1.0.0
//! Just enough ELF32 to load what `pi32v2-clang` produces.
//!
//! Only the program headers are read, because only they say what to put in
//! memory. Section headers, symbols and relocations are a linker's business
//! and a linked executable does not need them to run — with one exception,
//! [`symbols`], which reads `.symtab` so a test can find `main` by name
//! rather than hard-coding an address.
//!
//! The file is untrusted input: every offset is bounds-checked against the
//! buffer and a malformed header is an error, never a panic.

/// pi32v2's `e_machine`, as emitted by the vendor LLVM fork — read off a
/// real `clang --target=pi32v2` object rather than taken from any registry,
/// because the value is not in one.
///
/// Checked but not required: a file for another machine still loads, since a
/// future toolchain may well pick a different number. [`Image::machine`]
/// carries it so a caller can complain.
pub const EM_PI32: u16 = 0xf1;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ElfError {
    TooShort,
    NotElf,
    Not32Bit,
    NotLittleEndian,
    BadProgramHeaders,
}

impl std::fmt::Display for ElfError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = match self {
            ElfError::TooShort => "the file is shorter than an ELF header",
            ElfError::NotElf => "no ELF magic",
            ElfError::Not32Bit => "not a 32-bit ELF",
            ElfError::NotLittleEndian => "not little-endian",
            ElfError::BadProgramHeaders => "the program headers run past the end of the file",
        };
        f.write_str(s)
    }
}

impl std::error::Error for ElfError {}

/// One `PT_LOAD` segment: what to map and where.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Segment {
    pub addr: u32,
    /// Bytes from the file. Shorter than `mem_size` for `.bss`.
    pub data: Vec<u8>,
    pub mem_size: u32,
    pub writable: bool,
    pub executable: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Image {
    pub entry: u32,
    pub machine: u16,
    pub segments: Vec<Segment>,
}

const PT_LOAD: u32 = 1;
const PF_X: u32 = 1;
const PF_W: u32 = 2;

fn u16le(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes([*b.get(at)?, *b.get(at + 1)?]))
}

fn u32le(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes([
        *b.get(at)?,
        *b.get(at + 1)?,
        *b.get(at + 2)?,
        *b.get(at + 3)?,
    ]))
}

/// Parse the program headers of an ELF32 little-endian file.
pub fn parse(bytes: &[u8]) -> Result<Image, ElfError> {
    if bytes.len() < 52 {
        return Err(ElfError::TooShort);
    }
    if &bytes[..4] != b"\x7fELF" {
        return Err(ElfError::NotElf);
    }
    if bytes[4] != 1 {
        return Err(ElfError::Not32Bit);
    }
    if bytes[5] != 1 {
        return Err(ElfError::NotLittleEndian);
    }

    let machine = u16le(bytes, 18).ok_or(ElfError::TooShort)?;
    let entry = u32le(bytes, 24).ok_or(ElfError::TooShort)?;
    let phoff = u32le(bytes, 28).ok_or(ElfError::TooShort)? as usize;
    let phentsize = u16le(bytes, 42).ok_or(ElfError::TooShort)? as usize;
    let phnum = u16le(bytes, 44).ok_or(ElfError::TooShort)? as usize;

    if phentsize < 32 || phoff.saturating_add(phnum * phentsize) > bytes.len() {
        return Err(ElfError::BadProgramHeaders);
    }

    let mut segments = Vec::new();
    for i in 0..phnum {
        let p = phoff + i * phentsize;
        let p_type = u32le(bytes, p).ok_or(ElfError::BadProgramHeaders)?;
        if p_type != PT_LOAD {
            continue;
        }
        let p_offset = u32le(bytes, p + 4).ok_or(ElfError::BadProgramHeaders)? as usize;
        let p_vaddr = u32le(bytes, p + 8).ok_or(ElfError::BadProgramHeaders)?;
        let p_filesz = u32le(bytes, p + 16).ok_or(ElfError::BadProgramHeaders)? as usize;
        let p_memsz = u32le(bytes, p + 20).ok_or(ElfError::BadProgramHeaders)?;
        let p_flags = u32le(bytes, p + 24).ok_or(ElfError::BadProgramHeaders)?;

        let end = p_offset.saturating_add(p_filesz);
        if end > bytes.len() {
            return Err(ElfError::BadProgramHeaders);
        }
        segments.push(Segment {
            addr: p_vaddr,
            data: bytes[p_offset..end].to_vec(),
            mem_size: p_memsz.max(p_filesz as u32),
            writable: p_flags & PF_W != 0,
            executable: p_flags & PF_X != 0,
        });
    }
    Ok(Image {
        entry,
        machine,
        segments,
    })
}

/// Read `.symtab`, so a caller can look up an entry point by name.
///
/// Returns `(name, value, size)` for every symbol with a name. An ELF without
/// a symbol table yields an empty vector rather than an error: a stripped
/// executable is still perfectly runnable.
pub fn symbols(bytes: &[u8]) -> Vec<(String, u32, u32)> {
    let mut out = Vec::new();
    let Some(shoff) = u32le(bytes, 32).map(|v| v as usize) else {
        return out;
    };
    let Some(shentsize) = u16le(bytes, 46).map(|v| v as usize) else {
        return out;
    };
    let Some(shnum) = u16le(bytes, 48).map(|v| v as usize) else {
        return out;
    };
    if shentsize < 40 || shoff == 0 || shoff.saturating_add(shnum * shentsize) > bytes.len() {
        return out;
    }

    const SHT_SYMTAB: u32 = 2;
    for i in 0..shnum {
        let s = shoff + i * shentsize;
        if u32le(bytes, s + 4) != Some(SHT_SYMTAB) {
            continue;
        }
        let (Some(off), Some(size), Some(link), Some(entsize)) = (
            u32le(bytes, s + 16).map(|v| v as usize),
            u32le(bytes, s + 20).map(|v| v as usize),
            u32le(bytes, s + 24).map(|v| v as usize),
            u32le(bytes, s + 36).map(|v| v as usize),
        ) else {
            continue;
        };
        if entsize < 16 || off.saturating_add(size) > bytes.len() || link >= shnum {
            continue;
        }
        // The string table this symbol table names.
        let st = shoff + link * shentsize;
        let (Some(stroff), Some(strsize)) = (
            u32le(bytes, st + 16).map(|v| v as usize),
            u32le(bytes, st + 20).map(|v| v as usize),
        ) else {
            continue;
        };
        if stroff.saturating_add(strsize) > bytes.len() {
            continue;
        }
        let strtab = &bytes[stroff..stroff + strsize];

        for j in 0..size / entsize {
            let e = off + j * entsize;
            let (Some(name_off), Some(value), Some(sym_size)) = (
                u32le(bytes, e).map(|v| v as usize),
                u32le(bytes, e + 4),
                u32le(bytes, e + 8),
            ) else {
                continue;
            };
            if name_off == 0 || name_off >= strtab.len() {
                continue;
            }
            let rest = &strtab[name_off..];
            let end = rest.iter().position(|b| *b == 0).unwrap_or(rest.len());
            if let Ok(name) = std::str::from_utf8(&rest[..end]) {
                if !name.is_empty() {
                    out.push((name.to_string(), value, sym_size));
                }
            }
        }
    }
    out
}

impl crate::Emu {
    /// Load an ELF image: map every `PT_LOAD` segment and set the pc to the
    /// entry point.
    pub fn load_elf(&mut self, bytes: &[u8]) -> Result<Image, ElfError> {
        let img = parse(bytes)?;
        for seg in &img.segments {
            let prot = if seg.writable {
                crate::mem::Prot::ReadWrite
            } else {
                crate::mem::Prot::Read
            };
            // `.bss` is the part of mem_size the file does not cover: mapped,
            // zeroed, and writable whatever the flags say, because a program
            // that has one writes to it.
            self.mem.map(seg.addr, seg.mem_size, prot);
            self.mem.load(seg.addr, &seg.data, prot);
            if seg.mem_size as usize > seg.data.len() {
                let bss = seg.addr.wrapping_add(seg.data.len() as u32);
                let len = seg.mem_size - seg.data.len() as u32;
                self.mem.map(bss, len, crate::mem::Prot::ReadWrite);
            }
        }
        self.regs.set_pc(img.entry);
        Ok(img)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A minimal but real ELF32-LE executable with one PT_LOAD segment.
    fn tiny_elf(code: &[u8], vaddr: u32, entry: u32) -> Vec<u8> {
        let mut f = vec![0u8; 52 + 32];
        f[..4].copy_from_slice(b"\x7fELF");
        f[4] = 1; // ELFCLASS32
        f[5] = 1; // ELFDATA2LSB
        f[6] = 1; // EV_CURRENT
        f[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
        f[18..20].copy_from_slice(&EM_PI32.to_le_bytes());
        f[24..28].copy_from_slice(&entry.to_le_bytes());
        f[28..32].copy_from_slice(&52u32.to_le_bytes()); // e_phoff
        f[42..44].copy_from_slice(&32u16.to_le_bytes()); // e_phentsize
        f[44..46].copy_from_slice(&1u16.to_le_bytes()); // e_phnum

        let data_off = (52 + 32) as u32;
        let p = 52;
        f[p..p + 4].copy_from_slice(&PT_LOAD.to_le_bytes());
        f[p + 4..p + 8].copy_from_slice(&data_off.to_le_bytes());
        f[p + 8..p + 12].copy_from_slice(&vaddr.to_le_bytes());
        f[p + 16..p + 20].copy_from_slice(&(code.len() as u32).to_le_bytes());
        f[p + 20..p + 24].copy_from_slice(&(code.len() as u32 + 16).to_le_bytes());
        f[p + 24..p + 28].copy_from_slice(&(PF_X | PF_W).to_le_bytes());
        f.extend_from_slice(code);
        f
    }

    #[test]
    fn a_minimal_executable_parses() {
        let f = tiny_elf(&[1, 2, 3, 4], 0x8000, 0x8000);
        let img = parse(&f).expect("parses");
        assert_eq!(img.entry, 0x8000);
        assert_eq!(img.machine, EM_PI32);
        assert_eq!(img.segments.len(), 1);
        assert_eq!(img.segments[0].addr, 0x8000);
        assert_eq!(img.segments[0].data, vec![1, 2, 3, 4]);
        assert_eq!(img.segments[0].mem_size, 20, "four bytes plus a bss");
    }

    #[test]
    fn loading_puts_the_bytes_where_the_header_says() {
        let f = tiny_elf(&[0xaa, 0xbb, 0xcc, 0xdd], 0x8000, 0x8004);
        let mut emu = crate::Emu::new();
        emu.load_elf(&f).expect("loads");
        assert_eq!(emu.regs.pc(), 0x8004);
        assert_eq!(emu.mem.read(0x8000, 4), 0xddcc_bbaa);
        // The bss past the file bytes is mapped and zero.
        assert_eq!(emu.mem.read(0x8010, 4), 0);
        assert!(emu.mem.fault().is_none());
    }

    #[test]
    fn a_truncated_file_is_an_error_not_a_panic() {
        assert_eq!(parse(&[]), Err(ElfError::TooShort));
        assert_eq!(parse(&[0u8; 60]), Err(ElfError::NotElf));
        let mut f = tiny_elf(&[1, 2], 0, 0);
        f[44..46].copy_from_slice(&999u16.to_le_bytes()); // e_phnum
        assert_eq!(parse(&f), Err(ElfError::BadProgramHeaders));
    }

    #[test]
    fn a_segment_pointing_past_the_file_is_rejected() {
        let mut f = tiny_elf(&[1, 2, 3, 4], 0x8000, 0x8000);
        // p_filesz far larger than the file.
        f[52 + 16..52 + 20].copy_from_slice(&0x1000u32.to_le_bytes());
        assert_eq!(parse(&f), Err(ElfError::BadProgramHeaders));
    }

    #[test]
    fn a_file_without_a_symbol_table_yields_no_symbols() {
        let f = tiny_elf(&[1, 2, 3, 4], 0x8000, 0x8000);
        assert!(symbols(&f).is_empty());
    }
}
