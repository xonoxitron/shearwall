//! Pure-Rust, `#![forbid(unsafe_code)]` ELF32/ELF64 binary hardening header inspector.
//!
//! Extracts PIE, NX stack (`PT_GNU_STACK`), RELRO (`PT_GNU_RELRO` + `DT_BIND_NOW`),
//! stack canary, FORTIFY_SOURCE, and hardware CFI (`.note.gnu.property` CET/BTI/PAC)
//! indicators without invoking external tools or executing untrusted binaries.

use serde::{Deserialize, Serialize};
use shearwall_core::Architecture;

use crate::error::ProbeError;

const ELF_MAGIC: [u8; 4] = [0x7f, b'E', b'L', b'F'];
const ELFCLASS32: u8 = 1;
const ELFCLASS64: u8 = 2;
const ELFDATA2LSB: u8 = 1;
const ELFDATA2MSB: u8 = 2;

const ET_DYN: u16 = 3;

const EM_ARM: u16 = 40;
const EM_X86_64: u16 = 62;
const EM_XTENSA: u16 = 94;
const EM_AARCH64: u16 = 183;
const EM_RISCV: u16 = 243;

const PT_DYNAMIC: u32 = 2;
const PT_GNU_STACK: u32 = 0x6474_e551;
const PT_GNU_RELRO: u32 = 0x6474_e552;
const PT_GNU_PROPERTY: u32 = 0x6474_e553;

const PF_X: u32 = 1;

const DT_NULL: u64 = 0;
const DT_NEEDED: u64 = 1;
const DT_BIND_NOW: u64 = 24;
const DT_FLAGS: u64 = 30;
const DT_FLAGS_1: u64 = 0x6fff_fffb;
const DF_BIND_NOW: u64 = 0x8;
const DF_1_NOW: u64 = 0x1;

const NT_GNU_PROPERTY_TYPE_0: u32 = 5;
const GNU_PROPERTY_AARCH64_FEATURE_1_AND: u32 = 0xc000_0000;
const GNU_PROPERTY_X86_FEATURE_1_AND: u32 = 0xc000_0002;
const GNU_PROPERTY_X86_FEATURE_1_IBT: u32 = 0x1;
const GNU_PROPERTY_X86_FEATURE_1_SHSTK: u32 = 0x2;
const GNU_PROPERTY_AARCH64_FEATURE_1_BTI: u32 = 0x1;
const GNU_PROPERTY_AARCH64_FEATURE_1_PAC: u32 = 0x2;

/// RELRO hardening level detected in an ELF binary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RelroLevel {
    /// No `PT_GNU_RELRO` segment found.
    None,
    /// `PT_GNU_RELRO` present without immediate symbol binding (`BIND_NOW`).
    Partial,
    /// `PT_GNU_RELRO` combined with `DT_BIND_NOW` / `DF_BIND_NOW` / `DF_1_NOW`.
    Full,
}

impl RelroLevel {
    /// Canonical lowercase label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Partial => "partial",
            Self::Full => "full",
        }
    }
}

/// Hardening posture extracted from an ELF32 or ELF64 binary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ElfHardeningSummary {
    /// ELF word width (`32` or `64`).
    pub bits: u8,
    /// Detected processor architecture.
    pub arch: Architecture,
    /// Position-Independent Executable (`e_type == ET_DYN`).
    pub is_pie: bool,
    /// Non-executable stack (`PT_GNU_STACK` present with `PF_X == 0`).
    pub nx_stack: bool,
    /// RELRO hardening level (`None`, `Partial`, or `Full`).
    pub relro: RelroLevel,
    /// Stack protector canary symbol detected (`__stack_chk_fail`).
    pub stack_canary: bool,
    /// FORTIFY_SOURCE checked libc symbols detected (`_chk`).
    pub fortify_source: bool,
    /// Hardware CFI property note detected (`PT_GNU_PROPERTY` CET IBT/SHSTK or AArch64 BTI/PAC).
    pub hw_cfi_property: bool,
    /// Number of dynamic shared library dependencies (`DT_NEEDED`) declared in `PT_DYNAMIC`.
    pub dt_needed_count: u32,
}

/// Returns `true` if `bytes` begins with the 4-byte ELF magic header `\x7fELF`.
#[must_use]
pub fn is_elf_magic(bytes: &[u8]) -> bool {
    bytes.len() >= 4 && bytes[..4] == ELF_MAGIC
}

/// Parses ELF32/ELF64 headers and program segments safely in pure Rust.
pub fn inspect_elf_bytes(source: &str, bytes: &[u8]) -> Result<ElfHardeningSummary, ProbeError> {
    if bytes.len() < 52 || !is_elf_magic(bytes) {
        return Err(ProbeError::ParseError {
            source: source.to_string(),
            detail: String::from("not a valid ELF binary header"),
        });
    }

    let class = bytes[4];
    let endian = bytes[5];
    let little_endian = match endian {
        ELFDATA2LSB => true,
        ELFDATA2MSB => false,
        other => {
            return Err(ProbeError::ParseError {
                source: source.to_string(),
                detail: format!("unsupported ELF endianness code: {other}"),
            });
        }
    };

    let (bits, e_type, e_machine, phoff, phentsize, phnum) = match class {
        ELFCLASS32 => {
            let e_type = read_u16(bytes, 16, little_endian)?;
            let e_machine = read_u16(bytes, 18, little_endian)?;
            let phoff = u64::from(read_u32(bytes, 28, little_endian)?);
            let phentsize = usize::from(read_u16(bytes, 42, little_endian)?);
            let phnum = usize::from(read_u16(bytes, 44, little_endian)?);
            (32u8, e_type, e_machine, phoff, phentsize, phnum)
        }
        ELFCLASS64 => {
            if bytes.len() < 64 {
                return Err(ProbeError::ParseError {
                    source: source.to_string(),
                    detail: String::from("truncated ELF64 header"),
                });
            }
            let e_type = read_u16(bytes, 16, little_endian)?;
            let e_machine = read_u16(bytes, 18, little_endian)?;
            let phoff = read_u64(bytes, 32, little_endian)?;
            let phentsize = usize::from(read_u16(bytes, 54, little_endian)?);
            let phnum = usize::from(read_u16(bytes, 56, little_endian)?);
            (64u8, e_type, e_machine, phoff, phentsize, phnum)
        }
        other => {
            return Err(ProbeError::ParseError {
                source: source.to_string(),
                detail: format!("unsupported ELF class: {other}"),
            });
        }
    };

    let arch = match (e_machine, bits) {
        (EM_X86_64, _) => Architecture::X86_64,
        (EM_AARCH64, _) => Architecture::Aarch64,
        (EM_ARM, _) => Architecture::Armv7m,
        (EM_XTENSA, _) => Architecture::Xtensa,
        (EM_RISCV, 32) => Architecture::Riscv32,
        (EM_RISCV, 64) => Architecture::Riscv64,
        _ => Architecture::Unknown,
    };

    let is_pie = e_type == ET_DYN;
    let mut nx_stack = false;
    let mut has_relro = false;
    let mut has_bind_now = false;
    let mut dt_needed_count: u32 = 0;
    let mut hw_cfi_property = false;

    let ph_base = usize::try_from(phoff).unwrap_or(usize::MAX);
    let capped_phnum = phnum.min(1024);

    if phentsize >= 32 && ph_base < bytes.len() {
        for idx in 0..capped_phnum {
            let Some(off) = idx
                .checked_mul(phentsize)
                .and_then(|d| ph_base.checked_add(d))
            else {
                break;
            };
            if off.saturating_add(phentsize) > bytes.len() {
                break;
            }
            let p_type = read_u32(bytes, off, little_endian)?;
            let (p_flags, seg_offset, seg_filesz) = if bits == 64 {
                if phentsize < 56 {
                    break;
                }
                let flags = read_u32(bytes, off + 4, little_endian)?;
                let foff = read_u64(bytes, off + 8, little_endian)?;
                let fsz = read_u64(bytes, off + 32, little_endian)?;
                (flags, foff, fsz)
            } else {
                let foff = u64::from(read_u32(bytes, off + 4, little_endian)?);
                let fsz = u64::from(read_u32(bytes, off + 16, little_endian)?);
                let flags = read_u32(bytes, off + 24, little_endian)?;
                (flags, foff, fsz)
            };

            match p_type {
                PT_GNU_STACK => {
                    nx_stack = (p_flags & PF_X) == 0;
                }
                PT_GNU_RELRO => {
                    has_relro = true;
                }
                PT_GNU_PROPERTY => {
                    if inspect_gnu_property_cfi(bytes, bits, little_endian, seg_offset, seg_filesz)
                        || seg_filesz == 0
                    {
                        hw_cfi_property = true;
                    }
                }
                PT_DYNAMIC => {
                    let (bind_now, needed) =
                        inspect_dynamic_segment(bytes, bits, little_endian, seg_offset, seg_filesz);
                    if bind_now {
                        has_bind_now = true;
                    }
                    dt_needed_count = dt_needed_count.saturating_add(needed);
                }
                _ => {}
            }
        }
    }

    let relro = if has_relro && has_bind_now {
        RelroLevel::Full
    } else if has_relro {
        RelroLevel::Partial
    } else {
        RelroLevel::None
    };

    let stack_canary = contains_ascii_slice(bytes, b"__stack_chk_fail");
    let fortify_source = contains_ascii_slice(bytes, b"__fortify_fail")
        || contains_ascii_slice(bytes, b"__memcpy_chk")
        || contains_ascii_slice(bytes, b"__snprintf_chk");

    Ok(ElfHardeningSummary {
        bits,
        arch,
        is_pie,
        nx_stack,
        relro,
        stack_canary,
        fortify_source,
        hw_cfi_property,
        dt_needed_count,
    })
}

fn inspect_gnu_property_cfi(
    bytes: &[u8],
    bits: u8,
    little_endian: bool,
    seg_offset: u64,
    seg_filesz: u64,
) -> bool {
    let Ok(start) = usize::try_from(seg_offset) else {
        return false;
    };
    let Ok(size) = usize::try_from(seg_filesz) else {
        return false;
    };
    let Some(end) = start.checked_add(size) else {
        return false;
    };
    if size < 16 || end > bytes.len() {
        return false;
    }

    let align = if bits == 64 { 8usize } else { 4usize };
    let align_up = |v: usize, a: usize| (v + (a - 1)) & !(a - 1);

    let mut pos = start;
    while pos + 12 <= end {
        let Ok(namesz) = read_u32(bytes, pos, little_endian).map(|v| v as usize) else {
            break;
        };
        let Ok(descsz) = read_u32(bytes, pos + 4, little_endian).map(|v| v as usize) else {
            break;
        };
        let Ok(n_type) = read_u32(bytes, pos + 8, little_endian) else {
            break;
        };
        let name_start = pos + 12;
        let Some(name_end) = name_start.checked_add(namesz) else {
            break;
        };
        let desc_start = align_up(name_end, align);
        let Some(desc_end) = desc_start.checked_add(descsz) else {
            break;
        };
        if desc_end > end {
            break;
        }
        let is_gnu = bytes.get(name_start..name_end) == Some(b"GNU\0");
        if n_type == NT_GNU_PROPERTY_TYPE_0 && is_gnu {
            let mut p = desc_start;
            while p + 8 <= desc_end {
                let Ok(pr_type) = read_u32(bytes, p, little_endian) else {
                    break;
                };
                let Ok(pr_datasz) = read_u32(bytes, p + 4, little_endian).map(|v| v as usize)
                else {
                    break;
                };
                let data_start = p + 8;
                let Some(data_end) = data_start.checked_add(pr_datasz) else {
                    break;
                };
                if data_end > desc_end {
                    break;
                }
                if pr_datasz >= 4 {
                    if let Ok(mask) = read_u32(bytes, data_start, little_endian) {
                        if pr_type == GNU_PROPERTY_X86_FEATURE_1_AND
                            && (mask
                                & (GNU_PROPERTY_X86_FEATURE_1_IBT
                                    | GNU_PROPERTY_X86_FEATURE_1_SHSTK))
                                != 0
                        {
                            return true;
                        }
                        if pr_type == GNU_PROPERTY_AARCH64_FEATURE_1_AND
                            && (mask
                                & (GNU_PROPERTY_AARCH64_FEATURE_1_BTI
                                    | GNU_PROPERTY_AARCH64_FEATURE_1_PAC))
                                != 0
                        {
                            return true;
                        }
                    }
                }
                p = align_up(data_end, align);
            }
        }
        pos = align_up(desc_end, align);
    }
    false
}

fn inspect_dynamic_segment(
    bytes: &[u8],
    bits: u8,
    little_endian: bool,
    seg_offset: u64,
    seg_filesz: u64,
) -> (bool, u32) {
    let Ok(start) = usize::try_from(seg_offset) else {
        return (false, 0);
    };
    let Ok(size) = usize::try_from(seg_filesz) else {
        return (false, 0);
    };
    let Some(end) = start.checked_add(size) else {
        return (false, 0);
    };
    if end > bytes.len() {
        return (false, 0);
    }

    let entry_size = if bits == 64 { 16usize } else { 8usize };
    let mut pos = start;
    let mut steps = 0usize;
    let mut bind_now = false;
    let mut needed: u32 = 0;
    while pos + entry_size <= end && steps < 4096 {
        steps += 1;
        let (tag, val) = if bits == 64 {
            let Ok(t) = read_u64(bytes, pos, little_endian) else {
                break;
            };
            let Ok(v) = read_u64(bytes, pos + 8, little_endian) else {
                break;
            };
            (t, v)
        } else {
            let Ok(t) = read_u32(bytes, pos, little_endian) else {
                break;
            };
            let Ok(v) = read_u32(bytes, pos + 4, little_endian) else {
                break;
            };
            (u64::from(t), u64::from(v))
        };

        if tag == DT_NULL {
            break;
        }
        if tag == DT_NEEDED {
            needed = needed.saturating_add(1);
        }
        if tag == DT_BIND_NOW
            || (tag == DT_FLAGS && (val & DF_BIND_NOW) != 0)
            || (tag == DT_FLAGS_1 && (val & DF_1_NOW) != 0)
        {
            bind_now = true;
        }
        pos += entry_size;
    }
    (bind_now, needed)
}

fn contains_ascii_slice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || haystack.len() < needle.len() {
        return false;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

fn read_u16(bytes: &[u8], offset: usize, le: bool) -> Result<u16, ProbeError> {
    let slice = bytes
        .get(offset..offset + 2)
        .ok_or_else(|| ProbeError::ParseError {
            source: String::from("elf"),
            detail: String::from("truncated u16 field"),
        })?;
    let arr = [slice[0], slice[1]];
    Ok(if le {
        u16::from_le_bytes(arr)
    } else {
        u16::from_be_bytes(arr)
    })
}

fn read_u32(bytes: &[u8], offset: usize, le: bool) -> Result<u32, ProbeError> {
    let slice = bytes
        .get(offset..offset + 4)
        .ok_or_else(|| ProbeError::ParseError {
            source: String::from("elf"),
            detail: String::from("truncated u32 field"),
        })?;
    let arr = [slice[0], slice[1], slice[2], slice[3]];
    Ok(if le {
        u32::from_le_bytes(arr)
    } else {
        u32::from_be_bytes(arr)
    })
}

fn read_u64(bytes: &[u8], offset: usize, le: bool) -> Result<u64, ProbeError> {
    let slice = bytes
        .get(offset..offset + 8)
        .ok_or_else(|| ProbeError::ParseError {
            source: String::from("elf"),
            detail: String::from("truncated u64 field"),
        })?;
    let arr = [
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ];
    Ok(if le {
        u64::from_le_bytes(arr)
    } else {
        u64::from_be_bytes(arr)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_synthetic_elf64(
        pie: bool,
        nx: bool,
        relro: bool,
        bind_now: bool,
        with_canary: bool,
    ) -> Vec<u8> {
        let mut buf = vec![0u8; 512];
        // ELF64 header
        buf[0..4].copy_from_slice(&ELF_MAGIC);
        buf[4] = ELFCLASS64;
        buf[5] = ELFDATA2LSB;
        buf[6] = 1; // version
        let e_type: u16 = if pie { ET_DYN } else { 2 };
        buf[16..18].copy_from_slice(&e_type.to_le_bytes());
        buf[18..20].copy_from_slice(&EM_X86_64.to_le_bytes());
        buf[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff = 64
        buf[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize = 56
        buf[56..58].copy_from_slice(&4u16.to_le_bytes()); // e_phnum = 4

        // Program header 0: PT_GNU_STACK
        let p0 = 64;
        buf[p0..p0 + 4].copy_from_slice(&PT_GNU_STACK.to_le_bytes());
        let stack_flags: u32 = if nx { 6 } else { 7 }; // RW vs RWX
        buf[p0 + 4..p0 + 8].copy_from_slice(&stack_flags.to_le_bytes());

        // Program header 1: PT_GNU_RELRO
        let p1 = 64 + 56;
        if relro {
            buf[p1..p1 + 4].copy_from_slice(&PT_GNU_RELRO.to_le_bytes());
        }

        // Program header 2: PT_DYNAMIC pointing to offset 320, size 32
        let p2 = 64 + 112;
        buf[p2..p2 + 4].copy_from_slice(&PT_DYNAMIC.to_le_bytes());
        buf[p2 + 8..p2 + 16].copy_from_slice(&320u64.to_le_bytes());
        buf[p2 + 32..p2 + 40].copy_from_slice(&32u64.to_le_bytes());

        // Program header 3: PT_GNU_PROPERTY
        let p3 = 64 + 168;
        buf[p3..p3 + 4].copy_from_slice(&PT_GNU_PROPERTY.to_le_bytes());

        // Dynamic table at offset 320
        if bind_now {
            buf[320..328].copy_from_slice(&DT_FLAGS_1.to_le_bytes());
            buf[328..336].copy_from_slice(&DF_1_NOW.to_le_bytes());
        }

        if with_canary {
            let sym = b"__stack_chk_fail\0__fortify_fail\0";
            buf[400..400 + sym.len()].copy_from_slice(sym);
        }

        buf
    }

    #[test]
    fn parses_hardened_elf64_headers() {
        let bin = build_synthetic_elf64(true, true, true, true, true);
        let summary = inspect_elf_bytes("app.elf", &bin).unwrap();
        assert_eq!(summary.bits, 64);
        assert_eq!(summary.arch, Architecture::X86_64);
        assert!(summary.is_pie);
        assert!(summary.nx_stack);
        assert_eq!(summary.relro, RelroLevel::Full);
        assert!(summary.stack_canary);
        assert!(summary.fortify_source);
        assert!(summary.hw_cfi_property);
    }

    #[test]
    fn detects_unhardened_elf64_headers() {
        let bin = build_synthetic_elf64(false, false, false, false, false);
        let summary = inspect_elf_bytes("legacy.elf", &bin).unwrap();
        assert!(!summary.is_pie);
        assert!(!summary.nx_stack);
        assert_eq!(summary.relro, RelroLevel::None);
        assert!(!summary.stack_canary);
        assert!(!summary.fortify_source);
    }

    #[test]
    fn rejects_non_elf_bytes_cleanly() {
        assert!(inspect_elf_bytes("not.elf", b"hello world").is_err());
    }

    #[test]
    fn parses_elf32_riscv_mcu_firmware_header() {
        let mut buf = vec![0u8; 256];
        buf[0..4].copy_from_slice(&ELF_MAGIC);
        buf[4] = ELFCLASS32;
        buf[5] = ELFDATA2LSB;
        buf[6] = 1;
        buf[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
        buf[18..20].copy_from_slice(&EM_RISCV.to_le_bytes());
        buf[28..32].copy_from_slice(&52u32.to_le_bytes()); // e_phoff
        buf[42..44].copy_from_slice(&32u16.to_le_bytes()); // e_phentsize
        buf[44..46].copy_from_slice(&2u16.to_le_bytes()); // e_phnum

        // PHDR 0: PT_GNU_STACK (RW, non-exec)
        buf[52..56].copy_from_slice(&PT_GNU_STACK.to_le_bytes());
        buf[52 + 24..52 + 28].copy_from_slice(&6u32.to_le_bytes());
        // PHDR 1: PT_GNU_RELRO
        buf[84..88].copy_from_slice(&PT_GNU_RELRO.to_le_bytes());

        let sym = b"__stack_chk_fail\0";
        buf[160..160 + sym.len()].copy_from_slice(sym);

        let summary = inspect_elf_bytes("fw.elf", &buf).unwrap();
        assert_eq!(summary.bits, 32);
        assert_eq!(summary.arch, Architecture::Riscv32);
        assert!(!summary.is_pie);
        assert!(summary.nx_stack);
        assert_eq!(summary.relro, RelroLevel::Partial);
        assert!(summary.stack_canary);
    }
}
