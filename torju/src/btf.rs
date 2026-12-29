//! Looks up structure field offsets and function parameters in the running kernel's type
//! information.
//!
//! This is a minimal reader for the [BTF format]: it only decodes what is
//! needed to find the offset of a named member, including members that sit in
//! anonymous structs or unions, and to count the parameters of a function.
//!
//! [BTF format]: https://docs.kernel.org/bpf/btf.html

use std::path::Path;

use anyhow::{Context as _, Result, bail, ensure};
use torju_common::NO_OFFSET;

const VMLINUX: &str = "/sys/kernel/btf/vmlinux";

const MAGIC: u16 = 0xeb9f;

const KIND_INT: u32 = 1;
const KIND_ARRAY: u32 = 3;
const KIND_STRUCT: u32 = 4;
const KIND_UNION: u32 = 5;
const KIND_ENUM: u32 = 6;
const KIND_FUNC: u32 = 12;
const KIND_FUNC_PROTO: u32 = 13;
const KIND_VAR: u32 = 14;
const KIND_DATASEC: u32 = 15;
const KIND_DECL_TAG: u32 = 17;
const KIND_ENUM64: u32 = 19;

/// Anonymous types to visit when looking for a member. Real structures need far
/// fewer. This stops malformed input from recursing forever.
const MAX_VISITS: u32 = 1000;

/// Offsets passed to the eBPF program: global variable, structure, member.
const OFFSETS: &[(&str, &str, &str)] = &[
    ("OFF_BPRM_FILE", "linux_binprm", "file"),
    ("OFF_BPRM_FILENAME", "linux_binprm", "filename"),
    ("OFF_BPRM_INTERP", "linux_binprm", "interp"),
    ("OFF_FILE_PATH", "file", "f_path"),
    ("OFF_FILE_INODE", "file", "f_inode"),
    ("OFF_FILE_MODE", "file", "f_mode"),
    ("OFF_PATH_DENTRY", "path", "dentry"),
    ("OFF_PATH_MNT", "path", "mnt"),
    ("OFF_VFSMOUNT_ROOT", "vfsmount", "mnt_root"),
    ("OFF_MOUNT_MNT", "mount", "mnt"),
    ("OFF_MOUNT_PARENT", "mount", "mnt_parent"),
    ("OFF_MOUNT_POINT", "mount", "mnt_mountpoint"),
    ("OFF_MOUNT_NS", "mount", "mnt_ns"),
    ("OFF_MOUNT_SHARE", "mount", "mnt_share"),
    ("OFF_DENTRY_INODE", "dentry", "d_inode"),
    ("OFF_DENTRY_PARENT", "dentry", "d_parent"),
    ("OFF_DENTRY_NAME", "dentry", "d_name"),
    ("OFF_DENTRY_SB", "dentry", "d_sb"),
    ("OFF_QSTR_NAME", "qstr", "name"),
    ("OFF_SB_DEV", "super_block", "s_dev"),
    ("OFF_SB_TYPE", "super_block", "s_type"),
    ("OFF_FSTYPE_NAME", "file_system_type", "name"),
    ("OFF_INODE_UID", "inode", "i_uid"),
    ("OFF_INODE_MODE", "inode", "i_mode"),
    ("OFF_INODE_NUMBER", "inode", "i_ino"),
    ("OFF_INODE_GENERATION", "inode", "i_generation"),
    ("OFF_IATTR_VALID", "iattr", "ia_valid"),
    ("OFF_TASK_MM", "task_struct", "mm"),
    ("OFF_MM_EXE_FILE", "mm_struct", "exe_file"),
    ("OFF_TASK_PARENT", "task_struct", "real_parent"),
    ("OFF_TASK_NSPROXY", "task_struct", "nsproxy"),
    ("OFF_NSPROXY_MNT_NS", "nsproxy", "mnt_ns"),
    ("OFF_TASK_TGID", "task_struct", "tgid"),
    ("OFF_TASK_COMM", "task_struct", "comm"),
    ("OFF_TASK_CGROUPS", "task_struct", "cgroups"),
    ("OFF_CSS_SET_CGROUP", "css_set", "dfl_cgrp"),
    ("OFF_CGROUP_CSS", "cgroup", "self"),
    ("OFF_CSS_PARENT", "cgroup_subsys_state", "parent"),
    ("OFF_CGROUP_NODE", "cgroup", "kn"),
    ("OFF_NODE_NAME", "kernfs_node", "name"),
    ("OFF_TASK_PID", "task_struct", "thread_pid"),
    ("OFF_PID_LEVEL", "pid", "level"),
    ("OFF_PID_NUMBERS", "pid", "numbers"),
    ("OFF_UPID_NS", "upid", "ns"),
    ("OFF_PID_NS_FIRST", "pid_namespace", "child_reaper"),
];

/// Like `OFFSETS`, for fields that the eBPF program can do without. Their offset is
/// [`NO_OFFSET`] if they do not exist.
const OPTIONAL_OFFSETS: &[(&str, &str, &str)] = &[
    ("OFF_INODE_DENTRY", "inode", "i_dentry"),
    ("OFF_DENTRY_ALIAS", "dentry", "d_u"),
];

/// Resolves every offset the eBPF program needs, by global variable name.
pub fn kernel_offsets() -> Result<Vec<(&'static str, u64)>> {
    let data = read_vmlinux()?;
    let btf = Btf::parse(&data).context("cannot parse the kernel's BTF")?;
    let required = OFFSETS
        .iter()
        .map(|&(global, structure, member)| Ok((global, btf.offset_of(structure, member)?)));
    let optional = OPTIONAL_OFFSETS.iter().map(|&(global, structure, member)| {
        let offset = btf.offset_of(structure, member).unwrap_or(NO_OFFSET);
        Ok((global, offset))
    });
    required.chain(optional).collect()
}

/// Number of arguments that the running kernel passes to programs on these LSM hooks.
pub fn hook_arguments(hooks: &[&str]) -> Result<Vec<usize>> {
    let data = read_vmlinux()?;
    let btf = Btf::parse(&data).context("cannot parse the kernel's BTF")?;
    let hooks = hooks.iter();
    hooks
        .map(|hook| btf.parameter_count(&format!("bpf_lsm_{hook}")))
        .collect()
}

fn read_vmlinux() -> Result<Vec<u8>> {
    std::fs::read(Path::new(VMLINUX)).with_context(|| {
        format!("cannot read {VMLINUX}; the kernel must be built with CONFIG_DEBUG_INFO_BTF=y")
    })
}

struct Btf<'a> {
    strings: &'a [u8],
    /// Indexed by type id. Entry 0 is the implicit `void`.
    types: Vec<Type<'a>>,
}

#[derive(Clone, Copy)]
struct Type<'a> {
    name_off: u32,
    kind: u32,
    /// Whether member offsets also encode a bitfield size.
    kind_flag: bool,
    /// The size of a structure, or the id of the type that this one refers to.
    size_or_type: u32,
    /// Data that follows the common header, such as the member list.
    extra: &'a [u8],
}

impl<'a> Btf<'a> {
    fn parse(data: &'a [u8]) -> Result<Self> {
        let magic = data.get(..2).context("truncated header")?;
        ensure!(
            u16::from_ne_bytes([magic[0], magic[1]]) == MAGIC,
            "bad magic number"
        );
        let header_len = u32_at(data, 4)? as usize;
        let section = |offset_at: usize| -> Result<&'a [u8]> {
            let start = header_len
                .checked_add(u32_at(data, offset_at)? as usize)
                .context("section offset overflows")?;
            let end = start
                .checked_add(u32_at(data, offset_at + 4)? as usize)
                .context("section length overflows")?;
            data.get(start..end).context("section out of bounds")
        };
        let mut rest = section(8)?;
        let strings = section(16)?;

        let mut types = vec![Type {
            name_off: 0,
            kind: 0,
            kind_flag: false,
            size_or_type: 0,
            extra: &[],
        }];
        while !rest.is_empty() {
            let info = u32_at(rest, 4)?;
            let vlen = (info & 0xffff) as usize;
            let kind = (info >> 24) & 0x1f;
            let extra_len = match kind {
                KIND_INT | KIND_VAR | KIND_DECL_TAG => 4,
                KIND_ARRAY => 12,
                KIND_STRUCT | KIND_UNION | KIND_DATASEC | KIND_ENUM64 => 12 * vlen,
                KIND_ENUM | KIND_FUNC_PROTO => 8 * vlen,
                // PTR, FWD, TYPEDEF, VOLATILE, CONST, RESTRICT, FLOAT, TYPE_TAG
                KIND_FUNC | 2 | 7..=11 | 16 | 18 => 0,
                _ => bail!("unknown type kind {kind}"),
            };
            types.push(Type {
                name_off: u32_at(rest, 0)?,
                kind,
                kind_flag: info >> 31 == 1,
                size_or_type: u32_at(rest, 8)?,
                extra: rest.get(12..12 + extra_len).context("truncated type")?,
            });
            rest = &rest[12 + extra_len..];
        }
        Ok(Self { strings, types })
    }

    /// Byte offset of `member` in `struct structure`.
    fn offset_of(&self, structure: &str, member: &str) -> Result<u64> {
        let mut visits = MAX_VISITS;
        // A name can appear more than once, so take the first with this member.
        for ty in &self.types {
            if ty.kind == KIND_STRUCT
                && self.name(ty.name_off) == structure.as_bytes()
                && let Some(bits) = self.find_member(ty, member.as_bytes(), &mut visits)?
            {
                return Ok(bits / 8);
            }
        }
        bail!("this kernel has no field {structure}.{member}");
    }

    /// Offset of the member in bits.
    fn find_member(&self, ty: &Type<'_>, member: &[u8], visits: &mut u32) -> Result<Option<u64>> {
        *visits = visits.checked_sub(1).context("types nest too deeply")?;
        for raw in ty.extra.as_chunks::<12>().0 {
            let name_off = u32_at(raw, 0)?;
            let offset = u32_at(raw, 8)?;
            let (bitfield_size, offset) = if ty.kind_flag {
                (offset >> 24, offset & 0x00ff_ffff)
            } else {
                (0, offset)
            };
            let offset = u64::from(offset);
            let name = self.name(name_off);
            if name == member {
                ensure!(bitfield_size == 0 && offset % 8 == 0, "it is a bitfield");
                return Ok(Some(offset));
            }
            if name.is_empty()
                && let Some(inner) = self.types.get(u32_at(raw, 4)? as usize)
                && matches!(inner.kind, KIND_STRUCT | KIND_UNION)
                && let Some(inner_offset) = self.find_member(inner, member, visits)?
            {
                return Ok(Some(offset + inner_offset));
            }
        }
        Ok(None)
    }

    /// Number of parameters of a kernel function.
    fn parameter_count(&self, function: &str) -> Result<usize> {
        let mut functions = self.types.iter().filter(|ty| ty.kind == KIND_FUNC);
        let function = functions
            .find(|ty| self.name(ty.name_off) == function.as_bytes())
            .with_context(|| format!("this kernel has no function {function}"))?;
        let prototype = self.types.get(function.size_or_type as usize);
        let prototype = prototype.filter(|ty| ty.kind == KIND_FUNC_PROTO);
        let prototype = prototype.context("a function has no prototype")?;
        Ok(prototype.extra.len() / 8)
    }

    fn name(&self, offset: u32) -> &'a [u8] {
        let tail = self.strings.get(offset as usize..).unwrap_or_default();
        tail.split(|&b| b == 0).next().unwrap_or_default()
    }
}

fn u32_at(data: &[u8], at: usize) -> Result<u32> {
    let bytes = data
        .get(at..)
        .and_then(|tail| tail.first_chunk::<4>())
        .context("unexpected end of data")?;
    Ok(u32::from_ne_bytes(*bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Encodes:
    /// `struct s { int a; union { int b; struct { int pad; int c; }; }; int bits:3; }`
    /// `int none(void)` and `int two(int a, int b)`
    fn sample() -> Vec<u8> {
        let strings = b"\0int\0s\0a\0b\0c\0pad\0bits\0none\0two\0";
        let mut types: Vec<u32> = Vec::new();
        let kind = |kind: u32, vlen: u32| (kind << 24) | vlen;
        // 1: int
        types.extend([1, kind(KIND_INT, 0), 4, 32]);
        // 2: anonymous struct { int pad; int c; }
        types.extend([0, kind(KIND_STRUCT, 2), 8, 13, 1, 0, 11, 1, 32]);
        // 3: anonymous union { int b; <2>; }
        types.extend([0, kind(KIND_UNION, 2), 8, 9, 1, 0, 0, 2, 0]);
        // 4: struct s, with kind_flag set
        types.extend([5, kind(KIND_STRUCT, 3) | 1 << 31, 16]);
        types.extend([7, 1, 0, 0, 3, 32, 17, 1, (3 << 24) | 96]);
        // 5 and 6: the functions, 7 and 8: their prototypes
        types.extend([22, kind(KIND_FUNC, 1), 7]);
        types.extend([27, kind(KIND_FUNC, 1), 8]);
        types.extend([0, kind(KIND_FUNC_PROTO, 0), 1]);
        types.extend([0, kind(KIND_FUNC_PROTO, 2), 1, 7, 1, 9, 1]);

        encode(&types, strings)
    }

    fn encode(types: &[u32], strings: &[u8]) -> Vec<u8> {
        let types: Vec<u8> = types.iter().flat_map(|v| v.to_ne_bytes()).collect();
        let mut data = MAGIC.to_ne_bytes().to_vec();
        data.extend([1, 0]);
        let header = [24, 0, types.len(), types.len(), strings.len()];
        data.extend(header.iter().flat_map(|&v| (v as u32).to_ne_bytes()));
        data.extend(types);
        data.extend(strings);
        data
    }

    #[test]
    fn finds_direct_and_nested_members() {
        let data = sample();
        let btf = Btf::parse(&data).unwrap();
        assert_eq!(btf.offset_of("s", "a").unwrap(), 0);
        assert_eq!(btf.offset_of("s", "b").unwrap(), 4);
        assert_eq!(btf.offset_of("s", "c").unwrap(), 8);
    }

    #[test]
    fn rejects_unknown_names_and_bitfields() {
        let data = sample();
        let btf = Btf::parse(&data).unwrap();
        assert!(btf.offset_of("s", "missing").is_err());
        assert!(btf.offset_of("missing", "a").is_err());
        assert!(btf.offset_of("s", "bits").is_err());
    }

    #[test]
    fn counts_the_parameters_of_functions() {
        let data = sample();
        let btf = Btf::parse(&data).unwrap();
        assert_eq!(btf.parameter_count("none").unwrap(), 0);
        assert_eq!(btf.parameter_count("two").unwrap(), 2);
        // The second is a structure.
        for name in ["missing", "s"] {
            assert!(btf.parameter_count(name).is_err(), "{name}");
        }
    }

    #[test]
    fn self_referencing_types_end() {
        let strings = b"\0s\0";
        // struct s with 4 anonymous members of type s
        let mut types = vec![1, (KIND_STRUCT << 24) | 4, 0];
        for _ in 0..4 {
            types.extend([0, 1, 0]);
        }
        let data = encode(&types, strings);
        assert!(Btf::parse(&data).unwrap().offset_of("s", "x").is_err());
    }

    #[test]
    fn truncated_input_never_panics() {
        let data = sample();
        for len in 0..data.len() {
            assert!(Btf::parse(&data[..len]).is_err());
        }
    }
}
