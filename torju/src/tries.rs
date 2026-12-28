//! Path patterns in the kernel.

use std::{collections::BTreeMap, io};

use anyhow::{Context as _, Result, ensure};
use aya::{
    Ebpf, Pod,
    maps::{LpmTrie, MapData, MapError, lpm_trie::Key},
};
use torju_common::RULE_PATH_LEN;

/// A map of path patterns, in which the longest match wins.
pub struct Trie<V: Pod> {
    map: LpmTrie<MapData, [u8; RULE_PATH_LEN], V>,
    current: BTreeMap<Vec<u8>, V>,
}

impl<V: Pod + PartialEq> Trie<V> {
    pub fn new(ebpf: &mut Ebpf, name: &str) -> Result<Self> {
        let map = ebpf
            .take_map(name)
            .with_context(|| format!("no {name} map"))?;
        Ok(Self {
            map: LpmTrie::try_from(map)?,
            current: BTreeMap::new(),
        })
    }

    /// Makes `wanted` the only patterns. If one fails, the others are still updated, and
    /// the next call tries again. Returns the first error.
    pub fn set(&mut self, wanted: BTreeMap<Vec<u8>, V>) -> Result<()> {
        let map = &mut self.map;
        let mut result = Ok(());
        // Remove first, to make room.
        self.current.retain(|pattern, _| {
            if wanted.contains_key(pattern) {
                return true;
            }
            let removed = key(pattern).and_then(|key| match map.remove(&key) {
                Err(error) if !is_missing(&error) => {
                    Err(error).context("cannot remove a path pattern")
                }
                _ => Ok(()),
            });
            let failed = removed.is_err();
            if result.is_ok() {
                result = removed;
            }
            failed
        });
        for (pattern, value) in wanted {
            if self.current.get(&pattern) == Some(&value) {
                continue;
            }
            let added = key(&pattern).and_then(|key| {
                let added = map.insert(&key, &value, 0);
                added.context("cannot add a path pattern")
            });
            if added.is_ok() {
                self.current.insert(pattern, value);
            } else if result.is_ok() {
                result = added;
            }
        }
        result
    }
}

/// Whether there was nothing to remove.
pub fn is_missing(error: &MapError) -> bool {
    match error {
        MapError::KeyNotFound => true,
        MapError::SyscallError(error) => error.io_error.kind() == io::ErrorKind::NotFound,
        _ => false,
    }
}

fn key(pattern: &[u8]) -> Result<Key<[u8; RULE_PATH_LEN]>> {
    ensure!(pattern.len() <= RULE_PATH_LEN, "a path pattern is too long");
    let mut data = [0; RULE_PATH_LEN];
    data[..pattern.len()].copy_from_slice(pattern);
    Ok(Key::new(pattern.len() as u32 * 8, data))
}
