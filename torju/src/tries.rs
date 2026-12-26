//! Path patterns in the kernel.

use std::collections::BTreeMap;

use anyhow::{Context as _, Result, ensure};
use aya::{
    Ebpf, Pod,
    maps::{LpmTrie, MapData, lpm_trie::Key},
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

    /// Makes `wanted` the only patterns.
    pub fn set(&mut self, wanted: BTreeMap<Vec<u8>, V>) -> Result<()> {
        // Remove first, to make room.
        for pattern in self.current.keys() {
            if !wanted.contains_key(pattern) {
                self.map
                    .remove(&key(pattern)?)
                    .context("cannot remove a path pattern")?;
            }
        }
        self.current
            .retain(|pattern, _| wanted.contains_key(pattern));
        for (pattern, value) in wanted {
            if self.current.get(&pattern) != Some(&value) {
                self.map
                    .insert(&key(&pattern)?, &value, 0)
                    .context("cannot add a path pattern")?;
                self.current.insert(pattern, value);
            }
        }
        Ok(())
    }
}

fn key(pattern: &[u8]) -> Result<Key<[u8; RULE_PATH_LEN]>> {
    ensure!(pattern.len() <= RULE_PATH_LEN, "a path pattern is too long");
    let mut data = [0; RULE_PATH_LEN];
    data[..pattern.len()].copy_from_slice(pattern);
    Ok(Key::new(pattern.len() as u32 * 8, data))
}
