//! The numbers that stand for services in the kernel.
//!
//! The kernel side gives one to each unit in which a web server or PHP starts, and the agent
//! to those that the configuration names. None is ever used twice, so what is left of a
//! service cannot be taken for another one.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    time::{Duration, Instant},
};

use anyhow::{Context as _, Result, ensure};
use aya::{
    Ebpf,
    maps::{HashMap as KernelMap, MapData},
};
use torju_common::{KERNEL_NUMBERS, Mark, ServiceNumber, TaskAddress, UnitName};

use crate::marks::is_removed;

/// A process that was about to get a number when its name was removed has it after this.
const SETTLED: Duration = Duration::from_secs(1);

/// Units that nothing belongs to any more are forgotten once there are this many: a quarter
/// of what the kernel's `UNITS` has room for.
const MAX_UNUSED: usize = 256;

pub struct Numbers {
    map: KernelMap<MapData, UnitName, ServiceNumber>,
    tasks: KernelMap<MapData, TaskAddress, Mark>,
    numbers: BTreeMap<String, ServiceNumber>,
    names: HashMap<ServiceNumber, String>,
    /// Those without a name in the kernel, and since when.
    leaving: Vec<(Instant, ServiceNumber)>,
    last: ServiceNumber,
}

impl Numbers {
    pub fn new(ebpf: &mut Ebpf) -> Result<Self> {
        let mut take = |name: &str| {
            ebpf.take_map(name)
                .with_context(|| format!("no {name} map"))
        };
        Ok(Self {
            map: KernelMap::try_from(take("UNITS")?)?,
            tasks: KernelMap::try_from(take("SERVICE_TASKS")?)?,
            numbers: BTreeMap::new(),
            names: HashMap::new(),
            leaving: Vec::new(),
            last: 0,
        })
    }

    /// The number of a unit, which gets one if it has none.
    pub fn get(&mut self, unit: &str) -> Result<ServiceNumber> {
        if let Some(&number) = self.numbers.get(unit) {
            return Ok(number);
        }
        let key = key(unit)?;
        ensure!(self.last + 1 < KERNEL_NUMBERS, "there are no numbers left");
        const ONLY_IF_MISSING: u64 = 1;
        let next = self.last + 1;
        let number = match self.map.insert(&key, &next, ONLY_IF_MISSING) {
            Ok(()) => {
                self.last = next;
                next
            }
            // The kernel side was faster, or there is no room left.
            Err(error) => self.map.get(&key, 0).map_err(|_| error).with_context(|| {
                format!("there are too many services, so {unit} cannot be told apart")
            })?,
        };
        self.add(unit, number);
        Ok(number)
    }

    /// The name of a unit.
    pub fn name(&mut self, number: ServiceNumber) -> Option<&str> {
        if !self.names.contains_key(&number) && number >= KERNEL_NUMBERS {
            self.update();
        }
        self.names.get(&number).map(String::as_str)
    }

    /// All units that have a number, without those that nothing belongs to any more.
    pub fn units(&self) -> Vec<(String, ServiceNumber)> {
        let units = self.numbers.iter();
        units
            .map(|(name, &number)| (name.clone(), number))
            .collect()
    }

    /// Whether [`Self::remove_unused`] has more to do soon.
    pub fn is_removing(&self) -> bool {
        !self.leaving.is_empty()
    }

    /// Finds the units to which the kernel side has given a number. Returns whether there
    /// were new ones.
    pub fn update(&mut self) -> bool {
        // Bounded, in case the map changes all the time.
        let entries = self.map.iter().take(4096).flatten();
        let new: Vec<_> = entries
            .filter(|(_, number)| !self.names.contains_key(number))
            .collect();
        for (name, number) in &new {
            let name = name.split(|&byte| byte == 0).next().unwrap_or_default();
            self.add(&String::from_utf8_lossy(name), *number);
        }
        !new.is_empty()
    }

    fn add(&mut self, unit: &str, number: ServiceNumber) {
        self.numbers.insert(unit.to_owned(), number);
        self.names.insert(number, unit.to_owned());
    }

    /// Forgets units that nothing belongs to, except for those in `named`, if there are
    /// many. Returns the numbers that no process can have any more.
    ///
    /// This takes two steps. First, it removes the name, so that no other process gets the
    /// number. One could be about to get it, so the rest follows later.
    pub fn remove_unused(&mut self, named: &BTreeSet<String>) -> Result<Vec<ServiceNumber>> {
        let is_full = self.numbers.len() > named.len() + MAX_UNUSED;
        if self.leaving.is_empty() && !is_full {
            return Ok(Vec::new());
        }
        let used = self.used();
        let mut gone = Vec::new();
        self.leaving.retain(|&(since, number)| {
            let is_gone = since.elapsed() >= SETTLED && !used.contains(&number);
            if is_gone {
                gone.push(number);
            }
            !is_gone
        });
        for number in &gone {
            self.names.remove(number);
        }
        let mut result = Ok(());
        if is_full {
            let map = &mut self.map;
            let leaving = &mut self.leaving;
            self.numbers.retain(|name, &mut number| {
                if named.contains(name) || used.contains(&number) {
                    return true;
                }
                let is_removed =
                    key(name).is_ok_and(|key| is_removed(map.remove(&key), &mut result));
                if is_removed {
                    leaving.push((Instant::now(), number));
                }
                !is_removed
            });
        }
        result.map(|()| gone)
    }

    /// The numbers of all marks.
    fn used(&self) -> HashSet<ServiceNumber> {
        self.tasks
            .iter()
            .flatten()
            .map(|(_, mark)| mark.service)
            .collect()
    }
}

fn key(unit: &str) -> Result<UnitName> {
    let mut key = [0; size_of::<UnitName>()];
    ensure!(unit.len() < key.len(), "{unit} is too long");
    key[..unit.len()].copy_from_slice(unit.as_bytes());
    Ok(key)
}
