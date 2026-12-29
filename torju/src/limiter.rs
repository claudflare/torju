//! Keeps a stream of identical attempts from filling the log.
//!
//! Any user can cause events as fast as their programs run. Without a limit, they
//! could push the events of others out of the journal.

use std::{
    collections::HashMap,
    time::{Duration, Instant},
};

const WINDOW: Duration = Duration::from_secs(30);

/// Events with the same rule and user that are written in each window.
const MAX_EVENTS: u32 = 1000;

/// Combinations of a rule and a user that are counted separately. All others share
/// one count. A user can have many user IDs in containers.
const MAX_SOURCES: usize = 1024;

/// Rule and user ID, or `None` for all those above `MAX_SOURCES`.
type Source = Option<(u32, u32)>;

pub struct Limiter {
    started: Instant,
    counts: HashMap<Source, u32>,
}

impl Limiter {
    pub fn new() -> Self {
        Self {
            started: Instant::now(),
            counts: HashMap::new(),
        }
    }

    /// Counts an event, and returns whether to write it.
    pub fn allows(&mut self, rule: u32, uid: u32) -> bool {
        let mut source = Some((rule, uid));
        if self.counts.len() >= MAX_SOURCES && !self.counts.contains_key(&source) {
            source = None;
        }
        let count = self.counts.entry(source).or_default();
        *count = count.saturating_add(1);
        *count <= MAX_EVENTS
    }

    /// Whether nothing was counted in this window.
    pub fn is_empty(&self) -> bool {
        self.counts.is_empty()
    }

    /// Starts a new window if it is time to, or if `force` is set. Returns how many
    /// events of each source were not written in the last one.
    pub fn next_window(&mut self, force: bool) -> Vec<(Source, u32)> {
        if !force && self.started.elapsed() < WINDOW {
            return Vec::new();
        }
        self.started = Instant::now();
        let counts = std::mem::take(&mut self.counts).into_iter();
        counts
            .filter_map(|(source, count)| Some((source, count.checked_sub(MAX_EVENTS)?)))
            .filter(|&(_, suppressed)| suppressed > 0)
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_flood_does_not_hide_the_events_of_others() {
        let mut limiter = Limiter::new();
        let written = (0..MAX_EVENTS + 5).filter(|_| limiter.allows(1, 1000));
        assert_eq!(written.count(), MAX_EVENTS as usize);
        assert!(limiter.allows(2, 1000));
        assert!(limiter.allows(1, 33));
        assert_eq!(limiter.next_window(false), []);
        assert_eq!(limiter.next_window(true), [(Some((1, 1000)), 5)]);
        assert!(limiter.allows(1, 1000));
        assert_eq!(limiter.next_window(true), []);
    }

    #[test]
    fn many_users_share_a_count() {
        let mut limiter = Limiter::new();
        let users = 0..MAX_SOURCES as u32 + MAX_EVENTS + 7;
        let written = users.filter(|&uid| limiter.allows(1, uid));
        assert_eq!(written.count(), MAX_SOURCES + MAX_EVENTS as usize);
        assert_eq!(limiter.next_window(true), [(None, 7)]);
        assert!(limiter.counts.is_empty());
    }
}
