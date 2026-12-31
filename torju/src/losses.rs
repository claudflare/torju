//! Keeps track of lost events.
//!
//! What is lost can have said that a process could not be guarded when it started. So the agent
//! looks for such processes after a loss.

use std::time::{Duration, Instant};

/// How long to wait after looking for services because of lost events, before doing it again.
/// Anyone can cause so many events that some are lost all the time.
const PAUSE: Duration = Duration::from_secs(10);

/// What a loss means, for those in the kernel and those in the output.
const EFFECTS: [&str; 2] = [
    "What is guarded is still blocked. A service that has just started may not be guarded yet, so \
     Torju looks for them",
    "Blocking is not affected",
];

#[derive(Default)]
pub struct Losses {
    /// How many events were lost in the kernel and in the output.
    total: [u64; 2],
    /// The same, as far as the log says so.
    reported: [u64; 2],
    /// Those in the kernel when services were looked for the last time because of that, and when.
    handled: (u64, Option<Instant>),
}

impl Losses {
    /// Takes the current numbers. `in_kernel` is `None` if it could not be read, and the next call
    /// counts the rest.
    pub fn update(&mut self, in_kernel: Option<u64>, in_output: u64) {
        let new = [in_kernel.unwrap_or_default(), in_output];
        for (total, new) in self.total.iter_mut().zip(new) {
            *total = new.max(*total);
        }
    }

    /// Calls `write` for each message that is not in the log yet. It returns whether that worked.
    pub fn report(&mut self, mut write: impl FnMut(String) -> bool) {
        for ((total, reported), effect) in self.total.iter().zip(&mut self.reported).zip(EFFECTS) {
            let new = total - *reported;
            if new > 0 && write(format!("{new} events were lost. {effect}")) {
                *reported = *total;
            }
        }
    }

    /// How long to wait before services have to be looked for, if they have to.
    pub fn due(&self) -> Option<Duration> {
        let (handled, last) = self.handled;
        let pause = || last.map_or(Duration::ZERO, |last| PAUSE.saturating_sub(last.elapsed()));
        (self.total[0] > handled).then(pause)
    }

    /// Whether to look for services now.
    pub fn take_due(&mut self) -> bool {
        let is_due = self.due() == Some(Duration::ZERO);
        if is_due {
            self.handled = (self.total[0], Some(Instant::now()));
        }
        is_due
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn messages(losses: &mut Losses, works: bool) -> Vec<String> {
        let mut messages = Vec::new();
        losses.report(|text| {
            messages.push(text);
            works
        });
        messages
    }

    #[test]
    fn a_number_that_cannot_be_read_changes_nothing() {
        let mut losses = Losses::default();
        losses.update(Some(7), 0);
        assert!(messages(&mut losses, true)[0].starts_with("7 events were lost. What is guarded"));
        assert!(losses.take_due());
        losses.update(None, 0);
        assert!(messages(&mut losses, true).is_empty());
        assert_eq!(losses.due(), None);
        losses.update(Some(9), 1);
        let messages = messages(&mut losses, true);
        assert!(messages[0].starts_with("2 events were lost"));
        assert!(messages[1].ends_with("Blocking is not affected"));
    }

    #[test]
    fn the_search_does_not_depend_on_the_log() {
        let mut losses = Losses::default();
        assert_eq!(losses.due(), None);
        losses.update(Some(3), 0);
        assert_eq!(messages(&mut losses, false).len(), 1);
        assert!(losses.take_due());
        // Not in the log, but nothing more was lost: there is no reason to search or to wake up.
        assert_eq!(messages(&mut losses, false).len(), 1);
        assert_eq!(losses.due(), None);
        losses.update(Some(4), 0);
        let due = losses.due().unwrap();
        assert!(due > PAUSE / 2 && due <= PAUSE);
        assert!(!losses.take_due());
        losses.handled.1 = Instant::now().checked_sub(PAUSE);
        assert!(losses.take_due());
        assert_eq!(losses.due(), None);
    }
}
