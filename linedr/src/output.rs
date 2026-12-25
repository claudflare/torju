//! Writes events and messages without ever delaying the agent.

use std::{
    fmt,
    io::Write as _,
    sync::mpsc::{Receiver, SyncSender, sync_channel},
    thread,
    time::Duration,
};

/// Lines waiting to be written. More are dropped.
const QUEUE_LEN: usize = 4096;

/// How long to wait for the last lines to be written when stopping.
const FLUSH_TIMEOUT: Duration = Duration::from_secs(1);

enum Line {
    Event(String),
    Message(String),
}

/// Hands lines to a thread that writes them, because writing blocks for as long
/// as the reader does not keep up.
pub struct Output {
    queue: Option<SyncSender<Line>>,
    /// Disconnected when the thread has written everything.
    done: Receiver<()>,
    dropped: u64,
}

impl Output {
    pub fn new() -> std::io::Result<Self> {
        let (queue, lines) = sync_channel(QUEUE_LEN);
        let (done_sender, done) = sync_channel(0);
        thread::Builder::new()
            .name("output".to_owned())
            .spawn(move || {
                write_lines(&lines);
                drop(done_sender);
            })?;
        Ok(Self {
            queue: Some(queue),
            done,
            dropped: 0,
        })
    }

    /// Writes an event to standard output.
    pub fn event(&mut self, json: String) {
        if !self.send(Line::Event(json)) {
            self.dropped += 1;
        }
    }

    /// Writes a message to standard error. Returns `false` if it was dropped.
    pub fn log(&mut self, message: fmt::Arguments<'_>) -> bool {
        self.send(Line::Message(format!("linedr: {message}")))
    }

    /// Number of events that could not be written so far.
    pub fn dropped(&self) -> u64 {
        self.dropped
    }

    fn send(&self, line: Line) -> bool {
        self.queue
            .as_ref()
            .is_some_and(|queue| queue.try_send(line).is_ok())
    }
}

impl Drop for Output {
    fn drop(&mut self) {
        // Closing the queue ends the thread once it has written the rest.
        self.queue = None;
        let _ = self.done.recv_timeout(FLUSH_TIMEOUT);
    }
}

fn write_lines(lines: &Receiver<Line>) {
    // The loop ignores write errors: there is nowhere left to report them, and
    // the output may become available again.
    for line in lines {
        let _ = match line {
            Line::Event(json) => writeln!(std::io::stdout(), "{json}"),
            Line::Message(message) => writeln!(std::io::stderr(), "{message}"),
        };
    }
}
