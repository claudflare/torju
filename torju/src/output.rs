//! Writes events and messages without ever delaying the agent.

use std::{
    fmt,
    fs::File,
    io::{self, Write as _},
    os::fd::AsFd as _,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
        mpsc::{Receiver, SyncSender, sync_channel},
    },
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
    dropped: Arc<AtomicU64>,
}

impl Output {
    pub fn new() -> io::Result<Self> {
        let (queue, lines) = sync_channel(QUEUE_LEN);
        let (done_sender, done) = sync_channel(0);
        let dropped = Arc::new(AtomicU64::new(0));
        let failed = Arc::clone(&dropped);
        // `Stdout` would keep a line that cannot be written, and might write it later.
        let events = File::from(io::stdout().as_fd().try_clone_to_owned()?);
        thread::Builder::new()
            .name("output".to_owned())
            .spawn(move || {
                write_lines(&lines, events, &failed);
                drop(done_sender);
            })?;
        Ok(Self {
            queue: Some(queue),
            done,
            dropped,
        })
    }

    /// Writes an event to standard output.
    pub fn event(&mut self, json: String) {
        if !self.send(Line::Event(json)) {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Writes a message to standard error. Returns `false` if it was dropped.
    pub fn log(&mut self, message: fmt::Arguments<'_>) -> bool {
        let message = printable(&message.to_string());
        self.send(Line::Message(format!("torju: {message}")))
    }

    /// Number of events that could not be written so far.
    pub fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }

    fn send(&self, line: Line) -> bool {
        self.queue
            .as_ref()
            .is_some_and(|queue| queue.try_send(line).is_ok())
    }
}

/// Replaces characters that a terminal could act on, such as in the name of a file. The
/// result can be part of a JSON string.
pub fn printable(text: &str) -> String {
    let mut result = String::with_capacity(text.len());
    for char in text.chars() {
        if char.is_control() || changes_direction(char) {
            // Control characters and the others here fit into four digits.
            result.push_str(&format!("\\u{:04x}", u32::from(char)));
        } else {
            result.push(char);
        }
    }
    result
}

/// Invisible characters that change the order in which text is shown, or end a line.
fn changes_direction(char: char) -> bool {
    matches!(
        char,
        '\u{61c}' | '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
    )
}

impl Drop for Output {
    fn drop(&mut self) {
        // Closing the queue ends the thread once it has written the rest.
        self.queue = None;
        let _ = self.done.recv_timeout(FLUSH_TIMEOUT);
    }
}

/// Adds the number of events that could not be written to `failed`.
fn write_lines(lines: &Receiver<Line>, mut events: File, failed: &AtomicU64) {
    // The loop goes on after an error, because the output may become available again.
    for line in lines {
        match line {
            Line::Event(json) => {
                if events.write_all(format!("{json}\n").as_bytes()).is_err() {
                    failed.fetch_add(1, Ordering::Relaxed);
                }
            }
            // There is nowhere left to report an error.
            Line::Message(message) => {
                let _ = writeln!(io::stderr(), "{message}");
            }
        }
    }
}
