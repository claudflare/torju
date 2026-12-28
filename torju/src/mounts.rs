//! Finds the path of a file from its place in a filesystem.

use std::time::{Duration, Instant};

/// How long the list of mounted filesystems is used before it is read again.
const MAX_AGE: Duration = Duration::from_secs(2);

/// The same if a filesystem is not in the list, because it may be new. Those of other
/// namespaces never are.
const MAX_AGE_IF_MISSING: Duration = Duration::from_millis(100);

/// The mounted filesystems. This is only used for messages.
#[derive(Default)]
pub struct Mounts {
    list: Vec<Mount>,
    read_at: Option<Instant>,
}

struct Mount {
    device: u32,
    /// The directory of the filesystem that is mounted, `/` for all of it.
    root: Vec<u8>,
    /// Where it is mounted.
    point: Vec<u8>,
}

impl Mounts {
    /// Path of the file at `path` in the filesystem on `device`. If it is not
    /// mounted where the agent can see it, that is `path` itself.
    pub fn locate(&mut self, device: u32, path: &[u8]) -> Vec<u8> {
        self.update(MAX_AGE);
        let found = self.find(device, path).or_else(|| {
            self.update(MAX_AGE_IF_MISSING);
            self.find(device, path)
        });
        let path = found.unwrap_or_else(|| path.to_vec());
        // The root directory has no name.
        if path.is_empty() { b"/".to_vec() } else { path }
    }

    fn update(&mut self, max_age: Duration) {
        if self.read_at.is_none_or(|at| at.elapsed() >= max_age) {
            let text = std::fs::read("/proc/self/mountinfo").unwrap_or_default();
            self.list = parse(&text);
            self.read_at = Some(Instant::now());
        }
    }

    fn find(&self, device: u32, path: &[u8]) -> Option<Vec<u8>> {
        // A directory of a filesystem can be mounted elsewhere too, for example
        // for a container. The mount that shows most of it is the usual one.
        self.list
            .iter()
            .filter(|mount| mount.device == device)
            .filter_map(|mount| Some((mount, below(path, &mount.root)?)))
            .min_by_key(|(mount, _)| mount.root.len())
            .map(|(mount, rest)| {
                let point = mount.point.strip_suffix(b"/").unwrap_or(&mount.point);
                [point, rest].concat()
            })
    }
}

/// The rest of `path` below the directory `root`, starting with `/`.
fn below<'a>(path: &'a [u8], root: &[u8]) -> Option<&'a [u8]> {
    let root = root.strip_suffix(b"/").unwrap_or(root);
    path.strip_prefix(root)
        .filter(|rest| rest.is_empty() || rest.starts_with(b"/"))
}

/// Reads the format of `/proc/PID/mountinfo`, see `proc_pid_mountinfo(5)`.
fn parse(text: &[u8]) -> Vec<Mount> {
    text.split(|&byte| byte == b'\n')
        .filter_map(|line| {
            let mut fields = line.split(|&byte| byte == b' ').skip(2);
            let device = std::str::from_utf8(fields.next()?).ok()?;
            let (major, minor) = device.split_once(':')?;
            Some(Mount {
                // As the kernel stores it internally.
                device: major.parse::<u32>().ok()? << 20 | minor.parse::<u32>().ok()?,
                root: unescape(fields.next()?),
                point: unescape(fields.next()?),
            })
        })
        .collect()
}

/// Replaces octal codes such as `\040`, which stands for a space.
fn unescape(text: &[u8]) -> Vec<u8> {
    let mut result = Vec::with_capacity(text.len());
    let mut rest = text;
    while let [first, tail @ ..] = rest {
        if let (
            b'\\',
            [
                a @ b'0'..=b'3',
                b @ b'0'..=b'7',
                c @ b'0'..=b'7',
                after @ ..,
            ],
        ) = (first, tail)
        {
            result.push((a - b'0') << 6 | (b - b'0') << 3 | (c - b'0'));
            rest = after;
        } else {
            result.push(*first);
            rest = tail;
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_are_found_through_mounts() {
        let text = br"22 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw
23 22 8:2 / /var rw - ext4 /dev/sda2 rw
24 22 0:30 /@home /home rw - btrfs /dev/sdb rw
25 22 8:1 /srv/www /containers/a rw - ext4 /dev/sda1 rw
26 22 0:31 / /mnt/a\040b rw - tmpfs tmpfs rw
";
        let mut mounts = Mounts {
            list: parse(text),
            read_at: Some(Instant::now()),
        };
        let find = |major: u32, minor, path: &str| {
            let path = mounts.find(major << 20 | minor, path.as_bytes());
            path.map(|path| String::from_utf8(path).unwrap())
        };
        for (major, minor, path, expected) in [
            (8, 1, "/etc/passwd", Some("/etc/passwd")),
            (8, 1, "/srv/www/x", Some("/srv/www/x")),
            (8, 2, "/www/.ssh/x", Some("/var/www/.ssh/x")),
            (0, 30, "/@home/u/x", Some("/home/u/x")),
            (0, 30, "/@homes/x", None),
            (0, 31, "/x", Some("/mnt/a b/x")),
            (9, 9, "/x", None),
        ] {
            assert_eq!(find(major, minor, path).as_deref(), expected, "{path}");
        }
        // The root directory of a filesystem has no name. An empty path would mean that
        // it was too long.
        for (major, minor, expected) in [(8, 1, "/"), (8, 2, "/var"), (9, 9, "/")] {
            let path = mounts.locate(major << 20 | minor, b"");
            assert_eq!(path, expected.as_bytes());
        }
    }

    #[test]
    fn new_mounts_are_found() {
        let text = std::fs::read("/proc/self/mountinfo").unwrap();
        let root = parse(&text).into_iter().find(|mount| mount.point == b"/");
        let device = root.unwrap().device;
        let mut mounts = Mounts {
            list: Vec::new(),
            read_at: Instant::now().checked_sub(MAX_AGE_IF_MISSING),
        };
        mounts.locate(device, b"/x");
        assert!(!mounts.list.is_empty());
    }

    #[test]
    fn this_machine_can_be_read() {
        assert_eq!(Mounts::default().locate(u32::MAX, b"/x"), b"/x");
        let text = std::fs::read("/proc/self/mountinfo").unwrap();
        assert!(!parse(&text).is_empty());
    }
}
