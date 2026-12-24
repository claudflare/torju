"""Execution techniques that are awkward to write in shell.

Each one replaces this process with /usr/bin/true, so the exit status is 0 if
the execution went through and 1 if it was denied.
"""

import os
import sys

TRUE = "/usr/bin/true"


def read_true():
    with open(TRUE, "rb") as f:
        return f.read()


def memfd(name):
    fd = os.memfd_create(name, 0)
    os.write(fd, read_true())
    os.execve(fd, ["true"], {})


def deleted(directory):
    """Run a file that was unlinked after being opened."""
    path = os.path.join(directory, "deleted")
    with open(path, "wb") as f:
        f.write(read_true())
    os.chmod(path, 0o755)
    fd = os.open(path, os.O_RDONLY)
    os.unlink(path)
    os.execve(fd, ["true"], {})


def long_path(directory):
    """Run a file whose absolute path is longer than PATH_MAX."""
    os.chdir(directory)
    for _ in range(25):
        os.makedirs("d" * 200, exist_ok=True)
        os.chdir("d" * 200)
    with open("x", "wb") as f:
        f.write(read_true())
    os.chmod("x", 0o755)
    os.execve("./x", ["x"], {})


try:
    globals()[sys.argv[1]](*sys.argv[2:])
except PermissionError:
    sys.exit(1)
