"""A service that starts the programs which it is told to start.

Usage: app.py DIRECTORY

Reads `*.command` in that directory, and writes the exit status to `*.result`: 13 if the
program was blocked, 127 if it does not exist. "orphan PROGRAM" leaves its parent first, and
"become PROGRAM" replaces the service itself.
"""

import errno
import os
import signal
import subprocess
import sys
import time


def orphan(arguments):
    if os.fork() == 0:
        os.setsid()
        if os.fork() == 0:
            time.sleep(0.3)
            try:
                os.execv(arguments[0], arguments)
            except OSError as error:
                os._exit(error.errno)
        os._exit(0)
    os.wait()
    return 0


def run(arguments):
    if arguments[0] == "orphan":
        return orphan(arguments[1:])
    if arguments[0] == "become":
        os.execv(arguments[1], arguments[1:])
    try:
        done = subprocess.run(
            arguments, stdin=subprocess.DEVNULL, capture_output=True, timeout=8
        )
        return done.returncode % 256
    except OSError as error:
        return 127 if error.errno == errno.ENOENT else error.errno
    except subprocess.TimeoutExpired:
        return 124


def main():
    signal.signal(signal.SIGHUP, lambda *_: None)
    directory = sys.argv[1]
    os.makedirs(directory, exist_ok=True)
    open(f"{directory}/ready", "w").close()
    while True:
        for name in sorted(os.listdir(directory)):
            if not name.endswith(".command"):
                continue
            path = f"{directory}/{name}"
            with open(path) as file:
                arguments = file.read().split()
            result = path[: -len(".command")]
            os.rename(path, f"{result}.taken")
            with open(f"{result}.part", "w") as file:
                file.write(str(run(arguments)))
            os.rename(f"{result}.part", f"{result}.result")
        time.sleep(0.02)


main()
