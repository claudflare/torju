"""Mounts a FUSE filesystem with one program, `x`, that claims to belong to root.

Usage: fuse_root.py DIRECTORY PROGRAM [USER_ID]

It is what a user could mount on a directory of their own, with content that they decide.
USER_ID is that user. This needs no library for FUSE, which the test VM may not have.
"""

import ctypes
import errno
import os
import stat
import struct
import sys

LOOKUP, FORGET, GETATTR, OPEN, READ, STATFS, RELEASE = 1, 2, 3, 14, 15, 17, 18
FLUSH, INIT, OPENDIR, READDIR, RELEASEDIR, ACCESS = 25, 26, 27, 28, 29, 34
BATCH_FORGET = 42

directory, program = sys.argv[1:3]
user = sys.argv[3] if len(sys.argv) > 3 else "0"
with open(program, "rb") as file:
    content = file.read()


def attributes(node):
    """`struct fuse_attr`: node 1 is the directory, node 2 the program."""
    mode, size = (stat.S_IFDIR | 0o755, 0) if node == 1 else (stat.S_IFREG | 0o755, len(content))
    return struct.pack("<6Q10I", node, size, (size + 511) // 512, 0, 0, 0, 0, 0, 0, mode, 1, 0, 0, 0, 4096, 0)


def answer(operation, node, body):
    """The answer to a request, or the number of an error."""
    if operation == INIT:
        major, minor, readahead = struct.unpack_from("<3I", body)
        return struct.pack("<4I2H2I2H8I", major, min(minor, 31), readahead, 0, 12, 10, 65536, 1, 0, 0, *[0] * 8)
    if operation == LOOKUP:
        if node != 1 or body.rstrip(b"\0") != b"x":
            return errno.ENOENT
        return struct.pack("<4Q2I", 2, 0, 1, 1, 0, 0) + attributes(2)
    if operation == GETATTR:
        return struct.pack("<Q2I", 1, 0, 0) + attributes(node)
    if operation in (OPEN, OPENDIR):
        return struct.pack("<Q2I", 0, 0, 0)
    if operation == READ:
        _, offset, size = struct.unpack_from("<2QI", body)
        return content[offset : offset + size]
    if operation == STATFS:
        return struct.pack("<5Q4I", 0, 0, 0, 1, 0, 4096, 255, 4096, 0) + bytes(24)
    if operation in (READDIR, RELEASE, RELEASEDIR, FLUSH, ACCESS):
        return b""
    return errno.ENOSYS


device = os.open("/dev/fuse", os.O_RDWR)
options = f"fd={device},rootmode=40000,user_id={user},group_id=0,allow_other"
libc = ctypes.CDLL(None, use_errno=True)
if libc.mount(b"test", directory.encode(), b"fuse", 0, options.encode()) < 0:
    sys.exit(f"cannot mount: {os.strerror(ctypes.get_errno())}")
while True:
    try:
        request = os.read(device, 1 << 20)
    except OSError as error:
        if error.errno == errno.ENODEV:  # It was unmounted.
            break
        raise
    _, operation, unique, node = struct.unpack_from("<2I2Q", request)
    if operation in (FORGET, BATCH_FORGET):
        continue
    result = answer(operation, node, request[40:])
    status, data = (-result, b"") if isinstance(result, int) else (0, result)
    os.write(device, struct.pack("<IiQ", 16 + len(data), status, unique) + data)
