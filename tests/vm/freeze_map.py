"""Makes the kernel refuse all changes that programs make to the BPF maps with a name."""

import ctypes
import os
import platform
import struct
import sys

NEXT_ID, FD_BY_ID, INFO_BY_FD, FREEZE = 12, 14, 15, 22
BPF = {"x86_64": 321, "aarch64": 280}[platform.machine()]
libc = ctypes.CDLL(None, use_errno=True)


def bpf(command, attributes):
    buffer = ctypes.create_string_buffer(attributes, 128)
    result = libc.syscall(BPF, command, buffer, len(buffer))
    if result < 0:
        raise OSError(ctypes.get_errno(), "bpf")
    return result, buffer.raw


map_id = frozen = 0
while True:
    try:
        map_id = struct.unpack_from("I", bpf(NEXT_ID, struct.pack("I", map_id))[1], 4)[0]
    except FileNotFoundError:
        break
    fd = bpf(FD_BY_ID, struct.pack("I", map_id))[0]
    info = ctypes.create_string_buffer(80)
    bpf(INFO_BY_FD, struct.pack("IIQ", fd, len(info), ctypes.addressof(info)))
    if info.raw[24:40].rstrip(b"\0") == sys.argv[1].encode():
        bpf(FREEZE, struct.pack("I", fd))
        frozen += 1
    os.close(fd)
sys.exit(frozen != 1)
