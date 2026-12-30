"""Leaves only a few free entries in a hash map of the agent.

Usage: fill_map.py NAME FREE
"""

import ctypes
import os
import struct
import sys

UPDATE_ELEM, MAP_GET_NEXT_ID, MAP_GET_FD_BY_ID, OBJ_GET_INFO_BY_FD, DELETE_ELEM = 2, 12, 14, 15, 3
libc = ctypes.CDLL(None, use_errno=True)


def bpf(command, attributes):
    buffer = ctypes.create_string_buffer(attributes, 128)
    return libc.syscall(321, command, buffer, 128), buffer


def find(wanted):
    map_id = 0
    while True:
        result, buffer = bpf(MAP_GET_NEXT_ID, struct.pack("II", map_id, 0))
        if result < 0:
            sys.exit("the map was not found")
        map_id = struct.unpack_from("I", buffer, 4)[0]
        fd, _ = bpf(MAP_GET_FD_BY_ID, struct.pack("I", map_id))
        info = ctypes.create_string_buffer(256)
        bpf(OBJ_GET_INFO_BY_FD, struct.pack("IIQ", fd, 256, ctypes.addressof(info)))
        _, _, key_size, value_size, max_entries, _, name = struct.unpack_from("6I16s", info)
        # The kernel keeps 15 characters.
        if name.rstrip(b"\0") == wanted.encode()[:15]:
            return fd, key_size, value_size, max_entries


def main():
    fd, key_size, value_size, max_entries = find(sys.argv[1])
    value = ctypes.create_string_buffer(value_size)
    added = []
    for number in range(max_entries):
        key = ctypes.create_string_buffer(b"\xff" * 8 + struct.pack("I", number), key_size)
        addresses = ctypes.addressof(key), ctypes.addressof(value)
        if bpf(UPDATE_ELEM, struct.pack("IIQQQ", fd, 0, *addresses, 0))[0] < 0:
            break
        added.append(key)
    else:
        sys.exit("the map did not get full")
    for key in added[len(added) - int(sys.argv[2]):]:
        bpf(DELETE_ELEM, struct.pack("IIQ", fd, 0, ctypes.addressof(key)))
    print(f"{len(added)} entries added: {os.strerror(ctypes.get_errno())}")


main()
