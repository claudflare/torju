"""Prints how many eBPF programs a process has open.

Usage: count_programs.py PID
"""

import os
import sys

directory = f"/proc/{sys.argv[1]}/fd"
links = [os.readlink(f"{directory}/{fd}") for fd in os.listdir(directory)]
count = links.count("anon_inode:bpf-prog")
if count == 0:
    sys.exit("there are none")
print(count)
