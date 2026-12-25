"""Creates threads that end, but that the kernel has to keep in memory.

Usage: dead_threads.py COUNT FILE

Each thread opens an io_uring that only it may use, and so the kernel keeps a
reference to it for as long as the ring is open. Writes the number of rings to
FILE, and waits to be killed.
"""

import ctypes
import resource
import sys
import threading
import time

SYS_IO_URING_SETUP = 425
IORING_SETUP_SINGLE_ISSUER = 1 << 12

count, ready = int(sys.argv[1]), sys.argv[2]
hard = resource.getrlimit(resource.RLIMIT_NOFILE)[1]
resource.setrlimit(resource.RLIMIT_NOFILE, (hard, hard))
libc = ctypes.CDLL(None, use_errno=True)
opened = 0


def open_ring():
    global opened
    params = (ctypes.c_uint32 * 30)()
    params[2] = IORING_SETUP_SINGLE_ISSUER
    if libc.syscall(SYS_IO_URING_SETUP, 1, params) >= 0:
        opened += 1


for _ in range(count):
    thread = threading.Thread(target=open_ring)
    thread.start()
    thread.join()
with open(ready, "w") as file:
    print(opened, file=file)
time.sleep(60)
