"""Techniques that are awkward to write in shell.

The exit status is 0 if the technique worked and 1 if it was denied. Most of them
replace this process with /usr/bin/true.
"""

import ctypes
import mmap
import os
import struct
import subprocess
import sys

TRUE = "/usr/bin/true"
RWX = mmap.PROT_READ | mmap.PROT_WRITE | mmap.PROT_EXEC
HUGE_PAGE = 2 << 20


def read_true():
    with open(TRUE, "rb") as f:
        return f.read()


def memfd(name):
    fd = os.memfd_create(name, 0)
    os.write(fd, read_true())
    os.execve(fd, ["true"], {})


def memfd_in_loader(loader):
    """Give the dynamic loader a program that only exists in memory."""
    fd = os.memfd_create("x", 0)
    os.write(fd, read_true())
    os.execv(loader, [loader, f"/proc/self/fd/{fd}"])


def anonymous():
    """Get executable memory without a file, as JIT compilers do."""
    mmap.mmap(-1, mmap.PAGESIZE, prot=RWX)


def huge_pages():
    """The same with huge pages, for which the kernel uses a file internally."""
    map_hugetlb = 0x40000
    flags = mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS | map_hugetlb
    mmap.mmap(-1, HUGE_PAGE, flags=flags, prot=RWX)


def huge_pages_shared():
    """The same with System V shared memory."""
    ipc_private, ipc_creat, ipc_rmid = 0, 0o1000, 0
    shm_hugetlb, shm_exec = 0o4000, 0o100000
    libc = ctypes.CDLL(None, use_errno=True)
    libc.shmat.restype = ctypes.c_long
    segment = libc.shmget(ipc_private, ctypes.c_size_t(HUGE_PAGE), ipc_creat | shm_hugetlb | 0o700)
    if segment < 0:
        sys.exit("shmget failed")
    address, error = libc.shmat(segment, None, shm_exec), ctypes.get_errno()
    libc.shmctl(segment, ipc_rmid, None)
    if address == -1:
        raise OSError(error, os.strerror(error))


def huge_pages_memfd():
    """The same with a memfd."""
    fd = os.memfd_create("x", os.MFD_HUGETLB)
    os.ftruncate(fd, HUGE_PAGE)
    mmap.mmap(fd, HUGE_PAGE, flags=mmap.MAP_SHARED, prot=RWX)


def deleted(directory):
    """Run a file that was unlinked after being opened."""
    path = os.path.join(directory, "deleted")
    with open(path, "wb") as f:
        f.write(read_true())
    os.chmod(path, 0o755)
    fd = os.open(path, os.O_RDONLY)
    os.unlink(path)
    os.execve(fd, ["true"], {})


def enter_long_path(directory, levels=25):
    """Change to a directory whose absolute path is longer than PATH_MAX."""
    name = "d" * (5000 // levels)
    os.chdir(directory)
    for _ in range(levels):
        os.makedirs(name, exist_ok=True)
        os.chdir(name)


def long_path(directory, levels="25", loader=None):
    """Run a file whose absolute path is longer than PATH_MAX, directly or through the
    dynamic loader."""
    enter_long_path(directory, int(levels))
    with open("x", "wb") as f:
        f.write(read_true())
    os.chmod("x", 0o755)
    if loader:
        # Not "./x": glibc's loader crashes if the path of the current directory is too long.
        fd = os.open("x", os.O_RDONLY)
        os.set_inheritable(fd, True)
        os.execv(loader, [loader, f"/proc/self/fd/{fd}"])
    os.execve("./x", ["x"], {})


def detached_mount(directory):
    """Run a file through a copy of a mount that is not attached anywhere."""
    open_tree, at_fdcwd = 428, -100
    clone, recursive, cloexec = 1, 0x8000, os.O_CLOEXEC
    libc = ctypes.CDLL(None, use_errno=True)
    fd = libc.syscall(open_tree, at_fdcwd, directory.encode(), clone | recursive | cloexec)
    if fd < 0:
        sys.exit("open_tree failed")
    os.execve(f"/proc/self/fd/{fd}/x", ["x"], {})


def unmounted(directory, loader=None):
    """Run a file from a filesystem that was unmounted while in use, directly or through
    the dynamic loader."""
    path = os.path.join(directory, "m")
    os.makedirs(path, exist_ok=True)
    subprocess.run(["mount", "-t", "tmpfs", "tmpfs", path], check=True)
    with open(path + "/x", "wb") as f:
        f.write(read_true())
    os.chmod(path + "/x", 0o755)
    fd = os.open(path + "/x", os.O_RDONLY)
    subprocess.run(["umount", "-l", path], check=True)
    if loader:
        os.set_inheritable(fd, True)
        os.execv(loader, [loader, f"/proc/self/fd/{fd}"])
    os.execve(fd, ["x"], {})


def long_mount(directory, program, *arguments):
    """Run a program that is mounted on a path longer than PATH_MAX."""
    enter_long_path(directory)
    open("mounted", "w").close()
    bind = 0x1000
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.mount(program.encode(), b"mounted", None, bind, None) < 0:
        sys.exit("mount failed")
    os.execve("./mounted", ["mounted", *arguments], {})


def fill_scratch():
    """Leave the agent no room to resolve a path, as very many threads would."""
    update_elem, get_next_id, get_fd_by_id, get_info = 2, 12, 14, 15
    libc = ctypes.CDLL(None, use_errno=True)

    def bpf(command, attributes):
        buffer = ctypes.create_string_buffer(attributes, 128)
        return libc.syscall(321, command, buffer, 128), buffer

    found, map_id = False, 0
    while True:
        result, buffer = bpf(get_next_id, struct.pack("II", map_id, 0))
        if result < 0:
            break
        map_id = struct.unpack_from("I", buffer, 4)[0]
        fd, _ = bpf(get_fd_by_id, struct.pack("I", map_id))
        info = ctypes.create_string_buffer(256)
        bpf(get_info, struct.pack("IIQ", fd, 256, ctypes.addressof(info)))
        _, _, _, value_size, max_entries, _, name = struct.unpack_from("6I16s", info)
        if name.rstrip(b"\0") != b"SCRATCH":
            continue
        found = True
        value = ctypes.create_string_buffer(value_size)
        for i in range(max_entries):
            key = ctypes.c_uint64(0xFFFFFFFF << 32 | i)
            addresses = ctypes.addressof(key), ctypes.addressof(value)
            result, _ = bpf(update_elem, struct.pack("IIQQQ", fd, 0, *addresses, 0))
            if result < 0:
                sys.exit(f"entry {i}: {os.strerror(ctypes.get_errno())}")
    if not found:
        sys.exit("the map was not found")


def exchange(first, second):
    """Swap two files or directories in one step."""
    at_fdcwd, rename_exchange = -100, 2
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.renameat2(at_fdcwd, first.encode(), at_fdcwd, second.encode(), rename_exchange) < 0:
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error))


def mount(directory):
    """Mount with the older system call, which mount(8) may not use any more."""
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.mount(b"tmpfs", directory.encode(), b"tmpfs", 0, None) < 0:
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error))


def unnamed(directory, target):
    """Give a name to a file that was created without one."""
    fd = os.open(directory, os.O_TMPFILE | os.O_WRONLY)
    os.write(fd, b"key\n")
    at_fdcwd, at_symlink_follow = -100, 0x400
    libc = ctypes.CDLL(None, use_errno=True)
    source = f"/proc/self/fd/{fd}".encode()
    if libc.linkat(at_fdcwd, source, at_fdcwd, target.encode(), at_symlink_follow) < 0:
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error))


try:
    globals()[sys.argv[1]](*sys.argv[2:])
except PermissionError:
    sys.exit(1)
