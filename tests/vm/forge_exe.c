/*
 * Makes /proc/PID/exe show another program, and then starts that program.
 *
 * Usage: forge_exe PROGRAM
 *
 * A process may do this in a user namespace of its own, once nothing of its real program is
 * mapped any more. Ends with 124 if it did not work, and with 126 if the program was denied.
 */
#define _GNU_SOURCE
#include <fcntl.h>
#include <linux/prctl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <unistd.h>

static int failed(const char *step) {
    perror(step);
    return 124;
}

/* Puts anonymous memory with the same content in the place of the program. */
static int replace_own_mappings(const char *own) {
    static char maps[65536];
    int fd = open("/proc/self/maps", O_RDONLY);
    size_t length = 0;
    ssize_t count;
    while ((count = read(fd, maps + length, sizeof(maps) - 1 - length)) > 0)
        length += count;
    close(fd);
    for (char *line = strtok(maps, "\n"); line; line = strtok(NULL, "\n")) {
        unsigned long start, end;
        char flags[5], path[4096] = "";
        if (sscanf(line, "%lx-%lx %4s %*s %*s %*s %4095s", &start, &end, flags, path) < 3 ||
            strcmp(path, own))
            continue;
        size_t size = end - start;
        int protection = (flags[0] == 'r' ? PROT_READ : 0) | (flags[1] == 'w' ? PROT_WRITE : 0) |
                         (flags[2] == 'x' ? PROT_EXEC : 0);
        void *copy = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (copy == MAP_FAILED)
            return failed("mmap");
        memcpy(copy, (void *)start, size);
        if (mprotect(copy, size, protection) ||
            mremap(copy, size, size, MREMAP_MAYMOVE | MREMAP_FIXED, (void *)start) == MAP_FAILED)
            return failed("replacing a mapping");
    }
    return 0;
}

int main(int argc, char **argv) {
    char own[4096] = "", now[4096] = "", wanted[4096], stat[4096] = "";
    if (argc != 2 || !realpath(argv[1], wanted) || readlink("/proc/self/exe", own, sizeof(own) - 1) < 0)
        return failed("arguments");
    if (replace_own_mappings(own))
        return 124;

    /* The addresses stay as they are. Their numbers are those of proc(5). */
    unsigned long long value[53] = {0};
    int fd = open("/proc/self/stat", O_RDONLY);
    if (read(fd, stat, sizeof(stat) - 1) <= 0)
        return failed("stat");
    close(fd);
    char *field = strtok(strrchr(stat, ')') + 1, " ");
    for (int number = 3; field && number < 53; number++, field = strtok(NULL, " "))
        value[number] = strtoull(field, NULL, 10);
    struct prctl_mm_map map = {
        .start_code = value[26], .end_code = value[27], .start_stack = value[28],
        .start_data = value[45], .end_data = value[46], .start_brk = value[47],
        .brk = (unsigned long)sbrk(0), .arg_start = value[48], .arg_end = value[49],
        .env_start = value[50], .env_end = value[51],
        .exe_fd = open(argv[1], O_RDONLY | O_CLOEXEC),
    };
    if (prctl(PR_SET_MM, PR_SET_MM_MAP, &map, sizeof(map), 0))
        return failed("PR_SET_MM_MAP");
    if (readlink("/proc/self/exe", now, sizeof(now) - 1) < 0 || strcmp(now, wanted))
        return failed("/proc/self/exe is still the real one");
    execl(argv[1], argv[1], (char *)NULL);
    perror(argv[1]);
    return 126;
}
