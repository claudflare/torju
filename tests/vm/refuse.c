/* Makes the kernel seem to refuse some eBPF calls of the agent, when it is preloaded:
 *   REFUSE_PROGRAM  to load the programs whose name starts with this
 *   REFUSE_MAP      to change the map with this name, for as long as the file REFUSE_WHILE exists
 * and makes the disk slow:
 *   SLOW_FSYNC      how many microseconds each fsync takes longer
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

enum { MAP_CREATE = 0, MAP_UPDATE = 2, PROG_LOAD = 5 };
/* Where the names are in the attributes. The kernel keeps 15 characters. */
enum { MAP_NAME = 28, PROG_NAME = 48, NAME_LEN = 15 };

static int refused_map = -1;

int fsync(int fd) {
    const char *slow = getenv("SLOW_FSYNC");
    if (slow) usleep(atoi(slow));
    return syscall(SYS_fsync, fd);
}

long syscall(long number, ...) {
    static long (*real)(long, ...);
    long a[6];
    va_list list;
    va_start(list, number);
    for (int i = 0; i < 6; i++) a[i] = va_arg(list, long);
    va_end(list);
    if (!real) real = dlsym(RTLD_NEXT, "syscall");
    if (number != SYS_bpf) return real(number, a[0], a[1], a[2], a[3], a[4], a[5]);

    const char *attributes = (const char *)a[1];
    const char *program = getenv("REFUSE_PROGRAM"), *map = getenv("REFUSE_MAP"), *file = getenv("REFUSE_WHILE");
    int is_refused = a[0] == PROG_LOAD && program && !strncmp(attributes + PROG_NAME, program, strlen(program));
    if (a[0] == MAP_UPDATE && refused_map >= 0 && *(const int *)attributes == refused_map)
        is_refused = file && access(file, F_OK) == 0;
    if (is_refused) {
        errno = ENOMEM;
        return -1;
    }
    int is_wanted = a[0] == MAP_CREATE && map && !strncmp(attributes + MAP_NAME, map, NAME_LEN);
    long result = real(number, a[0], a[1], a[2]);
    if (is_wanted && result >= 0) refused_map = result;
    return result;
}
