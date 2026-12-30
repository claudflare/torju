/*
 * Shows how many instructions the verifier checks for each eBPF program that a process loads:
 * one line in the file COUNT_INSTRUCTIONS for each, with its name and that number.
 *
 * Usage: LD_PRELOAD=count_instructions.so COUNT_INSTRUCTIONS=FILE PROGRAM
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <linux/bpf.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>

/* BPF_LOG_STATS of the kernel: only the numbers, not each instruction. */
#define ONLY_NUMBERS 4

long syscall(long number, ...) {
    static long (*next)(long, ...);
    if (!next)
        next = dlsym(RTLD_NEXT, "syscall");
    long value[6];
    va_list arguments;
    va_start(arguments, number);
    for (int i = 0; i < 6; i++)
        value[i] = va_arg(arguments, long);
    va_end(arguments);

    const char *path = getenv("COUNT_INSTRUCTIONS");
    union bpf_attr *program = (void *)value[1];
    /* Those without a name only find out what the kernel can do. */
    if (number != SYS_bpf || value[0] != BPF_PROG_LOAD || !path || program->log_level ||
        !program->prog_name[0])
        return next(number, value[0], value[1], value[2], value[3], value[4], value[5]);

    static char log[1 << 16];
    log[0] = 0;
    program->log_level = ONLY_NUMBERS;
    program->log_buf = (unsigned long)log;
    program->log_size = sizeof(log);
    long result = next(number, value[0], value[1], value[2]);
    program->log_level = program->log_size = 0;
    program->log_buf = 0;
    const char *found = strstr(log, "processed ");
    if (result >= 0) {
        FILE *file = fopen(path, "a");
        fprintf(file, "%.16s %ld\n", program->prog_name, found ? atol(found + strlen("processed ")) : -1);
        fclose(file);
    }
    return result;
}
