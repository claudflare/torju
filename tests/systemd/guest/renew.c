/* Loaded into systemd with LD_PRELOAD. The process then looks like one with which systemd is
 * about to start a command, and it never gets old: every 20 seconds, a new process takes its
 * place, and systemd is told that this is the main process now.
 *
 * Writes to the file $RENEW whether it can still start a program: 0, or 126 if not.
 *
 * With $CHAIN, it does something else: processes that only start the next one and end, so that
 * they are gone before anyone has read what they are. Once the file $CHAIN exists, the last ones
 * write the same to $CHAIN.1 and so on. $THREADS is the same with threads, next to many others
 * that do nothing. */
#include <pthread.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

static void notify(void) {
    struct sockaddr_un address = {.sun_family = AF_UNIX};
    const char *path = getenv("NOTIFY_SOCKET");
    char text[64];
    int fd = socket(AF_UNIX, SOCK_DGRAM, 0);
    if (!path || fd < 0)
        return;
    strncpy(address.sun_path, path, sizeof(address.sun_path) - 1);
    socklen_t length = offsetof(struct sockaddr_un, sun_path) + strlen(path);
    if (address.sun_path[0] == '@')
        address.sun_path[0] = 0;
    int size = snprintf(text, sizeof(text), "READY=1\nMAINPID=%d", getpid());
    sendto(fd, text, size, 0, (struct sockaddr *)&address, length);
    close(fd);
}

static void try_program(const char *result) {
    char *arguments[] = {"/usr/bin/id", NULL};
    char *none[] = {NULL};
    int status = 0;
    pid_t child = fork();
    if (child == 0) {
        freopen("/dev/null", "w", stdout);
        execve(arguments[0], arguments, none);
        _exit(126);
    }
    waitpid(child, &status, 0);
    char part[256];
    snprintf(part, sizeof(part), "%s.part", result);
    FILE *file = fopen(part, "w");
    if (file) {
        fprintf(file, "%d\n", WEXITSTATUS(status));
        fclose(file);
        rename(part, result);
    }
}

static void chain(const char *result) {
    char path[256];
    /* Otherwise PID 1 would be so busy with the ones that have ended that it does nothing else. */
    prctl(PR_SET_CHILD_SUBREAPER, 1);
    for (int i = 1; i <= 4; i++) {
        if (fork() != 0)
            continue;
        while (access(result, F_OK) != 0) {
            pid_t next = fork();
            if (next > 0)
                _exit(0);
            /* There can be too many that were not removed yet. */
            if (next < 0)
                usleep(1000);
        }
        snprintf(path, sizeof(path), "%s.%d", result, i);
        for (;;) {
            try_program(path);
            usleep(200000);
        }
    }
    for (;;)
        wait(NULL);
}

static pthread_attr_t small;

static void *idle(void *unused) {
    for (;;)
        pause();
    return unused;
}

static void *next_thread(void *result) {
    pthread_t thread;
    if (access(result, F_OK) != 0) {
        while (pthread_create(&thread, &small, next_thread, result) != 0)
            usleep(100);
        return NULL;
    }
    char path[256];
    snprintf(path, sizeof(path), "%s.1", (char *)result);
    for (;;) {
        try_program(path);
        usleep(200000);
    }
}

static void threads(char *result) {
    pthread_t thread;
    pthread_attr_init(&small);
    pthread_attr_setstacksize(&small, 65536);
    pthread_attr_setdetachstate(&small, PTHREAD_CREATE_DETACHED);
    for (int i = 0; i < 1000; i++)
        pthread_create(&thread, &small, idle, NULL);
    pthread_create(&thread, &small, next_thread, result);
    idle(NULL);
}

__attribute__((constructor)) static void renew(void) {
    const char *result = getenv("RENEW");
    if (getenv("CHAIN"))
        chain(getenv("CHAIN"));
    if (getenv("THREADS"))
        threads(getenv("THREADS"));
    if (!result)
        return;
    for (;;) {
        notify();
        for (int i = 0; i < 40; i++) {
            try_program(result);
            usleep(500000);
        }
        if (fork() != 0) {
            /* systemd must know the new process before this one ends. But as long as it runs, the
             * new one has another parent than PID 1, and could be recognised. */
            usleep(50000);
            _exit(0);
        }
        /* The parent has to end for PID 1 to be the parent, and it stays the main process until
         * this one says otherwise. */
        notify();
        while (getppid() != 1)
            usleep(20000);
    }
}
