#include "procresolve.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>

static int read_exe(pid_t pid, char *buf, size_t len)
{
    char link[64];
    ssize_t n;

    if (len == 0) return 0;
    snprintf(link, sizeof(link), "/proc/%d/exe", (int)pid);
    n = readlink(link, buf, len - 1);
    if (n < 0) {
        buf[0] = '\0';
        return 0;
    }
    buf[n] = '\0';
    return 1;
}

static pid_t read_ppid(pid_t pid)
{
    char path[64];
    FILE *fp;
    char line[256];
    pid_t ppid = 0;

    snprintf(path, sizeof(path), "/proc/%d/status", (int)pid);
    fp = fopen(path, "r");
    if (!fp) return 0;
    while (fgets(line, sizeof(line), fp)) {
        if (strncmp(line, "PPid:", 5) == 0) {
            ppid = (pid_t)strtol(line + 5, NULL, 10);
            break;
        }
    }
    fclose(fp);
    return ppid;
}

int procresolve(pid_t pid,
                char *exe, size_t exe_len,
                char *parent_exe, size_t parent_len)
{
    pid_t ppid;

    if (exe_len) exe[0] = '\0';
    if (parent_len) parent_exe[0] = '\0';

    if (!read_exe(pid, exe, exe_len)) {
        return 0;
    }

    ppid = read_ppid(pid);
    if (ppid > 0 && parent_len) {
        read_exe(ppid, parent_exe, parent_len);
    }

    return 1;
}
