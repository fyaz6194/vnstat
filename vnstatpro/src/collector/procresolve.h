#ifndef VNSTATPRO_PROCRESOLVE_H
#define VNSTATPRO_PROCRESOLVE_H

#include <sys/types.h>

/*
 * Resolves a Linux PID to (exe_path, parent_exe_path) by reading
 *   /proc/<pid>/exe         (symlink target)
 *   /proc/<pid>/status      (PPid: line)
 *   /proc/<ppid>/exe        (symlink target)
 *
 * Returns 1 on success, 0 if the PID has already exited or /proc is
 * unreadable. Writes up to exe_len/parent_len bytes including NUL.
 *
 * Both buffers are zeroed on failure; parent_exe is set to "" when
 * the PID has no parent (init) or the parent has already exited.
 */
int procresolve(pid_t pid,
                char *exe, size_t exe_len,
                char *parent_exe, size_t parent_len);

#endif
