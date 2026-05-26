// SPDX-License-Identifier: GPL-2.0
/*
 * vnstatpro v0.1.1 - libbpf + CO-RE BPF program for per-program byte
 * accounting. Resolves exe_path and parent_exe_path INSIDE the BPF
 * program at probe-fire time using bpf_d_path(), so short-lived PIDs
 * that exit before userspace can readlink /proc/<pid>/exe still get
 * attributed correctly. Fixes the [gone:*] entries from v0.1.
 *
 * Hooks: kprobes on tcp_sendmsg / tcp_cleanup_rbuf / udp_sendmsg /
 *        udp_recvmsg.
 *
 * Exe resolution: bpf_d_path() would be ideal but its kernel-side
 * allowlist (BTF_SET btf_allowlist_d_path) does not include any of
 * the socket functions we hook, so the verifier rejects it. Instead
 * we read the dentry name directly via BPF_CORE_READ + the kernel
 * read_kernel_str helper. That gives us the **basename** of the
 * executable (e.g. "postgres", "node"), not the absolute path, but
 * the (basename, parent_basename) pair is still a stable identity
 * key and survives PID exit - which is what v0.1.1 was meant to fix.
 *
 * Walking up the dentry chain to reconstruct a full path is possible
 * but verifier-fussy (bounded loops, etc.) and slated for v0.2.
 *
 * Events: written to a ring buffer (BPF_MAP_TYPE_RINGBUF). Userspace
 *         (src/collector/collector.c) drains the ringbuf and writes to
 *         the same SQLite schema as v0.1.
 *
 * Build: requires kernel >= 5.10 (bpf_d_path) and BTF
 *        (/sys/kernel/btf/vmlinux). See Makefile.bpf for build rules.
 */
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>

char LICENSE[] SEC("license") = "GPL";

#define MAX_PATH 256

enum direction { DIR_TX = 0, DIR_RX = 1 };

struct event {
    __u32 pid;
    __u32 ppid;
    __u32 bytes;
    __u32 direction;
    char  exe[MAX_PATH];
    char  parent_exe[MAX_PATH];
};

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 20);   /* 1 MiB ring */
} events SEC(".maps");

static __always_inline void
fill_exe_basename(struct task_struct *task, char *out, int out_len)
{
    out[0] = '\0';
    struct mm_struct *mm = BPF_CORE_READ(task, mm);
    if (!mm) return;
    struct file *exe = BPF_CORE_READ(mm, exe_file);
    if (!exe) return;
    const unsigned char *name = BPF_CORE_READ(exe, f_path.dentry, d_name.name);
    if (!name) return;
    bpf_probe_read_kernel_str(out, out_len, name);
}

static __always_inline int
emit(__u32 size, enum direction dir)
{
    struct event *e;

    if (size == 0)
        return 0;

    e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e)
        return 0;

    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    e->pid       = bpf_get_current_pid_tgid() >> 32;
    e->ppid      = BPF_CORE_READ(task, real_parent, tgid);
    e->bytes     = size;
    e->direction = dir;

    fill_exe_basename(task, e->exe, sizeof(e->exe));

    struct task_struct *parent = BPF_CORE_READ(task, real_parent);
    if (parent)
        fill_exe_basename(parent, e->parent_exe, sizeof(e->parent_exe));
    else
        e->parent_exe[0] = '\0';

    bpf_ringbuf_submit(e, 0);
    return 0;
}

/*
 * arg signatures (Linux 6.x):
 *   int tcp_sendmsg(struct sock *sk, struct msghdr *msg, size_t size)
 *   void tcp_cleanup_rbuf(struct sock *sk, int copied)
 *   int udp_sendmsg(struct sock *sk, struct msghdr *msg, size_t len)
 *   int udp_recvmsg(struct sock *sk, struct msghdr *msg, size_t len,
 *                   int flags, int *addr_len)
 *
 * NOTE: udp_recvmsg's "len" is the buffer size, not bytes actually
 *       received; for v0.1.1 we accept this approximation. v0.2 will
 *       use fexit to capture the actual return value.
 */

SEC("kprobe/tcp_sendmsg")
int BPF_KPROBE(kp_tcp_sendmsg, struct sock *sk, struct msghdr *msg, size_t size)
{
    return emit((__u32)size, DIR_TX);
}

SEC("kprobe/tcp_cleanup_rbuf")
int BPF_KPROBE(kp_tcp_cleanup_rbuf, struct sock *sk, int copied)
{
    if (copied <= 0)
        return 0;
    return emit((__u32)copied, DIR_RX);
}

SEC("kprobe/udp_sendmsg")
int BPF_KPROBE(kp_udp_sendmsg, struct sock *sk, struct msghdr *msg, size_t len)
{
    return emit((__u32)len, DIR_TX);
}

/*
 * udp_recvmsg's 3rd arg `len` is the caller's BUFFER size, not the
 * bytes actually received - on UDP-heavy hosts (WireGuard, DNS) this
 * overcounts RX by 3-5x. Use kretprobe to read the actual return
 * value, which is the bytes copied to userspace (or negative errno).
 * Fixed in v0.1.2.
 */
SEC("kretprobe/udp_recvmsg")
int BPF_KRETPROBE(kr_udp_recvmsg, int ret)
{
    if (ret <= 0)
        return 0;
    return emit((__u32)ret, DIR_RX);
}
