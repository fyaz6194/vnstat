// SPDX-License-Identifier: GPL-2.0
/*
 * vnstatpro v0.2 - wire-bytes accounting per program.
 *
 * Architecture (see .CLAUDE/vnstatpro_architect.md §6 follow-up):
 *
 *   1. Attribution: kprobes on tcp_v4_connect / tcp_v6_connect /
 *      kretprobe inet_csk_accept / udp_sendmsg / udp_recvmsg.
 *      Each writes (pid, exe basename, parent_exe basename) into
 *      sk_storage indexed by struct sock *. `current` is the user
 *      process at these points, so attribution is reliable.
 *
 *   2. Accounting: cgroup_skb/egress + cgroup_skb/ingress hooks
 *      attached to root cgroup v2. Each invocation sees skb->len
 *      (IP packet length, includes IP+TCP/UDP headers + retransmits
 *      + pure ACKs). Looks up the originating sock_info from
 *      sk_storage and emits a ringbuf event with WIRE bytes.
 *
 * Limitations vs vnstat:
 *   - skb->len excludes the Ethernet header (14 bytes/packet) - so
 *     ratio caps at ~0.97x for TCP-heavy traffic at 1500 MTU.
 *   - Kernel-context traffic (WireGuard, kTLS, kNFS, IPsec) has no
 *     associated user-space sock_info, so cgroup_skb sees the packet
 *     but the sk_storage lookup misses -> packet is uncounted.
 *   - Pre-existing sockets at vnstatprod start have no sk_storage
 *     entry until they close+reconnect. Acceptable for short-lived
 *     traffic; long-lived sessions (SSH, DB pool) show as [unknown]
 *     until reconnect.
 */
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>

char LICENSE[] SEC("license") = "GPL";

#define MAX_EXE 64

enum direction { DIR_TX = 0, DIR_RX = 1 };

struct sock_info {
    __u32 pid;
    __u32 ppid;
    char  exe[MAX_EXE];
    char  parent_exe[MAX_EXE];
};

/* sk_storage: per-socket map populated on connect/accept, read on
   every cgroup_skb event. NO_PREALLOC because most sockets never
   get an entry (kernel-internal traffic). */
struct {
    __uint(type, BPF_MAP_TYPE_SK_STORAGE);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, int);
    __type(value, struct sock_info);
} sock_info_map SEC(".maps");

/* Ringbuf for userspace event stream. */
struct event {
    __u32 bytes;
    __u32 direction;
    __u32 ifindex;
    char  exe[MAX_EXE];
    char  parent_exe[MAX_EXE];
};

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 22);   /* 4 MiB ring */
} events SEC(".maps");

/* ------------------------------------------------------------------ */
/* exe basename helpers - identical to v0.1.1                          */
/* ------------------------------------------------------------------ */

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

/* ------------------------------------------------------------------ */
/* Attribution: stamp a struct sock * with the current process info   */
/* ------------------------------------------------------------------ */

static __always_inline void
stamp_sock(struct sock *sk)
{
    if (!sk) return;
    struct sock_info *info = bpf_sk_storage_get(&sock_info_map, sk, NULL,
                                                BPF_SK_STORAGE_GET_F_CREATE);
    if (!info) return;

    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    info->pid  = bpf_get_current_pid_tgid() >> 32;
    info->ppid = BPF_CORE_READ(task, real_parent, tgid);

    fill_exe_basename(task, info->exe, sizeof(info->exe));

    struct task_struct *parent = BPF_CORE_READ(task, real_parent);
    if (parent)
        fill_exe_basename(parent, info->parent_exe, sizeof(info->parent_exe));
    else
        info->parent_exe[0] = '\0';
}

/*
 * Attribution hooks must be fentry/fexit, NOT kprobe - kernel's
 * allowlist for bpf_sk_storage_get rejects BPF_PROG_TYPE_KPROBE.
 * Tested on aarch64 6.17: fentry is supported and works fine here
 * (no bpf_d_path involved in this file, so the allowlist that blocked
 * v0.1.1 doesn't apply).
 */

SEC("fentry/tcp_v4_connect")
int BPF_PROG(fe_tcp_v4_connect, struct sock *sk)
{
    stamp_sock(sk);
    return 0;
}

SEC("fentry/tcp_v6_connect")
int BPF_PROG(fe_tcp_v6_connect, struct sock *sk)
{
    stamp_sock(sk);
    return 0;
}

/* inet_csk_accept signature: kernel 6.10+ takes (struct sock *,
   struct proto_accept_arg *) and returns struct sock *. fexit's
   BPF_PROG layout: input args first, return value last. */
SEC("fexit/inet_csk_accept")
int BPF_PROG(fx_inet_csk_accept, struct sock *sk, void *arg, struct sock *newsk)
{
    stamp_sock(newsk);
    return 0;
}

SEC("fentry/udp_sendmsg")
int BPF_PROG(fe_udp_sendmsg, struct sock *sk)
{
    stamp_sock(sk);
    return 0;
}

SEC("fentry/udp_recvmsg")
int BPF_PROG(fe_udp_recvmsg, struct sock *sk)
{
    stamp_sock(sk);
    return 0;
}

SEC("fentry/tcp_sendmsg")
int BPF_PROG(fe_tcp_sendmsg, struct sock *sk)
{
    stamp_sock(sk);
    return 0;
}

/*
 * Raw sockets (used by `ping`, traceroute, etc.) - v0.3.1.
 * Without these hooks, ICMP and other raw-socket traffic flows through
 * cgroup_skb but bpf_sk_storage_get returns NULL -> unattributed.
 */
SEC("fentry/raw_sendmsg")
int BPF_PROG(fe_raw_sendmsg, struct sock *sk)
{
    stamp_sock(sk);
    return 0;
}

SEC("fentry/rawv6_sendmsg")
int BPF_PROG(fe_rawv6_sendmsg, struct sock *sk)
{
    stamp_sock(sk);
    return 0;
}

SEC("fentry/raw_recvmsg")
int BPF_PROG(fe_raw_recvmsg, struct sock *sk)
{
    stamp_sock(sk);
    return 0;
}

SEC("fentry/rawv6_recvmsg")
int BPF_PROG(fe_rawv6_recvmsg, struct sock *sk)
{
    stamp_sock(sk);
    return 0;
}

/* ------------------------------------------------------------------ */
/* Accounting: cgroup_skb hooks see EVERY packet for sockets owned    */
/* by processes in the cgroup. Includes IP+TCP/UDP headers,           */
/* retransmits, pure ACKs.                                            */
/* ------------------------------------------------------------------ */

static __always_inline int
account(struct __sk_buff *skb, enum direction dir)
{
    /* Only emit events we can attribute to a user socket. Unattributed
       packets are accounted for by the userspace iface-totals poller,
       which writes a synthetic [kernel] row equal to
       [iface-total] - sum(user_programs). This guarantees closure
       even for packets cgroup_skb never sees (WG softirq, kernel
       threads, NDP/ARP from kernel paths). */
    struct bpf_sock *sk = skb->sk;
    if (!sk) return 1;

    struct sock_info *info = bpf_sk_storage_get(&sock_info_map,
                                                sk, NULL, 0);
    if (!info) return 1;

    struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e) return 1;

    e->bytes     = skb->len;
    e->direction = dir;
    e->ifindex   = skb->ifindex;
    __builtin_memcpy(e->exe, info->exe, MAX_EXE);
    __builtin_memcpy(e->parent_exe, info->parent_exe, MAX_EXE);

    bpf_ringbuf_submit(e, 0);
    return 1;
}

SEC("cgroup_skb/egress")
int cgskb_egress(struct __sk_buff *skb)
{
    return account(skb, DIR_TX);
}

SEC("cgroup_skb/ingress")
int cgskb_ingress(struct __sk_buff *skb)
{
    return account(skb, DIR_RX);
}
