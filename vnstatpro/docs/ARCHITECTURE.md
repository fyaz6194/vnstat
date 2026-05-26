# vnstatpro architecture

## Data path

```
                         Linux kernel network stack
                                    │
                ┌───────────────────┴───────────────────┐
                ▼                                        ▼
   eBPF attribution hooks                    /sys/class/net/<if>/statistics
   (fentry/fexit)                            rx_bytes, tx_bytes
   tcp_v4_connect, tcp_v6_connect,                       │
   udp_sendmsg, udp_recvmsg,                             │
   raw_sendmsg, rawv6_sendmsg,                           │
   fexit/inet_csk_accept                                 │
       │  stamp sk_storage<sock> =                       │
       │  { exe, parent_exe }                            │
       ▼                                                 │
   eBPF accounting hooks                                 │
   cgroup_skb/egress, cgroup_skb/ingress                 │
       │  per packet: look up sk_storage,                │
       │  emit { bytes=skb->len, ifindex, exe }          │
       ▼                                                 ▼
   ┌─────────────────────────────────────────────────────────────┐
   │ collector (userspace)                                        │
   │  - ringbuf drain → aggregate by (exe, parent_exe, iface)     │
   │  - /sys poller   → per-iface counter deltas                  │
   │  - every flush: write rows + compute [kernel] residual       │
   └─────────────────────────────────────────────────────────────┘
                                    │
                                    ▼
                         SQLite (vnStat-style schema)
```

## Why two hook families

`bpf_sk_storage_get()` is only permitted in tracing programs, so the
**attribution** hooks are `fentry`/`fexit` (not kprobes). They stamp
each `struct sock *` with the owning process's executable basename and
its parent's, read via
`BPF_CORE_READ(task, mm, exe_file, f_path.dentry, d_name.name)`.

The **accounting** hooks are `cgroup_skb/{egress,ingress}` attached to
the root cgroup v2. They see every packet with `skb->len` (wire bytes:
IP + TCP/UDP headers, retransmits, pure ACKs) and `skb->ifindex`, look
up the sk_storage stamp, and emit a ringbuf event.

## The three row types

For each interface, in each time slot:

- **user-program rows** — `(exe, parent_exe, iface)` keyed, counted
  natively per packet. No subtraction.
- **`[iface-total]`** — the interface's kernel counter delta, read from
  `/sys/class/net`. Identical source to vnStat, so it matches vnStat.
- **`[kernel]`** — the signed residual `[iface-total] − Σ(programs)`.
  Captures bytes with no owning user socket (kernel-context traffic).
  May be negative when `cgroup_skb` double-counts (e.g. loopback seen on
  both egress and ingress). This guarantees closure.

## Schema

A `program` table + an `interface` table + six resolution tables
(`program_fiveminute`, `program_hour`, `program_day`, `program_month`,
`program_year`, `program_top`), each keyed
`UNIQUE(program, interface, date)`. One delta fans out into all six via
`INSERT OR IGNORE` + `UPDATE`, with `'localtime'` date modifiers so slot
labels line up with vnStat.

## Cadence

`--poll N` decouples `/sys` polling from `--flush N` DB writes. Polling
at vnStat's granularity (20 s) while flushing less often (60 s) lets
vnstatpro track the kernel counter closely without thrashing the DB.

## Known boundaries

- **Kernel-context traffic is not attributable to a program.** WireGuard
  encrypts/sends in softirq with no user socket; the bytes land in
  `[kernel]`, not in a program row. `[iface-total]` still counts them.
- **Wire vs payload.** The collector counts wire bytes (post-cgroup_skb,
  which is above L2). The Ethernet header (14 bytes/packet) is below the
  hook point, so the theoretical ceiling vs a raw NIC counter is ~0.97×
  before the `/sys` `[iface-total]` poller closes the gap exactly.
- **Pre-existing sockets** opened before the collector starts are not in
  sk_storage until they reconnect; their traffic shows under `[kernel]`
  in the interim.
