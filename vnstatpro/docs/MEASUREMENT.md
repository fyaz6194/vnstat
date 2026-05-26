# Measurement accuracy

vnstatpro is designed so its per-interface totals match the kernel's own
byte counters — the same source vnStat and `ifconfig` read. This document
describes how to interpret the numbers and what to expect.

## Two numbers per interface

1. **`[iface-total]`** — read directly from
   `/sys/class/net/<if>/statistics/{rx,tx}_bytes`. This is the ground
   truth and matches vnStat byte-for-byte over the same window.
2. **Sum of user-program rows** — the bytes eBPF could attribute to a
   specific process. This is typically a few percent below `[iface-total]`
   because of kernel-context traffic (see below); the gap is recorded
   explicitly as the `[kernel]` row.

## Expected parity bands

Comparing vnstatpro `[iface-total]` against the kernel counter over a
**single aligned window** (start counter → end counter):

| Condition | Ratio (vnstatpro / kernel) |
|---|---|
| Steady traffic, aligned window | ~1.00 (within measurement noise) |
| Hourly buckets with a ±2 min sampling offset | individual hours can swing; **multi-hour sums converge to ~1.00** |
| WireGuard / kernel-tunnel heavy window | user-program sum drops (kernel-context), but `[iface-total]` still ~1.00 |

The single most important rule: **judge parity over multi-hour sums, not
individual hours.** A sampling offset between two tools makes one hour
read high and the adjacent hour low; they cancel.

## Wire vs payload

vnstatpro counts **wire bytes** (IP + TCP/UDP headers, retransmits, pure
ACKs) because the `cgroup_skb` hook fires after the headers are attached.
A payload-only counter (application bytes) runs roughly **0.6–0.7×** of
wire bytes for typical TCP traffic; the difference is header and ACK
overhead. vnstatpro reports wire bytes specifically so it lines up with
what vnStat and the NIC counter report.

## The closure invariant

Per interface, per slot:

```
[iface-total] = sum(user programs) + [kernel]
```

This holds exactly because `[kernel]` is computed as the signed residual.
It means:

- No traffic is ever double-counted or lost in the per-interface view.
- The `[kernel]` magnitude is a direct readout of how much traffic on an
  interface had no owning user socket (kernel tunnels, ARP, NDP, etc.).

## Loopback

vnStat ignores the loopback interface by design. vnstatpro tracks `lo`,
so local inter-process traffic (databases, resolvers, microservices
talking to each other on one host) is visible and attributed — traffic
vnStat reports as zero.

## Interpreting a comparison report

When comparing against vnStat:

- **Per-interface, multi-hour:** expect ~1.00. Deviations beyond ±5% on a
  completed multi-hour window warrant investigation.
- **A single in-progress hour** will read high for whichever tool sampled
  later. Wait for the hour to complete.
- **A ratio near 0 with a huge denominator** is a stale-baseline artifact
  in the comparison harness, not a collector error — re-base the snapshot
  and discard that row.
