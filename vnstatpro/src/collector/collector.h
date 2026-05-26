#ifndef VNSTATPRO_COLLECTOR_H
#define VNSTATPRO_COLLECTOR_H

#include <sqlite3.h>
#include <time.h>

/*
 * Run the libbpf+CO-RE collector. Loads the embedded BPF skeleton,
 * attaches the four kprobes, drains the ring buffer, accumulates per
 * (exe, parent_exe) deltas in memory, and flushes to the SQLite
 * database every `flush_seconds` seconds.
 *
 * Returns when SIGINT/SIGTERM is received or `run_seconds` elapse.
 * Set `run_seconds = 0` to run until signal.
 *
 * Requires root or CAP_BPF + CAP_PERFMON. Kernel >= 5.10 (bpf_d_path).
 */
int collector_run(sqlite3 *db, int flush_seconds, int run_seconds);

/*
 * v0.2 collector: cgroup_skb + sk_storage. Records WIRE bytes
 * (IP + TCP/UDP headers, retransmits, pure ACKs) at the cost of
 * (a) missing kernel-context traffic (WireGuard etc) and (b) missing
 * pre-existing sockets at startup until they close+reconnect.
 *
 * v0.3.3: poll_seconds decouples /sys polling cadence from DB flush
 * cadence. Set poll_seconds < flush_seconds to mirror vnstat's polling
 * granularity (20s) while keeping DB writes at a longer interval (60s).
 * iface counter deltas are accumulated in-memory between flushes.
 *
 * Hard upper bound on parity with vnstat: ~0.97x (Ethernet header
 * is below cgroup_skb's hook point).
 */
int collector_v2_run(sqlite3 *db, int flush_seconds, int poll_seconds,
                     int run_seconds);

#endif
