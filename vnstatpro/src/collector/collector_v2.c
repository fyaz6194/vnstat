/*
 * vnstatpro v0.2 collector - wire-bytes accounting via cgroup_skb +
 * sk_storage. See src/collector/bpf/sock_bytes_v2.bpf.c for the BPF
 * side of the design.
 *
 * Differences from v0.1.2 collector.c:
 *   - Loads sock_bytes_v2.skel.h (different ringbuf event layout: no
 *     pid/ppid, just exe basenames + bytes + direction).
 *   - Attaches cgroup_skb/egress + cgroup_skb/ingress to root cgroup
 *     v2 via bpf_program__attach_cgroup.
 *   - Attribution kprobes (tcp_v4_connect, inet_csk_accept etc.)
 *     auto-attach from their SEC() pragmas, same as v0.1.2.
 *   - Aggregation hash + flush logic is identical to v0.1.2.
 */

#include "collector.h"
#include "../db/dbsql_prog.h"
#include "sock_bytes_v2.skel.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <signal.h>
#include <time.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <dirent.h>
#include <net/if.h>
#include <bpf/libbpf.h>

#define MAX_EXE 64
#define MAX_IFNAME 32
#define HASH_BUCKETS 4096
#define CGROUP_ROOT "/sys/fs/cgroup"

enum direction { DIR_TX = 0, DIR_RX = 1 };

/* Mirror of struct event in sock_bytes_v2.bpf.c. */
struct event_msg {
    uint32_t bytes;
    uint32_t direction;
    uint32_t ifindex;
    char     exe[MAX_EXE];
    char     parent_exe[MAX_EXE];
};

struct agg_entry {
    char exe[MAX_EXE];
    char parent_exe[MAX_EXE];
    char iface[MAX_IFNAME];
    uint64_t rx, tx;
    struct agg_entry *next;
};

struct aggregator {
    struct agg_entry *buckets[HASH_BUCKETS];
    int count;
};

static volatile sig_atomic_t g_stop;

static void on_signal(int sig) { (void)sig; g_stop = 1; }

static uint32_t hash_key(const char *a, const char *b, const char *c)
{
    uint32_t h = 2166136261u;
    for (; *a; a++) { h ^= (uint8_t)*a; h *= 16777619u; }
    h ^= 0x5a;
    for (; *b; b++) { h ^= (uint8_t)*b; h *= 16777619u; }
    h ^= 0xa5;
    for (; *c; c++) { h ^= (uint8_t)*c; h *= 16777619u; }
    return h % HASH_BUCKETS;
}

static struct agg_entry *
agg_find_or_add(struct aggregator *agg, const char *exe,
                const char *parent_exe, const char *iface)
{
    uint32_t idx = hash_key(exe, parent_exe, iface);
    struct agg_entry *e;
    for (e = agg->buckets[idx]; e; e = e->next) {
        if (!strcmp(e->exe, exe) && !strcmp(e->parent_exe, parent_exe) &&
            !strcmp(e->iface, iface))
            return e;
    }
    e = calloc(1, sizeof(*e));
    if (!e) return NULL;
    strncpy(e->exe, exe, MAX_EXE - 1);
    strncpy(e->parent_exe, parent_exe, MAX_EXE - 1);
    strncpy(e->iface, iface, MAX_IFNAME - 1);
    e->next = agg->buckets[idx];
    agg->buckets[idx] = e;
    agg->count++;
    return e;
}

static void agg_clear(struct aggregator *agg)
{
    for (int i = 0; i < HASH_BUCKETS; i++) {
        struct agg_entry *e = agg->buckets[i];
        while (e) { struct agg_entry *n = e->next; free(e); e = n; }
        agg->buckets[i] = NULL;
    }
    agg->count = 0;
}

/* Per-iface tally of user-attributed bytes for the just-flushed window.
   Used by poll_iface_totals to compute [kernel] = [iface-total] - sum. */
#define MAX_FLUSH_IFACES 32
struct iface_user_sum {
    char name[MAX_IFNAME];
    uint64_t bytes;
};
static struct iface_user_sum g_iface_user_sum[MAX_FLUSH_IFACES];
static int g_n_iface_user_sum = 0;

static void iface_user_sum_reset(void) { g_n_iface_user_sum = 0; }
static void iface_user_sum_add(const char *iface, uint64_t bytes)
{
    for (int i = 0; i < g_n_iface_user_sum; i++) {
        if (!strcmp(g_iface_user_sum[i].name, iface)) {
            g_iface_user_sum[i].bytes += bytes;
            return;
        }
    }
    if (g_n_iface_user_sum >= MAX_FLUSH_IFACES) return;
    strncpy(g_iface_user_sum[g_n_iface_user_sum].name, iface, MAX_IFNAME - 1);
    g_iface_user_sum[g_n_iface_user_sum].bytes = bytes;
    g_n_iface_user_sum++;
}
static uint64_t iface_user_sum_get(const char *iface)
{
    for (int i = 0; i < g_n_iface_user_sum; i++) {
        if (!strcmp(g_iface_user_sum[i].name, iface))
            return g_iface_user_sum[i].bytes;
    }
    return 0;
}

static int agg_flush(struct aggregator *agg, sqlite3 *db, time_t ts)
{
    int flushed = 0;
    int64_t prog_id, iface_id;
    iface_user_sum_reset();
    for (int i = 0; i < HASH_BUCKETS; i++) {
        for (struct agg_entry *e = agg->buckets[i]; e; e = e->next) {
            if (!e->rx && !e->tx) continue;
            iface_user_sum_add(e->iface, e->rx + e->tx);
            if (!dbprog_upsert_program(db, e->exe, e->parent_exe, &prog_id))
                continue;
            if (!dbprog_upsert_interface(db, e->iface, &iface_id))
                continue;
            if (!dbprog_addtraffic(db, prog_id, iface_id, e->rx, e->tx, ts))
                continue;
            flushed++;
        }
    }
    return flushed;
}

static int libbpf_silence(enum libbpf_print_level level, const char *fmt, va_list args)
{
    if (level == LIBBPF_DEBUG) return 0;
    return vfprintf(stderr, fmt, args);
}

/* ------------------------------------------------------------------ */
/* /sys/class/net interface-totals poller (v0.3.1)                    */
/*                                                                    */
/* On each flush, reads rx_bytes/tx_bytes for every interface,        */
/* computes the delta vs the previous snapshot, and writes it as a    */
/* row keyed by exe_path="[iface-total]". This gives vnstatpro the    */
/* full per-NIC view that matches vnstat byte-for-byte (including     */
/* kernel-context traffic that the BPF hooks miss).                   */
/* ------------------------------------------------------------------ */

#define MAX_IFACES 32

struct iface_baseline {
    char name[MAX_IFNAME];
    uint64_t rx, tx;
    int initialized;
};

static struct iface_baseline g_iface_base[MAX_IFACES];
static int g_n_iface_base = 0;

static uint64_t read_uint_file(const char *path)
{
    FILE *fp = fopen(path, "r");
    if (!fp) return 0;
    uint64_t v = 0;
    if (fscanf(fp, "%lu", &v) != 1) v = 0;
    fclose(fp);
    return v;
}

static struct iface_baseline *get_iface_baseline(const char *name)
{
    for (int i = 0; i < g_n_iface_base; i++) {
        if (!strcmp(g_iface_base[i].name, name))
            return &g_iface_base[i];
    }
    if (g_n_iface_base >= MAX_IFACES) return NULL;
    struct iface_baseline *b = &g_iface_base[g_n_iface_base++];
    strncpy(b->name, name, MAX_IFNAME - 1);
    b->rx = b->tx = 0;
    b->initialized = 0;
    return b;
}

/* Per-iface accumulator for /sys deltas between DB flushes.
   Each poll() call adds the new delta into this buffer; flush() writes
   the accumulated total as one [iface-total] row and resets. */
struct iface_accum {
    char name[MAX_IFNAME];
    uint64_t rx_acc, tx_acc;
    int used;
};
#define MAX_ACCUM_IFACES 32
static struct iface_accum g_iface_accum[MAX_ACCUM_IFACES];
static int g_n_iface_accum = 0;

static struct iface_accum *get_iface_accum(const char *name)
{
    for (int i = 0; i < g_n_iface_accum; i++) {
        if (!strcmp(g_iface_accum[i].name, name))
            return &g_iface_accum[i];
    }
    if (g_n_iface_accum >= MAX_ACCUM_IFACES) return NULL;
    struct iface_accum *a = &g_iface_accum[g_n_iface_accum++];
    strncpy(a->name, name, MAX_IFNAME - 1);
    a->rx_acc = a->tx_acc = 0;
    a->used = 0;
    return a;
}

/* Poll /sys for every interface and accumulate the delta-since-last-poll
   into g_iface_accum. Does NOT touch the DB. Called every poll_seconds. */
static void poll_iface_into_accum(void)
{
    DIR *d = opendir("/sys/class/net");
    if (!d) return;
    struct dirent *de;
    while ((de = readdir(d))) {
        if (de->d_name[0] == '.') continue;
        if (strlen(de->d_name) >= MAX_IFNAME) continue;

        char path[512];
        snprintf(path, sizeof(path),
                 "/sys/class/net/%s/statistics/rx_bytes", de->d_name);
        uint64_t cur_rx = read_uint_file(path);
        snprintf(path, sizeof(path),
                 "/sys/class/net/%s/statistics/tx_bytes", de->d_name);
        uint64_t cur_tx = read_uint_file(path);

        struct iface_baseline *b = get_iface_baseline(de->d_name);
        if (!b) continue;

        if (!b->initialized) {
            b->rx = cur_rx;
            b->tx = cur_tx;
            b->initialized = 1;
            continue;
        }

        uint64_t d_rx = (cur_rx >= b->rx) ? (cur_rx - b->rx) : 0;
        uint64_t d_tx = (cur_tx >= b->tx) ? (cur_tx - b->tx) : 0;
        b->rx = cur_rx;
        b->tx = cur_tx;

        if (d_rx == 0 && d_tx == 0) continue;
        struct iface_accum *acc = get_iface_accum(de->d_name);
        if (!acc) continue;
        acc->rx_acc += d_rx;
        acc->tx_acc += d_tx;
        acc->used = 1;
    }
    closedir(d);
}

/* Write the accumulated /sys deltas as [iface-total] rows for this slot,
   compute [kernel] = iface_total - user_sum (signed), and reset accum. */
static void flush_iface_accum_to_db(sqlite3 *db, time_t ts)
{
    int64_t iface_prog_id, kernel_prog_id, iface_id;
    if (!dbprog_upsert_program(db, "[iface-total]", "", &iface_prog_id))
        return;
    if (!dbprog_upsert_program(db, "[kernel]", "", &kernel_prog_id))
        return;

    for (int i = 0; i < g_n_iface_accum; i++) {
        struct iface_accum *acc = &g_iface_accum[i];
        if (!acc->used) continue;

        uint64_t d_rx = acc->rx_acc, d_tx = acc->tx_acc;
        uint64_t iface_total = d_rx + d_tx;

        if (!dbprog_upsert_interface(db, acc->name, &iface_id)) {
            acc->rx_acc = acc->tx_acc = 0; acc->used = 0;
            continue;
        }
        dbprog_addtraffic(db, iface_prog_id, iface_id, d_rx, d_tx, ts);

        /* [kernel] = iface_total - sum(user programs on this iface).
           Signed: negative when cgroup_skb overcounted. */
        uint64_t user_sum = iface_user_sum_get(acc->name);
        int64_t k = (int64_t)iface_total - (int64_t)user_sum;
        if (k != 0) {
            int64_t k_rx, k_tx;
            if (iface_total > 0) {
                k_rx = k * (int64_t)d_rx / (int64_t)iface_total;
                k_tx = k - k_rx;
            } else {
                k_rx = k / 2;
                k_tx = k - k_rx;
            }
            dbprog_addtraffic_signed(db, kernel_prog_id, iface_id,
                                     k_rx, k_tx, ts);
        }
        acc->rx_acc = acc->tx_acc = 0;
        acc->used = 0;
    }
}

struct ringbuf_ctx { struct aggregator *agg; };

static int on_event(void *ctx, void *data, size_t sz)
{
    struct ringbuf_ctx *rc = ctx;
    struct event_msg *e = data;
    char iface[MAX_IFNAME];
    const char *exe, *parent;

    if (sz < sizeof(*e)) return 0;

    /* BPF only emits events with a non-empty exe now; [kernel] is
       computed in the iface-totals poller as the closure remainder. */
    if (e->exe[0] == '\0') return 0;
    exe = e->exe;
    parent = e->parent_exe;

    /* ifindex -> name; fall back to "?" for ifindex 0 or lookup miss. */
    if (e->ifindex == 0 || !if_indextoname(e->ifindex, iface))
        strcpy(iface, "?");

    struct agg_entry *a = agg_find_or_add(rc->agg, exe, parent, iface);
    if (!a) return 0;

    if (e->direction == DIR_RX) a->rx += e->bytes;
    else                        a->tx += e->bytes;
    return 0;
}

int collector_v2_run(sqlite3 *db, int flush_seconds, int poll_seconds,
                     int run_seconds)
{
    struct sock_bytes_v2_bpf *skel = NULL;
    struct ring_buffer *rb = NULL;
    struct aggregator agg = { 0 };
    struct ringbuf_ctx rctx = { .agg = &agg };
    int cgroup_fd = -1;
    struct bpf_link *l_eg = NULL, *l_in = NULL;
    time_t start = time(NULL), last_flush = start, last_poll = start;
    int err = 0;

    if (poll_seconds <= 0) poll_seconds = flush_seconds;
    if (poll_seconds > flush_seconds) poll_seconds = flush_seconds;

    libbpf_set_print(libbpf_silence);

    cgroup_fd = open(CGROUP_ROOT, O_RDONLY);
    if (cgroup_fd < 0) {
        fprintf(stderr, "collector_v2: open(%s): %s\n", CGROUP_ROOT, strerror(errno));
        return 1;
    }

    skel = sock_bytes_v2_bpf__open_and_load();
    if (!skel) {
        fprintf(stderr, "collector_v2: skeleton load failed: %s\n", strerror(errno));
        close(cgroup_fd);
        return 1;
    }

    /* Auto-attach the kprobe/kretprobe attribution hooks from their
       SEC() declarations - same as v0.1.2. */
    err = sock_bytes_v2_bpf__attach(skel);
    if (err) {
        fprintf(stderr, "collector_v2: kprobe attach failed (%d)\n", err);
        goto out;
    }

    /* Manually attach the cgroup_skb programs to root cgroup v2. */
    l_eg = bpf_program__attach_cgroup(skel->progs.cgskb_egress, cgroup_fd);
    if (!l_eg || libbpf_get_error(l_eg)) {
        fprintf(stderr, "collector_v2: cgroup egress attach failed: %s\n",
                strerror(-libbpf_get_error(l_eg)));
        err = 1; goto out;
    }
    l_in = bpf_program__attach_cgroup(skel->progs.cgskb_ingress, cgroup_fd);
    if (!l_in || libbpf_get_error(l_in)) {
        fprintf(stderr, "collector_v2: cgroup ingress attach failed: %s\n",
                strerror(-libbpf_get_error(l_in)));
        err = 1; goto out;
    }

    rb = ring_buffer__new(bpf_map__fd(skel->maps.events), on_event, &rctx, NULL);
    if (!rb) {
        fprintf(stderr, "collector_v2: ringbuf alloc failed\n");
        err = 1; goto out;
    }

    signal(SIGINT, on_signal);
    signal(SIGTERM, on_signal);

    fprintf(stderr, "collector_v2: running (cgroup=%s, poll=%ds, flush=%ds%s)\n",
            CGROUP_ROOT, poll_seconds, flush_seconds,
            run_seconds ? "" : ", Ctrl-C to stop");

    /* prime the /sys baselines */
    poll_iface_into_accum();
    last_poll = time(NULL);

    while (!g_stop) {
        time_t now = time(NULL);
        if (run_seconds > 0 && (now - start) >= run_seconds) break;

        int n = ring_buffer__poll(rb, 1000);
        if (n < 0 && n != -EINTR) {
            fprintf(stderr, "collector_v2: poll error %d\n", n);
            break;
        }

        /* Poll /sys every poll_seconds, accumulate per-iface deltas. */
        if ((time(NULL) - last_poll) >= poll_seconds) {
            poll_iface_into_accum();
            last_poll = time(NULL);
        }

        /* Flush to DB every flush_seconds. */
        if ((time(NULL) - last_flush) >= flush_seconds) {
            time_t now_ts = time(NULL);
            /* Take one final poll so the slot's iface_total is complete
               up to the moment of flush, not stale by up to poll_seconds. */
            poll_iface_into_accum();
            int flushed = agg_flush(&agg, db, now_ts);
            flush_iface_accum_to_db(db, now_ts);
            fprintf(stderr,
                "collector_v2: flushed %d programs + %d ifaces\n",
                flushed, g_n_iface_accum);
            agg_clear(&agg);
            last_flush = now_ts;
            last_poll  = now_ts;
        }
    }

    poll_iface_into_accum();
    agg_flush(&agg, db, time(NULL));
    flush_iface_accum_to_db(db, time(NULL));
    agg_clear(&agg);

out:
    if (rb) ring_buffer__free(rb);
    if (l_eg) bpf_link__destroy(l_eg);
    if (l_in) bpf_link__destroy(l_in);
    if (skel) sock_bytes_v2_bpf__destroy(skel);
    if (cgroup_fd >= 0) close(cgroup_fd);
    return err;
}
