/*
 * vnstatpro v0.1.1 collector - userspace half of the libbpf+CO-RE pipeline.
 *
 * Loads sock_bytes.skel.h (generated from sock_bytes.bpf.o by bpftool),
 * attaches the four kprobes, drains the ring buffer in a loop, and
 * aggregates events by (exe_path, parent_exe_path) into a hash table.
 * Every `flush_seconds` the hash is drained into the SQLite database
 * via dbprog_addtraffic.
 *
 * Aggregation key is (exe, parent_exe) - exactly matches the program
 * identity decision in .CLAUDE/vnstatpro_architect.md.
 *
 * No more [gone:*] entries: the BPF program already resolved both
 * paths via bpf_d_path() at probe-fire time, so we never need to
 * touch /proc.
 */

#include "collector.h"
#include "../db/dbsql_prog.h"
#include "sock_bytes.skel.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <signal.h>
#include <time.h>
#include <unistd.h>
#include <errno.h>
#include <bpf/libbpf.h>

#define MAX_PATH 256
#define HASH_BUCKETS 4096

enum direction { DIR_TX = 0, DIR_RX = 1 };

/* Mirror of struct event in sock_bytes.bpf.c. */
struct event_msg {
    uint32_t pid;
    uint32_t ppid;
    uint32_t bytes;
    uint32_t direction;
    char     exe[MAX_PATH];
    char     parent_exe[MAX_PATH];
};

/*
 * Aggregator: in-memory hash of (exe, parent_exe) -> (rx_acc, tx_acc).
 * Kept tiny - we flush every 30-60 s, total entries are bounded by
 * "distinct programs talking in that window" (dozens, not millions).
 */
struct agg_entry {
    char exe[MAX_PATH];
    char parent_exe[MAX_PATH];
    uint64_t rx, tx;
    struct agg_entry *next;
};

struct aggregator {
    struct agg_entry *buckets[HASH_BUCKETS];
    int count;
};

static volatile sig_atomic_t g_stop;

static void on_signal(int sig)
{
    (void)sig;
    g_stop = 1;
}

static uint32_t hash_key(const char *a, const char *b)
{
    uint32_t h = 2166136261u;
    for (; *a; a++) { h ^= (uint8_t)*a; h *= 16777619u; }
    h ^= 0x5a;
    for (; *b; b++) { h ^= (uint8_t)*b; h *= 16777619u; }
    return h % HASH_BUCKETS;
}

static struct agg_entry *agg_find_or_add(struct aggregator *agg,
                                         const char *exe,
                                         const char *parent_exe)
{
    uint32_t idx = hash_key(exe, parent_exe);
    struct agg_entry *e;

    for (e = agg->buckets[idx]; e; e = e->next) {
        if (strcmp(e->exe, exe) == 0 &&
            strcmp(e->parent_exe, parent_exe) == 0) {
            return e;
        }
    }
    e = calloc(1, sizeof(*e));
    if (!e) return NULL;
    strncpy(e->exe, exe, MAX_PATH - 1);
    strncpy(e->parent_exe, parent_exe, MAX_PATH - 1);
    e->next = agg->buckets[idx];
    agg->buckets[idx] = e;
    agg->count++;
    return e;
}

static void agg_clear(struct aggregator *agg)
{
    int i;
    for (i = 0; i < HASH_BUCKETS; i++) {
        struct agg_entry *e = agg->buckets[i];
        while (e) {
            struct agg_entry *n = e->next;
            free(e);
            e = n;
        }
        agg->buckets[i] = NULL;
    }
    agg->count = 0;
}

static int agg_flush(struct aggregator *agg, sqlite3 *db, time_t ts)
{
    int i, flushed = 0;
    int64_t prog_id, iface_id;

    /* v0.1.x collector has no per-packet ifindex, so all traffic is
       attributed to a synthetic "?" interface. v0.2 has real names. */
    if (!dbprog_upsert_interface(db, "?", &iface_id))
        return 0;

    for (i = 0; i < HASH_BUCKETS; i++) {
        struct agg_entry *e;
        for (e = agg->buckets[i]; e; e = e->next) {
            if (e->rx == 0 && e->tx == 0)
                continue;
            if (!dbprog_upsert_program(db, e->exe, e->parent_exe, &prog_id))
                continue;
            if (!dbprog_addtraffic(db, prog_id, iface_id, e->rx, e->tx, ts))
                continue;
            flushed++;
        }
    }
    return flushed;
}

/* libbpf print callback: swallow info-level chatter. */
static int libbpf_silence(enum libbpf_print_level level,
                          const char *fmt, va_list args)
{
    if (level == LIBBPF_DEBUG)
        return 0;
    return vfprintf(stderr, fmt, args);
}

struct ringbuf_ctx {
    struct aggregator *agg;
};

static int on_event(void *ctx, void *data, size_t sz)
{
    struct ringbuf_ctx *rc = ctx;
    struct event_msg *e = data;
    struct agg_entry *a;

    if (sz < sizeof(*e))
        return 0;

    /* BPF program leaves empty strings for kernel threads / no-mm
       cases. Skip those rather than aggregating into a "" bucket. */
    if (e->exe[0] == '\0')
        return 0;

    a = agg_find_or_add(rc->agg, e->exe, e->parent_exe);
    if (!a)
        return 0;

    if (e->direction == DIR_RX)
        a->rx += e->bytes;
    else
        a->tx += e->bytes;
    return 0;
}

int collector_run(sqlite3 *db, int flush_seconds, int run_seconds)
{
    struct sock_bytes_bpf *skel = NULL;
    struct ring_buffer *rb = NULL;
    struct aggregator agg = { 0 };
    struct ringbuf_ctx rctx = { .agg = &agg };
    time_t start = time(NULL);
    time_t last_flush = start;
    int err = 0;

    libbpf_set_print(libbpf_silence);

    skel = sock_bytes_bpf__open_and_load();
    if (!skel) {
        fprintf(stderr, "collector: skeleton load failed: %s\n",
                strerror(errno));
        return 1;
    }

    err = sock_bytes_bpf__attach(skel);
    if (err) {
        fprintf(stderr, "collector: attach failed (%d)\n", err);
        goto out;
    }

    rb = ring_buffer__new(bpf_map__fd(skel->maps.events),
                          on_event, &rctx, NULL);
    if (!rb) {
        fprintf(stderr, "collector: ringbuf alloc failed\n");
        err = 1;
        goto out;
    }

    signal(SIGINT, on_signal);
    signal(SIGTERM, on_signal);

    fprintf(stderr,
        "collector: running (flush every %ds%s)\n", flush_seconds,
        run_seconds ? "" : ", press Ctrl-C to stop");

    while (!g_stop) {
        time_t now = time(NULL);
        if (run_seconds > 0 && (now - start) >= run_seconds)
            break;

        int n = ring_buffer__poll(rb, 1000 /* ms */);
        if (n < 0 && n != -EINTR) {
            fprintf(stderr, "collector: poll error %d\n", n);
            break;
        }

        if ((time(NULL) - last_flush) >= flush_seconds) {
            int flushed = agg_flush(&agg, db, time(NULL));
            fprintf(stderr, "collector: flushed %d programs\n", flushed);
            agg_clear(&agg);
            last_flush = time(NULL);
        }
    }

    /* final flush of whatever was in flight */
    agg_flush(&agg, db, time(NULL));
    agg_clear(&agg);

out:
    if (rb) ring_buffer__free(rb);
    if (skel) sock_bytes_bpf__destroy(skel);
    return err;
}
