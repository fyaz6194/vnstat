/*
 * vnstatprod - per-program network traffic daemon (skeleton).
 *
 * v0.1 design: bpftrace runs as a child process emitting CSV-ish
 * dumps every 60s (see src/collector/bpf/sock_bytes.bt). This daemon
 * parses those lines, resolves PIDs to (exe, parent_exe) via
 * procresolve, and persists the deltas into the SQLite schema via
 * dbsql_prog.
 *
 * Stub for now - just opens the DB, accepts a fake datapoint via
 * argv[2..], and exits. The bpftrace-pipe ingest path will land in
 * v0.2. See .CLAUDE/vnstatpro_architect.md for the full plan.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <unistd.h>
#include <time.h>
#include <inttypes.h>
#include <sqlite3.h>

#include "db/dbsql_prog.h"
#include "collector/procresolve.h"
#ifdef VNSTATPRO_WITH_BPF
#include "collector/collector.h"
#endif

static void usage(const char *argv0)
{
    fprintf(stderr,
        "Usage: %s --db <path> --collect [--flush N] [--seconds N]\n"
        "       %s --db <path> --self <rx_bytes> <tx_bytes>\n"
        "       %s --db <path> --add-fake <pid> <rx_bytes> <tx_bytes>\n"
        "\n"
        "  --collect   run the libbpf+CO-RE collector (needs root or CAP_BPF)\n"
        "  --flush N   flush aggregated events to DB every N seconds (default 30)\n"
        "  --seconds N stop after N seconds (default: run until SIGINT)\n"
        "  --self      record a fake datapoint for the calling process\n"
        "  --add-fake  record a fake datapoint for an arbitrary PID\n",
        argv0, argv0, argv0);
}

static int handle_add(sqlite3 *db, pid_t pid, uint64_t rx, uint64_t tx)
{
    char exe[4096], parent[4096];
    int64_t prog_id = 0;

    if (!procresolve(pid, exe, sizeof(exe), parent, sizeof(parent))) {
        fprintf(stderr, "vnstatprod: cannot resolve PID %d (already exited?)\n",
                (int)pid);
        return 1;
    }
    printf("vnstatprod: pid=%d exe=%s parent=%s rx=%" PRIu64 " tx=%" PRIu64 "\n",
           (int)pid, exe, parent[0] ? parent : "(none)", rx, tx);

    if (!dbprog_upsert_program(db, exe, parent, &prog_id)) {
        return 1;
    }
    int64_t iface_id;
    if (!dbprog_upsert_interface(db, "?", &iface_id)) {
        return 1;
    }
    if (!dbprog_addtraffic(db, prog_id, iface_id, rx, tx, time(NULL))) {
        return 1;
    }
    printf("vnstatprod: recorded program_id=%lld\n", (long long)prog_id);
    return 0;
}

int main(int argc, char **argv)
{
    const char *db_path = NULL;
    sqlite3 *db = NULL;
    int rc = 0, i;
    int do_collect = 0;
    int collector_version = 1;          /* 1 = v0.1.2, 2 = v0.2 wire bytes */
    int flush_seconds = 30;
    int poll_seconds = 0;               /* 0 = same as flush_seconds */
    int run_seconds = 0;

    for (i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--db") && i + 1 < argc) {
            db_path = argv[++i];
        } else if (!strcmp(argv[i], "--collect")) {
            do_collect = 1;
        } else if (!strcmp(argv[i], "--v2")) {
            collector_version = 2;
        } else if (!strcmp(argv[i], "--flush") && i + 1 < argc) {
            flush_seconds = atoi(argv[++i]);
        } else if (!strcmp(argv[i], "--poll") && i + 1 < argc) {
            poll_seconds = atoi(argv[++i]);
        } else if (!strcmp(argv[i], "--seconds") && i + 1 < argc) {
            run_seconds = atoi(argv[++i]);
        }
    }
    if (!db_path) {
        usage(argv[0]);
        return 2;
    }

    if (!dbprog_open(&db, db_path)) {
        return 1;
    }

    if (do_collect) {
#ifdef VNSTATPRO_WITH_BPF
        if (collector_version == 2)
            rc = collector_v2_run(db, flush_seconds, poll_seconds, run_seconds);
        else
            rc = collector_run(db, flush_seconds, run_seconds);
#else
        fprintf(stderr, "vnstatprod: built without BPF support "
                        "(rebuild with `make bpf`)\n");
        rc = 1;
#endif
    }

    for (i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--add-fake") && i + 3 < argc) {
            pid_t pid = (pid_t)atoi(argv[i + 1]);
            uint64_t rx = strtoull(argv[i + 2], NULL, 10);
            uint64_t tx = strtoull(argv[i + 3], NULL, 10);
            rc = handle_add(db, pid, rx, tx);
            i += 3;
        } else if (!strcmp(argv[i], "--self") && i + 2 < argc) {
            uint64_t rx = strtoull(argv[i + 1], NULL, 10);
            uint64_t tx = strtoull(argv[i + 2], NULL, 10);
            rc = handle_add(db, getpid(), rx, tx);
            i += 2;
        }
    }

    dbprog_close(db);
    return rc;
}
