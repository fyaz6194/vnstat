/*
 * vnstatpro - per-program traffic query CLI.
 *
 * Mirrors vnstat's flag layout:
 *
 *   vnstatpro             default summary (today/yesterday/this month/total)
 *   vnstatpro -5          5-minute breakdown
 *   vnstatpro -h          hourly breakdown
 *   vnstatpro -d          daily breakdown
 *   vnstatpro -m          monthly breakdown
 *   vnstatpro -y          yearly breakdown
 *   vnstatpro -t          top days
 *
 *   Add -p to any of the above to split by program. -p <name> filters
 *   to programs whose exe_path or parent_exe_path contains <name>.
 *
 *   --db <path>           database file (default: /var/lib/vnstatpro/vnstatpro.db)
 *   --limit N             cap rows in output (default: per-resolution sensible)
 *   --json                machine-readable output
 *
 * Legacy: --list and --table <name> still work for the original v0.1 CLI.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <inttypes.h>
#include <sqlite3.h>

#include "db/dbsql_prog.h"

#define DEFAULT_DB "/var/lib/vnstatpro/vnstatpro.db"

enum resolution {
    RES_NONE = 0,
    RES_5MIN,
    RES_HOUR,
    RES_DAY,
    RES_MONTH,
    RES_YEAR,
    RES_TOP,
};

struct opts {
    const char *db_path;
    enum resolution res;
    int per_program;
    const char *prog_filter;       /* substring filter when -p NAME given */
    const char *iface_filter;      /* exact-match iface when -i NAME given */
    int limit;
    int json;
    int do_list;                   /* legacy --list */
    const char *legacy_table;      /* legacy --table NAME */
};

static const char *RES_TABLE[] = {
    [RES_5MIN]  = "program_fiveminute",
    [RES_HOUR]  = "program_hour",
    [RES_DAY]   = "program_day",
    [RES_MONTH] = "program_month",
    [RES_YEAR]  = "program_year",
    [RES_TOP]   = "program_top",
};
static const char *RES_LABEL[] = {
    [RES_5MIN]  = "5 minute",
    [RES_HOUR]  = "hour",
    [RES_DAY]   = "day",
    [RES_MONTH] = "month",
    [RES_YEAR]  = "year",
    [RES_TOP]   = "top",
};
static const int RES_DEFAULT_LIMIT[] = {
    [RES_5MIN]  = 30,
    [RES_HOUR]  = 24,
    [RES_DAY]   = 30,
    [RES_MONTH] = 12,
    [RES_YEAR]  = 5,
    [RES_TOP]   = 10,
};

static void usage(const char *argv0)
{
    fprintf(stderr,
"Usage: %s [OPTIONS]\n"
"\n"
"Resolution flags (mirrors vnstat):\n"
"  -5           five-minute breakdown\n"
"  -h           hourly breakdown\n"
"  -d           daily breakdown (default)\n"
"  -m           monthly breakdown\n"
"  -y           yearly breakdown\n"
"  -t           top days\n"
"  -s           short summary (today/yesterday/this month/total)\n"
"\n"
"Modifiers:\n"
"  -p [NAME]    split rows by (program, interface). NAME = substring filter\n"
"  -i IFACE     filter to a specific interface (eg. enp0s3, wg0, lo)\n"
"  --limit N    cap output rows\n"
"  --json       machine-readable output\n"
"  --db PATH    database file (default: %s)\n"
"\n"
"Legacy (v0.1):\n"
"  --list                 dump all program lifetime totals\n"
"  --table <res>          dump raw table contents\n"
"\n"
"Examples:\n"
"  %s -d              daily totals across all programs\n"
"  %s -d -p           daily totals split by program\n"
"  %s -m -p node      monthly totals for programs matching 'node'\n",
        argv0, DEFAULT_DB, argv0, argv0, argv0);
}

/* ------------------------------------------------------------------ */
/* Byte formatter - matches vnstat's default UnitMode=0 (KiB/MiB/GiB)  */
/* ------------------------------------------------------------------ */

static void fmt_bytes(uint64_t b, char *out, size_t out_len)
{
    if (b >= (1ULL << 40))
        snprintf(out, out_len, "%7.2f TiB", b / (double)(1ULL << 40));
    else if (b >= (1ULL << 30))
        snprintf(out, out_len, "%7.2f GiB", b / (double)(1ULL << 30));
    else if (b >= (1ULL << 20))
        snprintf(out, out_len, "%7.2f MiB", b / (double)(1ULL << 20));
    else if (b >= (1ULL << 10))
        snprintf(out, out_len, "%7.2f KiB", b / (double)(1ULL << 10));
    else
        snprintf(out, out_len, "%7" PRIu64 "   B", b);
}

/* ------------------------------------------------------------------ */
/* Aggregated view: one row per time bucket, summed across all progs. */
/* ------------------------------------------------------------------ */

static int show_aggregated(sqlite3 *db, const struct opts *o)
{
    const char *table = RES_TABLE[o->res];
    char sql[1024], where[512] = "";
    sqlite3_stmt *stmt;
    int rc, bind_idx = 1, p_bind = 0, i_bind = 0;
    char rxb[32], txb[32], totb[32];
    uint64_t grand_rx = 0, grand_tx = 0;

    /* Build WHERE clause for optional program / interface filters. */
    if (o->prog_filter || o->iface_filter) {
        strcat(where, " JOIN program p ON p.id = t.program ");
        strcat(where, " JOIN interface i ON i.id = t.interface WHERE 1=1 ");
        if (o->prog_filter) {
            strcat(where, " AND (p.exe_path LIKE ?");
            p_bind = bind_idx++;
            char tmp[16]; snprintf(tmp, sizeof(tmp), "%d", p_bind);
            strcat(where, tmp);
            strcat(where, " OR p.parent_exe_path LIKE ?");
            strcat(where, tmp);
            strcat(where, ")");
        }
        if (o->iface_filter) {
            char tmp[64];
            i_bind = bind_idx++;
            snprintf(tmp, sizeof(tmp), " AND i.name = ?%d", i_bind);
            strcat(where, tmp);
        }
    }

    const char *order = (o->res == RES_TOP) ?
        " ORDER BY sum(t.rx)+sum(t.tx) DESC" :
        " ORDER BY date DESC";

    snprintf(sql, sizeof(sql),
        "SELECT date, sum(t.rx) AS rx, sum(t.tx) AS tx "
        "FROM %s t%s GROUP BY date%s LIMIT %d",
        table, where, order, o->limit);

    rc = sqlite3_prepare_v2(db, sql, -1, &stmt, NULL);
    if (rc != SQLITE_OK) {
        fprintf(stderr, "vnstatpro: %s\n", sqlite3_errmsg(db));
        return 1;
    }
    if (p_bind) {
        char pat[256];
        snprintf(pat, sizeof(pat), "%%%s%%", o->prog_filter);
        sqlite3_bind_text(stmt, p_bind, pat, -1, SQLITE_TRANSIENT);
    }
    if (i_bind) {
        sqlite3_bind_text(stmt, i_bind, o->iface_filter, -1, SQLITE_TRANSIENT);
    }

    if (o->json) {
        printf("{\"resolution\":\"%s\",", RES_LABEL[o->res]);
        if (o->prog_filter) printf("\"filter\":\"%s\",", o->prog_filter);
        printf("\"rows\":[");
        int first = 1;
        while (sqlite3_step(stmt) == SQLITE_ROW) {
            if (!first) printf(",");
            printf("{\"date\":\"%s\",\"rx\":%lld,\"tx\":%lld}",
                   sqlite3_column_text(stmt, 0),
                   (long long)sqlite3_column_int64(stmt, 1),
                   (long long)sqlite3_column_int64(stmt, 2));
            first = 0;
        }
        printf("]}\n");
    } else {
        printf("\n  %s totals (all programs%s%s%s%s)\n",
               RES_LABEL[o->res],
               o->prog_filter ? " matching " : "",
               o->prog_filter ? o->prog_filter : "",
               o->iface_filter ? " on " : "",
               o->iface_filter ? o->iface_filter : "");
        printf("  %-20s   %-14s   %-14s   %-14s\n",
               "date", "rx", "tx", "total");
        printf("  ");
        for (int i = 0; i < 70; i++) putchar('-');
        putchar('\n');
        while (sqlite3_step(stmt) == SQLITE_ROW) {
            uint64_t rx = (uint64_t)sqlite3_column_int64(stmt, 1);
            uint64_t tx = (uint64_t)sqlite3_column_int64(stmt, 2);
            grand_rx += rx; grand_tx += tx;
            fmt_bytes(rx, rxb, sizeof(rxb));
            fmt_bytes(tx, txb, sizeof(txb));
            fmt_bytes(rx + tx, totb, sizeof(totb));
            printf("  %-20s   %s   %s   %s\n",
                   sqlite3_column_text(stmt, 0), rxb, txb, totb);
        }
        printf("  ");
        for (int i = 0; i < 70; i++) putchar('-');
        putchar('\n');
        fmt_bytes(grand_rx, rxb, sizeof(rxb));
        fmt_bytes(grand_tx, txb, sizeof(txb));
        fmt_bytes(grand_rx + grand_tx, totb, sizeof(totb));
        printf("  %-20s   %s   %s   %s\n\n", "shown total", rxb, txb, totb);
    }
    sqlite3_finalize(stmt);
    return 0;
}

/* ------------------------------------------------------------------ */
/* Per-program view: each row is (date, program) → bytes              */
/* ------------------------------------------------------------------ */

static int show_per_program(sqlite3 *db, const struct opts *o)
{
    const char *table = RES_TABLE[o->res];
    char sql[1024], extra_where[256] = "";
    sqlite3_stmt *stmt;
    int rc, bind_idx = 1, p_bind = 0, i_bind = 0;
    char rxb[32], txb[32], totb[32];

    if (o->prog_filter) {
        p_bind = bind_idx++;
        snprintf(extra_where + strlen(extra_where),
                 sizeof(extra_where) - strlen(extra_where),
                 " AND (p.exe_path LIKE ?%d OR p.parent_exe_path LIKE ?%d)",
                 p_bind, p_bind);
    }
    if (o->iface_filter) {
        i_bind = bind_idx++;
        snprintf(extra_where + strlen(extra_where),
                 sizeof(extra_where) - strlen(extra_where),
                 " AND i.name = ?%d", i_bind);
    }

    const char *order = (o->res == RES_TOP) ?
        " ORDER BY t.rx+t.tx DESC" :
        " ORDER BY t.date DESC, t.rx+t.tx DESC";

    snprintf(sql, sizeof(sql),
        "SELECT t.date, p.exe_path, p.parent_exe_path, i.name, t.rx, t.tx "
        "FROM %s t JOIN program p ON p.id = t.program "
        "JOIN interface i ON i.id = t.interface "
        "WHERE 1=1 %s%s LIMIT %d",
        table, extra_where, order, o->limit);

    rc = sqlite3_prepare_v2(db, sql, -1, &stmt, NULL);
    if (rc != SQLITE_OK) {
        fprintf(stderr, "vnstatpro: %s\n", sqlite3_errmsg(db));
        return 1;
    }
    if (p_bind) {
        char pat[256];
        snprintf(pat, sizeof(pat), "%%%s%%", o->prog_filter);
        sqlite3_bind_text(stmt, p_bind, pat, -1, SQLITE_TRANSIENT);
    }
    if (i_bind) {
        sqlite3_bind_text(stmt, i_bind, o->iface_filter, -1, SQLITE_TRANSIENT);
    }

    if (o->json) {
        printf("{\"resolution\":\"%s\",", RES_LABEL[o->res]);
        if (o->prog_filter) printf("\"filter\":\"%s\",", o->prog_filter);
        if (o->iface_filter) printf("\"iface\":\"%s\",", o->iface_filter);
        printf("\"rows\":[");
        int first = 1;
        while (sqlite3_step(stmt) == SQLITE_ROW) {
            if (!first) printf(",");
            printf("{\"date\":\"%s\",\"exe\":\"%s\",\"parent\":\"%s\","
                   "\"iface\":\"%s\",\"rx\":%lld,\"tx\":%lld}",
                   sqlite3_column_text(stmt, 0),
                   sqlite3_column_text(stmt, 1),
                   sqlite3_column_text(stmt, 2),
                   sqlite3_column_text(stmt, 3),
                   (long long)sqlite3_column_int64(stmt, 4),
                   (long long)sqlite3_column_int64(stmt, 5));
            first = 0;
        }
        printf("]}\n");
    } else {
        printf("\n  %s per (program, interface)%s%s%s%s\n", RES_LABEL[o->res],
               o->prog_filter ? " matching " : "",
               o->prog_filter ? o->prog_filter : "",
               o->iface_filter ? " on " : "",
               o->iface_filter ? o->iface_filter : "");
        printf("  %-20s  %-18s  %-14s  %-10s  %-12s  %-12s  %-12s\n",
               "date", "program", "parent", "iface", "rx", "tx", "total");
        printf("  ");
        for (int i = 0; i < 112; i++) putchar('-');
        putchar('\n');
        while (sqlite3_step(stmt) == SQLITE_ROW) {
            uint64_t rx = (uint64_t)sqlite3_column_int64(stmt, 4);
            uint64_t tx = (uint64_t)sqlite3_column_int64(stmt, 5);
            fmt_bytes(rx, rxb, sizeof(rxb));
            fmt_bytes(tx, txb, sizeof(txb));
            fmt_bytes(rx + tx, totb, sizeof(totb));
            printf("  %-20s  %-18.18s  %-14.14s  %-10.10s  %s  %s  %s\n",
                   sqlite3_column_text(stmt, 0),
                   sqlite3_column_text(stmt, 1),
                   sqlite3_column_text(stmt, 2),
                   sqlite3_column_text(stmt, 3),
                   rxb, txb, totb);
        }
        printf("\n");
    }
    sqlite3_finalize(stmt);
    return 0;
}

/* ------------------------------------------------------------------ */
/* Default summary: today/yesterday/month-to-date/lifetime totals     */
/* ------------------------------------------------------------------ */

static void summary_query(sqlite3 *db, const char *label, const char *sql)
{
    sqlite3_stmt *stmt;
    char rxb[32], txb[32], totb[32];
    uint64_t rx = 0, tx = 0;

    if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) != SQLITE_OK) return;
    if (sqlite3_step(stmt) == SQLITE_ROW) {
        rx = (uint64_t)sqlite3_column_int64(stmt, 0);
        tx = (uint64_t)sqlite3_column_int64(stmt, 1);
    }
    sqlite3_finalize(stmt);
    fmt_bytes(rx, rxb, sizeof(rxb));
    fmt_bytes(tx, txb, sizeof(txb));
    fmt_bytes(rx + tx, totb, sizeof(totb));
    printf("  %-20s  rx: %s    tx: %s    total: %s\n",
           label, rxb, txb, totb);
}

static int show_summary(sqlite3 *db, const struct opts *o)
{
    if (o->per_program) {
        /* per-program summary = lifetime totals from program rows */
        sqlite3_stmt *stmt;
        char rxb[32], txb[32], totb[32];
        char sql[512];
        snprintf(sql, sizeof(sql),
            "SELECT exe_path, parent_exe_path, rxtotal, txtotal "
            "FROM program %s ORDER BY rxtotal+txtotal DESC LIMIT %d",
            o->prog_filter ?
                "WHERE exe_path LIKE ?1 OR parent_exe_path LIKE ?1" : "",
            o->limit);
        if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) != SQLITE_OK) {
            fprintf(stderr, "vnstatpro: %s\n", sqlite3_errmsg(db));
            return 1;
        }
        if (o->prog_filter) {
            char pat[256];
            snprintf(pat, sizeof(pat), "%%%s%%", o->prog_filter);
            sqlite3_bind_text(stmt, 1, pat, -1, SQLITE_TRANSIENT);
        }
        printf("\n  per-program lifetime totals%s%s\n",
               o->prog_filter ? " matching " : "",
               o->prog_filter ? o->prog_filter : "");
        printf("  %-30s   %-22s   %-12s   %-12s   %-12s\n",
               "program", "parent", "rx", "tx", "total");
        printf("  ");
        for (int i = 0; i < 100; i++) putchar('-');
        putchar('\n');
        while (sqlite3_step(stmt) == SQLITE_ROW) {
            uint64_t rx = (uint64_t)sqlite3_column_int64(stmt, 2);
            uint64_t tx = (uint64_t)sqlite3_column_int64(stmt, 3);
            fmt_bytes(rx, rxb, sizeof(rxb));
            fmt_bytes(tx, txb, sizeof(txb));
            fmt_bytes(rx + tx, totb, sizeof(totb));
            printf("  %-30.30s   %-22.22s   %s   %s   %s\n",
                   sqlite3_column_text(stmt, 0),
                   sqlite3_column_text(stmt, 1),
                   rxb, txb, totb);
        }
        sqlite3_finalize(stmt);
        printf("\n");
        return 0;
    }

    printf("\n  vnstatpro summary (all programs)\n  ");
    for (int i = 0; i < 70; i++) putchar('-');
    putchar('\n');
    summary_query(db, "today",
        "SELECT IFNULL(sum(rx),0), IFNULL(sum(tx),0) FROM program_day "
        "WHERE date = date('now','localtime')");
    summary_query(db, "yesterday",
        "SELECT IFNULL(sum(rx),0), IFNULL(sum(tx),0) FROM program_day "
        "WHERE date = date('now','-1 day','localtime')");
    summary_query(db, "this month",
        "SELECT IFNULL(sum(rx),0), IFNULL(sum(tx),0) FROM program_month "
        "WHERE date = strftime('%Y-%m-01','now','localtime')");
    summary_query(db, "all-time",
        "SELECT IFNULL(sum(rxtotal),0), IFNULL(sum(txtotal),0) FROM program");
    printf("\n");
    return 0;
}

/* ------------------------------------------------------------------ */
/* Legacy paths kept for back-compat with v0.1 tools and tests        */
/* ------------------------------------------------------------------ */

static int legacy_list(sqlite3 *db)
{
    sqlite3_stmt *stmt;
    if (sqlite3_prepare_v2(db,
        "SELECT id, exe_path, parent_exe_path, rxtotal, txtotal "
        "FROM program ORDER BY rxtotal+txtotal DESC", -1, &stmt, NULL))
        return 1;
    printf("%-4s  %-50s  %-30s  %14s  %14s\n",
           "id", "exe_path", "parent_exe_path", "rxtotal", "txtotal");
    while (sqlite3_step(stmt) == SQLITE_ROW) {
        printf("%-4d  %-50s  %-30s  %14lld  %14lld\n",
               sqlite3_column_int(stmt, 0),
               sqlite3_column_text(stmt, 1),
               sqlite3_column_text(stmt, 2),
               (long long)sqlite3_column_int64(stmt, 3),
               (long long)sqlite3_column_int64(stmt, 4));
    }
    sqlite3_finalize(stmt);
    return 0;
}

static int legacy_table(sqlite3 *db, const char *res)
{
    char sql[512];
    sqlite3_stmt *stmt;
    if (strcmp(res, "fiveminute") && strcmp(res, "hour") &&
        strcmp(res, "day") && strcmp(res, "month") &&
        strcmp(res, "year") && strcmp(res, "top")) {
        fprintf(stderr, "unknown resolution: %s\n", res);
        return 2;
    }
    snprintf(sql, sizeof(sql),
        "SELECT p.exe_path, p.parent_exe_path, t.date, t.rx, t.tx "
        "FROM program_%s t JOIN program p ON p.id=t.program "
        "ORDER BY t.date DESC, t.rx+t.tx DESC LIMIT 200", res);
    if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL))
        return 1;
    printf("%-19s  %-40s  %-30s  %14s  %14s\n",
           "date", "exe_path", "parent_exe", "rx", "tx");
    while (sqlite3_step(stmt) == SQLITE_ROW) {
        printf("%-19s  %-40s  %-30s  %14lld  %14lld\n",
               sqlite3_column_text(stmt, 2),
               sqlite3_column_text(stmt, 0),
               sqlite3_column_text(stmt, 1),
               (long long)sqlite3_column_int64(stmt, 3),
               (long long)sqlite3_column_int64(stmt, 4));
    }
    sqlite3_finalize(stmt);
    return 0;
}

/* ------------------------------------------------------------------ */
/* Arg parsing                                                        */
/* ------------------------------------------------------------------ */

int main(int argc, char **argv)
{
    struct opts o = { .db_path = DEFAULT_DB, .res = RES_NONE, .limit = -1 };
    sqlite3 *db = NULL;
    int rc, i;
    int summary_mode = 0;

    for (i = 1; i < argc; i++) {
        const char *a = argv[i];
        if (!strcmp(a, "--db") && i + 1 < argc)     { o.db_path = argv[++i]; }
        else if (!strcmp(a, "-5"))                   { o.res = RES_5MIN; }
        else if (!strcmp(a, "-h"))                   { o.res = RES_HOUR; }
        else if (!strcmp(a, "-d"))                   { o.res = RES_DAY; }
        else if (!strcmp(a, "-m"))                   { o.res = RES_MONTH; }
        else if (!strcmp(a, "-y"))                   { o.res = RES_YEAR; }
        else if (!strcmp(a, "-t"))                   { o.res = RES_TOP; }
        else if (!strcmp(a, "-s") || !strcmp(a, "--summary")) { summary_mode = 1; }
        else if (!strcmp(a, "-p") || !strcmp(a, "--program")) {
            o.per_program = 1;
            /* Optional filter argument: only consume the next arg if it
               doesn't look like another flag. */
            if (i + 1 < argc && argv[i+1][0] != '-')
                o.prog_filter = argv[++i];
        }
        else if (!strcmp(a, "-i") || !strcmp(a, "--iface")) {
            if (i + 1 < argc) o.iface_filter = argv[++i];
        }
        else if (!strcmp(a, "--limit") && i + 1 < argc) { o.limit = atoi(argv[++i]); }
        else if (!strcmp(a, "--json"))                  { o.json = 1; }
        else if (!strcmp(a, "--list"))                  { o.do_list = 1; }
        else if (!strcmp(a, "--table") && i + 1 < argc) { o.legacy_table = argv[++i]; }
        else if (!strcmp(a, "--help") || !strcmp(a, "-?")) { usage(argv[0]); return 0; }
        else { fprintf(stderr, "unknown argument: %s\n", a); usage(argv[0]); return 2; }
    }

    if (!dbprog_open_ro(&db, o.db_path)) return 1;

    if (o.do_list)              { rc = legacy_list(db); goto done; }
    if (o.legacy_table)         { rc = legacy_table(db, o.legacy_table); goto done; }

    if (o.res == RES_NONE && !summary_mode) {
        /* default = same as -d */
        o.res = RES_DAY;
    }

    if (o.res == RES_NONE) {
        rc = show_summary(db, &o);
    } else {
        if (o.limit < 0) o.limit = RES_DEFAULT_LIMIT[o.res];
        rc = o.per_program ? show_per_program(db, &o)
                           : show_aggregated(db, &o);
    }

done:
    dbprog_close(db);
    return rc;
}
