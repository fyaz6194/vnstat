#include "dbsql_prog.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <inttypes.h>

/* Embedded schema text - kept in sync manually with schema_prog.sql.
   Future: load from file. Keeping inline for v0.1 simplicity. */
static const char *SCHEMA_SQL =
    "PRAGMA foreign_keys = ON;"
    "CREATE TABLE IF NOT EXISTS prog_info ("
    "  id INTEGER PRIMARY KEY,"
    "  name TEXT UNIQUE NOT NULL,"
    "  value TEXT NOT NULL);"
    "INSERT OR IGNORE INTO prog_info (name, value) VALUES ('schemaversion', '1');"
    "CREATE TABLE IF NOT EXISTS program ("
    "  id INTEGER PRIMARY KEY,"
    "  exe_path TEXT NOT NULL,"
    "  parent_exe_path TEXT NOT NULL DEFAULT '',"
    "  first_seen DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,"
    "  last_seen  DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,"
    "  rxtotal INTEGER NOT NULL DEFAULT 0,"
    "  txtotal INTEGER NOT NULL DEFAULT 0,"
    "  UNIQUE (exe_path, parent_exe_path));"
    "CREATE INDEX IF NOT EXISTS idx_program_exe ON program (exe_path);"
    "CREATE TABLE IF NOT EXISTS interface ("
    "  id INTEGER PRIMARY KEY,"
    "  name TEXT UNIQUE NOT NULL,"
    "  first_seen DATETIME DEFAULT CURRENT_TIMESTAMP);"
    "CREATE TABLE IF NOT EXISTS program_fiveminute ("
    "  id INTEGER PRIMARY KEY,"
    "  program INTEGER NOT NULL REFERENCES program(id) ON DELETE CASCADE,"
    "  interface INTEGER NOT NULL REFERENCES interface(id) ON DELETE CASCADE,"
    "  date DATETIME NOT NULL, rx INTEGER NOT NULL DEFAULT 0, tx INTEGER NOT NULL DEFAULT 0,"
    "  CONSTRAINT u_5min UNIQUE (program, interface, date));"
    "CREATE TABLE IF NOT EXISTS program_hour ("
    "  id INTEGER PRIMARY KEY,"
    "  program INTEGER NOT NULL REFERENCES program(id) ON DELETE CASCADE,"
    "  interface INTEGER NOT NULL REFERENCES interface(id) ON DELETE CASCADE,"
    "  date DATETIME NOT NULL, rx INTEGER NOT NULL DEFAULT 0, tx INTEGER NOT NULL DEFAULT 0,"
    "  CONSTRAINT u_hour UNIQUE (program, interface, date));"
    "CREATE TABLE IF NOT EXISTS program_day ("
    "  id INTEGER PRIMARY KEY,"
    "  program INTEGER NOT NULL REFERENCES program(id) ON DELETE CASCADE,"
    "  interface INTEGER NOT NULL REFERENCES interface(id) ON DELETE CASCADE,"
    "  date DATE NOT NULL, rx INTEGER NOT NULL DEFAULT 0, tx INTEGER NOT NULL DEFAULT 0,"
    "  CONSTRAINT u_day UNIQUE (program, interface, date));"
    "CREATE TABLE IF NOT EXISTS program_month ("
    "  id INTEGER PRIMARY KEY,"
    "  program INTEGER NOT NULL REFERENCES program(id) ON DELETE CASCADE,"
    "  interface INTEGER NOT NULL REFERENCES interface(id) ON DELETE CASCADE,"
    "  date DATE NOT NULL, rx INTEGER NOT NULL DEFAULT 0, tx INTEGER NOT NULL DEFAULT 0,"
    "  CONSTRAINT u_month UNIQUE (program, interface, date));"
    "CREATE TABLE IF NOT EXISTS program_year ("
    "  id INTEGER PRIMARY KEY,"
    "  program INTEGER NOT NULL REFERENCES program(id) ON DELETE CASCADE,"
    "  interface INTEGER NOT NULL REFERENCES interface(id) ON DELETE CASCADE,"
    "  date DATE NOT NULL, rx INTEGER NOT NULL DEFAULT 0, tx INTEGER NOT NULL DEFAULT 0,"
    "  CONSTRAINT u_year UNIQUE (program, interface, date));"
    "CREATE TABLE IF NOT EXISTS program_top ("
    "  id INTEGER PRIMARY KEY,"
    "  program INTEGER NOT NULL REFERENCES program(id) ON DELETE CASCADE,"
    "  interface INTEGER NOT NULL REFERENCES interface(id) ON DELETE CASCADE,"
    "  date DATE NOT NULL, rx INTEGER NOT NULL DEFAULT 0, tx INTEGER NOT NULL DEFAULT 0,"
    "  CONSTRAINT u_top UNIQUE (program, interface, date));";

int dbprog_open(sqlite3 **db, const char *path)
{
    char *errmsg = NULL;
    int rc;

    rc = sqlite3_open_v2(path, db,
                         SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, NULL);
    if (rc != SQLITE_OK) {
        fprintf(stderr, "vnstatpro: open %s: %s\n",
                path, sqlite3_errmsg(*db));
        return 0;
    }

    sqlite3_busy_timeout(*db, 5000);

    rc = sqlite3_exec(*db, SCHEMA_SQL, NULL, NULL, &errmsg);
    if (rc != SQLITE_OK) {
        fprintf(stderr, "vnstatpro: schema apply failed: %s\n", errmsg);
        sqlite3_free(errmsg);
        return 0;
    }
    return 1;
}

int dbprog_open_ro(sqlite3 **db, const char *path)
{
    int rc = sqlite3_open_v2(path, db, SQLITE_OPEN_READONLY, NULL);
    if (rc != SQLITE_OK) {
        fprintf(stderr, "vnstatpro: open %s (ro): %s\n",
                path, sqlite3_errmsg(*db));
        return 0;
    }
    sqlite3_busy_timeout(*db, 5000);
    return 1;
}

int dbprog_close(sqlite3 *db)
{
    return sqlite3_close(db) == SQLITE_OK;
}

int dbprog_upsert_program(sqlite3 *db,
                          const char *exe_path,
                          const char *parent_exe_path,
                          int64_t *out_id)
{
    sqlite3_stmt *stmt = NULL;
    int rc;
    const char *parent = parent_exe_path ? parent_exe_path : "";

    rc = sqlite3_prepare_v2(db,
        "INSERT INTO program (exe_path, parent_exe_path) VALUES (?, ?) "
        "ON CONFLICT(exe_path, parent_exe_path) DO UPDATE SET "
        "last_seen = CURRENT_TIMESTAMP "
        "RETURNING id;",
        -1, &stmt, NULL);
    if (rc != SQLITE_OK) {
        fprintf(stderr, "vnstatpro: prepare upsert: %s\n", sqlite3_errmsg(db));
        return 0;
    }
    sqlite3_bind_text(stmt, 1, exe_path, -1, SQLITE_STATIC);
    sqlite3_bind_text(stmt, 2, parent, -1, SQLITE_STATIC);

    rc = sqlite3_step(stmt);
    if (rc == SQLITE_ROW) {
        *out_id = sqlite3_column_int64(stmt, 0);
        sqlite3_finalize(stmt);
        return 1;
    }
    fprintf(stderr, "vnstatpro: upsert step: %s\n", sqlite3_errmsg(db));
    sqlite3_finalize(stmt);
    return 0;
}

/*
 * Per-resolution SQLite date-truncation expressions. Mirrors
 * vnstat's db_get_date_generator (src/dbsql.c:869-903). The
 * 'localtime' modifier matches vnstat's default cfg.dbtzmodifier
 * so vnstatpro's hour/day/month labels line up with vnstat's when
 * cross-checking on the same host. Order MUST match TABLES[] below.
 */
static const char *DATE_EXPRS[6] = {
    /* fiveminute - floor to nearest 5-min slot (local time) */
    "datetime((CAST(strftime('%%s', %s, 'localtime') AS INTEGER) / 300) * 300, 'unixepoch')",
    /* hour */
    "strftime('%%Y-%%m-%%d %%H:00:00', %s, 'localtime')",
    /* day, top */
    "date(%s, 'localtime')",
    /* month */
    "strftime('%%Y-%%m-01', %s, 'localtime')",
    /* year */
    "strftime('%%Y-01-01', %s, 'localtime')",
    /* top - same as day */
    "date(%s, 'localtime')",
};

static const char *TABLES[6] = {
    "program_fiveminute",
    "program_hour",
    "program_day",
    "program_month",
    "program_year",
    "program_top",
};

int dbprog_upsert_interface(sqlite3 *db, const char *name, int64_t *out_id)
{
    sqlite3_stmt *stmt = NULL;
    int rc;
    const char *n = (name && name[0]) ? name : "?";

    rc = sqlite3_prepare_v2(db,
        "INSERT INTO interface (name) VALUES (?) "
        "ON CONFLICT(name) DO UPDATE SET name=name "
        "RETURNING id;", -1, &stmt, NULL);
    if (rc != SQLITE_OK) {
        fprintf(stderr, "vnstatpro: prepare iface upsert: %s\n",
                sqlite3_errmsg(db));
        return 0;
    }
    sqlite3_bind_text(stmt, 1, n, -1, SQLITE_STATIC);
    rc = sqlite3_step(stmt);
    if (rc == SQLITE_ROW) {
        *out_id = sqlite3_column_int64(stmt, 0);
        sqlite3_finalize(stmt);
        return 1;
    }
    fprintf(stderr, "vnstatpro: iface upsert step: %s\n", sqlite3_errmsg(db));
    sqlite3_finalize(stmt);
    return 0;
}

int dbprog_addtraffic(sqlite3 *db,
                      int64_t program_id,
                      int64_t interface_id,
                      uint64_t rx,
                      uint64_t tx,
                      time_t timestamp_unix)
{
    char sql[1024];
    char date_arg[64];
    char *errmsg = NULL;
    int i, rc;

    if (timestamp_unix > 0) {
        snprintf(date_arg, sizeof(date_arg),
                 "datetime(%lld, 'unixepoch')", (long long)timestamp_unix);
    } else {
        snprintf(date_arg, sizeof(date_arg), "datetime('now')");
    }

    rc = sqlite3_exec(db, "BEGIN", NULL, NULL, &errmsg);
    if (rc != SQLITE_OK) goto rollback;

    /* Lifetime totals on the program row. */
    snprintf(sql, sizeof(sql),
        "UPDATE program SET "
        "  rxtotal = rxtotal + %" PRIu64 ", "
        "  txtotal = txtotal + %" PRIu64 ", "
        "  last_seen = %s "
        "WHERE id = %" PRId64,
        rx, tx, date_arg, program_id);
    rc = sqlite3_exec(db, sql, NULL, NULL, &errmsg);
    if (rc != SQLITE_OK) goto rollback;

    /* Fan-out into each resolution table, keyed by (program, interface, date). */
    for (i = 0; i < 6; i++) {
        char date_expr[256];
        snprintf(date_expr, sizeof(date_expr), DATE_EXPRS[i], date_arg);

        snprintf(sql, sizeof(sql),
            "INSERT OR IGNORE INTO %s (program, interface, date, rx, tx) "
            "VALUES (%" PRId64 ", %" PRId64 ", %s, 0, 0);",
            TABLES[i], program_id, interface_id, date_expr);
        rc = sqlite3_exec(db, sql, NULL, NULL, &errmsg);
        if (rc != SQLITE_OK) goto rollback;

        snprintf(sql, sizeof(sql),
            "UPDATE %s SET rx = rx + %" PRIu64 ", tx = tx + %" PRIu64 " "
            "WHERE program = %" PRId64 " AND interface = %" PRId64
            " AND date = %s;",
            TABLES[i], rx, tx, program_id, interface_id, date_expr);
        rc = sqlite3_exec(db, sql, NULL, NULL, &errmsg);
        if (rc != SQLITE_OK) goto rollback;
    }

    rc = sqlite3_exec(db, "COMMIT", NULL, NULL, &errmsg);
    if (rc != SQLITE_OK) goto rollback;

    return 1;

rollback:
    if (errmsg) {
        fprintf(stderr, "vnstatpro: addtraffic: %s\n", errmsg);
        sqlite3_free(errmsg);
    }
    sqlite3_exec(db, "ROLLBACK", NULL, NULL, NULL);
    return 0;
}

int dbprog_addtraffic_signed(sqlite3 *db,
                             int64_t program_id,
                             int64_t interface_id,
                             int64_t rx,
                             int64_t tx,
                             time_t timestamp_unix)
{
    char sql[1024];
    char date_arg[64];
    char *errmsg = NULL;
    int i, rc;

    if (timestamp_unix > 0) {
        snprintf(date_arg, sizeof(date_arg),
                 "datetime(%lld, 'unixepoch')", (long long)timestamp_unix);
    } else {
        snprintf(date_arg, sizeof(date_arg), "datetime('now')");
    }

    rc = sqlite3_exec(db, "BEGIN", NULL, NULL, &errmsg);
    if (rc != SQLITE_OK) goto rollback;

    /* Skip the lifetime program-row update for signed deltas - keeping
       it positive-only avoids weird state in the program table. */

    for (i = 0; i < 6; i++) {
        char date_expr[256];
        snprintf(date_expr, sizeof(date_expr), DATE_EXPRS[i], date_arg);

        snprintf(sql, sizeof(sql),
            "INSERT OR IGNORE INTO %s (program, interface, date, rx, tx) "
            "VALUES (%" PRId64 ", %" PRId64 ", %s, 0, 0);",
            TABLES[i], program_id, interface_id, date_expr);
        rc = sqlite3_exec(db, sql, NULL, NULL, &errmsg);
        if (rc != SQLITE_OK) goto rollback;

        snprintf(sql, sizeof(sql),
            "UPDATE %s SET rx = rx + (%" PRId64 "), tx = tx + (%" PRId64 ") "
            "WHERE program = %" PRId64 " AND interface = %" PRId64
            " AND date = %s;",
            TABLES[i], rx, tx, program_id, interface_id, date_expr);
        rc = sqlite3_exec(db, sql, NULL, NULL, &errmsg);
        if (rc != SQLITE_OK) goto rollback;
    }

    rc = sqlite3_exec(db, "COMMIT", NULL, NULL, &errmsg);
    if (rc != SQLITE_OK) goto rollback;
    return 1;

rollback:
    if (errmsg) {
        fprintf(stderr, "vnstatpro: addtraffic_signed: %s\n", errmsg);
        sqlite3_free(errmsg);
    }
    sqlite3_exec(db, "ROLLBACK", NULL, NULL, NULL);
    return 0;
}
