#ifndef VNSTATPRO_DBSQL_PROG_H
#define VNSTATPRO_DBSQL_PROG_H

#include <stdint.h>
#include <time.h>
#include <sqlite3.h>

/*
 * Open or create the vnstatpro database in read-write mode. Applies
 * schema_prog.sql on first open. Returns 1 on success.
 */
int dbprog_open(sqlite3 **db, const char *path);

/*
 * Open the database in read-only mode. Does not create the file and
 * does not attempt to write schema. Used by the query CLI so that
 * unprivileged users can read a root-owned database.
 */
int dbprog_open_ro(sqlite3 **db, const char *path);

/*
 * Close the database. Returns 1 on success.
 */
int dbprog_close(sqlite3 *db);

/*
 * Look up or create a program row by (exe_path, parent_exe_path).
 * Writes the row id into *out_id. Returns 1 on success.
 */
int dbprog_upsert_program(sqlite3 *db,
                          const char *exe_path,
                          const char *parent_exe_path,
                          int64_t *out_id);

/*
 * Look up or create an interface row by name. Writes the row id into
 * *out_id. Empty / NULL name -> uses "?" as placeholder.
 */
int dbprog_upsert_interface(sqlite3 *db, const char *name, int64_t *out_id);

/*
 * Record a traffic delta for a program at a given unix timestamp.
 * Fans the delta into all six resolution tables in one transaction
 * (program_fiveminute / hour / day / month / year / top) using the
 * same INSERT-OR-IGNORE + UPDATE pattern as vnstat's db_addtraffic_dated.
 *
 * timestamp_unix == 0 means "now" (the SQL `'now'` literal).
 * Returns 1 on success.
 */
int dbprog_addtraffic(sqlite3 *db,
                      int64_t program_id,
                      int64_t interface_id,
                      uint64_t rx,
                      uint64_t tx,
                      time_t timestamp_unix);

/*
 * Like dbprog_addtraffic but rx/tx are signed and may be negative.
 * Used by the [kernel] residual computation to absorb cgroup_skb
 * overcount (loopback double-attribution etc) so iface-total =
 * sum(programs) + [kernel] exactly, with [kernel] possibly < 0.
 */
int dbprog_addtraffic_signed(sqlite3 *db,
                             int64_t program_id,
                             int64_t interface_id,
                             int64_t rx,
                             int64_t tx,
                             time_t timestamp_unix);

#endif
