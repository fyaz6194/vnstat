-- vnstatpro per-program traffic schema
-- Mirrors vnstat's interface-table layout from src/dbsql.c:325-390,
-- but keyed by (exe_path, parent_exe_path) instead of interface name.
--
-- Design rationale: see .CLAUDE/vnstatpro_architect.md §4.
-- The fan-out write pattern (one logical insert -> six tables) is
-- documented in .CLAUDE/architecture.md §4.4.

PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS prog_info (
    id      INTEGER PRIMARY KEY,
    name    TEXT UNIQUE NOT NULL,
    value   TEXT NOT NULL
);

INSERT OR IGNORE INTO prog_info (name, value) VALUES ('schemaversion', '1');

CREATE TABLE IF NOT EXISTS program (
    id              INTEGER PRIMARY KEY,
    exe_path        TEXT NOT NULL,
    parent_exe_path TEXT NOT NULL DEFAULT '',
    first_seen      DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_seen       DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    rxtotal         INTEGER NOT NULL DEFAULT 0,
    txtotal         INTEGER NOT NULL DEFAULT 0,
    UNIQUE (exe_path, parent_exe_path)
);

CREATE INDEX IF NOT EXISTS idx_program_exe ON program (exe_path);

-- Six identically-shaped resolution tables. Same trick as vnstat's
-- db_create() loop. UNIQUE(program, date) + INSERT OR IGNORE + UPDATE
-- gives idempotent slot creation.

CREATE TABLE IF NOT EXISTS program_fiveminute (
    id          INTEGER PRIMARY KEY,
    program     INTEGER NOT NULL REFERENCES program(id) ON DELETE CASCADE,
    date        DATETIME NOT NULL,
    rx          INTEGER NOT NULL DEFAULT 0,
    tx          INTEGER NOT NULL DEFAULT 0,
    CONSTRAINT u_5min UNIQUE (program, date)
);

CREATE TABLE IF NOT EXISTS program_hour (
    id          INTEGER PRIMARY KEY,
    program     INTEGER NOT NULL REFERENCES program(id) ON DELETE CASCADE,
    date        DATETIME NOT NULL,
    rx          INTEGER NOT NULL DEFAULT 0,
    tx          INTEGER NOT NULL DEFAULT 0,
    CONSTRAINT u_hour UNIQUE (program, date)
);

CREATE TABLE IF NOT EXISTS program_day (
    id          INTEGER PRIMARY KEY,
    program     INTEGER NOT NULL REFERENCES program(id) ON DELETE CASCADE,
    date        DATE NOT NULL,
    rx          INTEGER NOT NULL DEFAULT 0,
    tx          INTEGER NOT NULL DEFAULT 0,
    CONSTRAINT u_day UNIQUE (program, date)
);

CREATE TABLE IF NOT EXISTS program_month (
    id          INTEGER PRIMARY KEY,
    program     INTEGER NOT NULL REFERENCES program(id) ON DELETE CASCADE,
    date        DATE NOT NULL,
    rx          INTEGER NOT NULL DEFAULT 0,
    tx          INTEGER NOT NULL DEFAULT 0,
    CONSTRAINT u_month UNIQUE (program, date)
);

CREATE TABLE IF NOT EXISTS program_year (
    id          INTEGER PRIMARY KEY,
    program     INTEGER NOT NULL REFERENCES program(id) ON DELETE CASCADE,
    date        DATE NOT NULL,
    rx          INTEGER NOT NULL DEFAULT 0,
    tx          INTEGER NOT NULL DEFAULT 0,
    CONSTRAINT u_year UNIQUE (program, date)
);

CREATE TABLE IF NOT EXISTS program_top (
    id          INTEGER PRIMARY KEY,
    program     INTEGER NOT NULL REFERENCES program(id) ON DELETE CASCADE,
    date        DATE NOT NULL,
    rx          INTEGER NOT NULL DEFAULT 0,
    tx          INTEGER NOT NULL DEFAULT 0,
    CONSTRAINT u_top UNIQUE (program, date)
);
