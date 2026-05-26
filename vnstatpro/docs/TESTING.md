# Testing & validation

How to validate a vnstatpro build on a host you control. All commands
assume the collector is running (or run it in the foreground for a fixed
window with `--seconds`).

## 1. Build sanity

```
cd vnstatpro
make bpf            # must produce vnstatprod-bpf with no errors
make                # must produce the vnstatpro CLI
```

If `make bpf` cannot find a usable `bpftool`, pass one explicitly:

```
make BPFTOOL=/usr/lib/linux-tools-$(uname -r)/bpftool bpf
```

## 2. BPF load + attach

Run the collector for a short fixed window against a scratch database:

```
sudo ./vnstatprod-bpf --db /tmp/vnstatpro-test.db --collect --v2 \
     --flush 15 --seconds 30
```

Expected: log lines like `collector_v2: running ...` then
`collector_v2: flushed N programs + M ifaces`. No verifier errors.

Inspect what was captured:

```
sudo chown "$USER" /tmp/vnstatpro-test.db*
./vnstatpro --db /tmp/vnstatpro-test.db --list
```

You should see real program names (not placeholder/garbage), each with a
parent, and one `[iface-total]` row per active interface.

## 3. Known-quantity accuracy

Download a known number of bytes from one program and confirm vnstatpro
records it within protocol-overhead tolerance.

```
# snapshot the program's total before
./vnstatpro --db /tmp/vnstatpro-test.db --list | grep curl

# generate a fixed-size transfer (example: 50 MiB)
curl -s -o /dev/null https://speed.cloudflare.com/__down?bytes=52428800

# wait one flush interval, snapshot again; delta should be ~1.00-1.02x
# of 50 MiB (the excess is TLS handshake + headers + ACKs).
```

A payload-only collector would read ~0.6–0.7×; wire-byte accounting
reads slightly *over* the application byte count, which is correct.

## 4. Fan-out consistency

For any single program, the `rx+tx` total must be identical across all
six resolution tables (one delta fans into all of them):

```
for t in program_fiveminute program_hour program_day program_month \
         program_year program_top; do
  sqlite3 /tmp/vnstatpro-test.db \
    "SELECT '$t', IFNULL(SUM(rx+tx),0) FROM $t t
       JOIN program p ON p.id=t.program WHERE p.exe_path='curl'"
done
```

All six sums should be equal.

## 5. Closure invariant

Per interface, per slot, `[iface-total]` must equal the sum of user
programs plus `[kernel]`:

```
sqlite3 /tmp/vnstatpro-test.db "
  SELECT i.name,
    (SELECT IFNULL(SUM(t.rx+t.tx),0) FROM program_fiveminute t
       JOIN program p ON p.id=t.program JOIN interface i2 ON i2.id=t.interface
       WHERE i2.name=i.name AND p.exe_path='[iface-total]') AS iface_total,
    (SELECT IFNULL(SUM(t.rx+t.tx),0) FROM program_fiveminute t
       JOIN program p ON p.id=t.program JOIN interface i2 ON i2.id=t.interface
       WHERE i2.name=i.name AND p.exe_path NOT IN ('[iface-total]','[kernel]')) AS progs,
    (SELECT IFNULL(SUM(t.rx+t.tx),0) FROM program_fiveminute t
       JOIN program p ON p.id=t.program JOIN interface i2 ON i2.id=t.interface
       WHERE i2.name=i.name AND p.exe_path='[kernel]') AS kernel
  FROM interface i GROUP BY i.name"
```

For each interface, `iface_total` should equal `progs + kernel`.

## 6. Parity vs vnStat

Over a completed multi-hour window, compare vnstatpro's `[iface-total]`
for each interface against `vnstat -h -i <iface> --json`. Expect ~1.00.
See [MEASUREMENT.md](MEASUREMENT.md) for how to interpret deviations —
in particular, judge over multi-hour sums, not single hours, to avoid
sampling-offset jitter.

## 7. Per-interface attribution

Confirm a program that uses multiple interfaces shows separate rows:

```
./vnstatpro --db /tmp/vnstatpro-test.db -h -p
```

A multi-homed program (e.g. one bound to several NICs) should appear once
per interface, and traffic with no user socket (e.g. a kernel tunnel)
should appear under `[kernel]` for its interface.
