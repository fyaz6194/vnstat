# vnstatpro

Per-program **and** per-interface network traffic accounting for Linux,
built on eBPF (cgroup_skb + sk_storage, compiled CO-RE).

vnStat answers *"how much traffic crossed eth0?"*. vnstatpro also answers
*"which program sent it, and over which interface?"* — while still
matching vnStat's per-interface byte totals.

## What it does

- **Per-program attribution.** Every TCP/UDP/raw socket is stamped at
  connect/accept time with the owning program's executable name and its
  parent's, via eBPF `sk_storage`. Each packet seen by `cgroup_skb` is
  charged to that program.
- **Per-interface dimension.** Each datapoint records the interface, so
  the same program shows separate rows per interface it uses.
- **vnStat parity.** A `/sys/class/net` poller writes one synthetic
  `[iface-total]` row per interface — the same number vnStat reports.
- **Closure invariant.** A `[kernel]` residual row absorbs
  kernel-context traffic (WireGuard encryption, ARP, NDP) that has no
  owning user socket, so per interface, per time-slot:

  ```
  [iface-total] = sum(user programs) + [kernel]
  ```

- **vnStat-style retention.** Six resolution tables — 5-minute, hour,
  day, month, year, and top-days — each with configurable horizons.

## Binaries

| Binary | Role |
|---|---|
| `vnstatprod-bpf` | Collector daemon. Loads the BPF programs, attaches the hooks, aggregates per `(program, interface)`, flushes to SQLite. Runs as root / `CAP_BPF`. |
| `vnstatpro` | Query CLI. Opens the database read-only. |

## CLI (mirrors vnStat)

```
vnstatpro              # daily summary across all programs
vnstatpro -5           # five-minute breakdown
vnstatpro -h           # hourly
vnstatpro -d           # daily
vnstatpro -m           # monthly
vnstatpro -y           # yearly
vnstatpro -t           # top days
vnstatpro -s           # short summary

vnstatpro -d -p            # daily, split by (program, interface)
vnstatpro -m -p NAME       # monthly, programs matching NAME
vnstatpro -h -i eth0       # hourly total for one interface
vnstatpro -h -p -i eth0    # programs using eth0, hourly
vnstatpro -d --json        # machine-readable
```

## Requirements

- Linux kernel **>= 5.5** with BTF at `/sys/kernel/btf/vmlinux`
  (`CONFIG_DEBUG_INFO_BTF=y`)
- **cgroup v2** mounted at `/sys/fs/cgroup`
- Root or `CAP_BPF` + `CAP_PERFMON` + `CAP_NET_ADMIN` to run the collector
- `libsqlite3`, `libbpf`, `libelf`, `zlib` at runtime
- [vnStat](https://github.com/vergoh/vnstat) (vnstatpro complements it)

The collector is compiled **CO-RE** (Compile Once, Run Everywhere): the
BPF object relocates against the running kernel's BTF at load time, so a
single build runs across kernel versions.

## Install

### From a .deb

```
sudo apt install ./vnstatpro_0.3.3-1_amd64.deb     # or _arm64.deb
```

This installs the binaries, enables `vnstatprod-v2.service`, and creates
`/var/lib/vnstatpro/`.

### From source

```
sudo apt install build-essential libsqlite3-dev libbpf-dev libelf-dev \
                 zlib1g-dev clang llvm linux-tools-common
cd vnstatpro
make bpf            # builds the BPF object, skeleton, and vnstatprod-bpf
make               # builds the vnstatpro CLI
```

If the distro `bpftool` wrapper can't find a kernel-matched binary,
point the build at one explicitly:

```
make BPFTOOL=/usr/lib/linux-tools-$(uname -r)/bpftool bpf
```

### Build a .deb yourself

```
cd vnstatpro
dpkg-buildpackage -us -uc -b
```

The resulting `.deb` lands in the parent directory.

## How it works

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the data path,
[docs/MEASUREMENT.md](docs/MEASUREMENT.md) for accuracy vs vnStat, and
[docs/TESTING.md](docs/TESTING.md) for how to validate a build.

## License

GPL-2.0+. See [debian/copyright](debian/copyright).
