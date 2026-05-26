# vnstatpro - per-program network traffic accounting
#
# Targets:
#   make             - build vnstatprod (no BPF) and vnstatpro CLI
#   make bpf         - build BPF object + skeleton + BPF-enabled vnstatprod
#                      (requires root once to generate vmlinux.h, then clang
#                       + libbpf-dev; needs target kernel BTF)
#   make schema      - apply schema_prog.sql to a fresh DB for inspection
#   make test        - smoke test the write path with fake data
#   make collect     - run the BPF collector for 60s (needs sudo)
#   make bpftrace    - run the bpftrace prototype (needs sudo)
#   make clean       - remove build artifacts

CC       ?= gcc
CFLAGS   ?= -O2 -g -Wall -Wextra -Wno-unused-parameter
CPPFLAGS += -Isrc -D_GNU_SOURCE
LDLIBS   += -lsqlite3

SRC_DB        := src/db/dbsql_prog.c
SRC_PROCRES   := src/collector/procresolve.c
SRC_COLLECTOR := src/collector/collector.c
OBJ_COMMON    := $(SRC_DB:.c=.o) $(SRC_PROCRES:.c=.o)

# BPF toolchain. On Ubuntu the /usr/sbin/bpftool wrapper insists on a
# kernel-matched linux-tools package and silently fails (exit 0 with
# empty output) when missing. Prefer a direct binary from
# /usr/lib/linux-tools-*/bpftool, which works fine - BTF parsing is
# forward-compatible across kernel minor versions.
CLANG      ?= clang
BPFTOOL    ?= $(shell ls /usr/lib/linux-tools-*/bpftool 2>/dev/null \
                | sort -V | tail -1 \
                || echo /usr/sbin/bpftool)
ARCH       ?= $(shell uname -m | sed 's/x86_64/x86/' | sed 's/aarch64/arm64/' | sed 's/ppc64le/powerpc/' | sed 's/mips.*/mips/')

BPF_SRC    := src/collector/bpf/sock_bytes.bpf.c
BPF_OBJ    := src/collector/bpf/sock_bytes.bpf.o
BPF_SKEL   := src/collector/sock_bytes.skel.h

BPF_SRC_V2 := src/collector/bpf/sock_bytes_v2.bpf.c
BPF_OBJ_V2 := src/collector/bpf/sock_bytes_v2.bpf.o
BPF_SKEL_V2:= src/collector/sock_bytes_v2.skel.h

VMLINUX_H  := src/collector/bpf/vmlinux.h

BPF_CFLAGS := -g -O2 -target bpf -D__TARGET_ARCH_$(ARCH) \
              -Wall -I src/collector/bpf -I/usr/include/$(shell uname -m)-linux-gnu

DB  ?= /tmp/vnstatpro-dev.db

.PHONY: all bpf clean test schema collect bpftrace

all: vnstatprod vnstatpro

vnstatprod: src/vnstatprod.o $(OBJ_COMMON)
	$(CC) $(CFLAGS) -o $@ $^ $(LDLIBS)

vnstatpro: src/vnstatpro.o $(OBJ_COMMON)
	$(CC) $(CFLAGS) -o $@ $^ $(LDLIBS)

%.o: %.c
	$(CC) $(CFLAGS) $(CPPFLAGS) -c -o $@ $<

# ---------------------------------------------------------------------
# BPF build (v0.1.1)
# ---------------------------------------------------------------------
$(VMLINUX_H):
	@echo "GEN $@"
	@$(BPFTOOL) btf dump file /sys/kernel/btf/vmlinux format c > $@

$(BPF_OBJ): $(BPF_SRC) $(VMLINUX_H)
	@echo "CLANG $@"
	@$(CLANG) $(BPF_CFLAGS) -c $< -o $@

$(BPF_SKEL): $(BPF_OBJ)
	@echo "SKEL $@"
	@$(BPFTOOL) gen skeleton $< > $@

$(BPF_OBJ_V2): $(BPF_SRC_V2) $(VMLINUX_H)
	@echo "CLANG $@"
	@$(CLANG) $(BPF_CFLAGS) -c $< -o $@

$(BPF_SKEL_V2): $(BPF_OBJ_V2)
	@echo "SKEL $@"
	@$(BPFTOOL) gen skeleton $< > $@

# BPF-enabled vnstatprod links both collectors + libbpf.
src/vnstatprod-bpf.o: src/vnstatprod.c $(BPF_SKEL) $(BPF_SKEL_V2)
	$(CC) $(CFLAGS) $(CPPFLAGS) -DVNSTATPRO_WITH_BPF -c -o $@ $<

src/collector/collector.o: src/collector/collector.c $(BPF_SKEL)
	$(CC) $(CFLAGS) $(CPPFLAGS) -DVNSTATPRO_WITH_BPF \
		-I src/collector -c -o $@ $<

src/collector/collector_v2.o: src/collector/collector_v2.c $(BPF_SKEL_V2)
	$(CC) $(CFLAGS) $(CPPFLAGS) -DVNSTATPRO_WITH_BPF \
		-I src/collector -c -o $@ $<

bpf: vnstatprod-bpf vnstatpro

vnstatprod-bpf: src/vnstatprod-bpf.o src/collector/collector.o \
                src/collector/collector_v2.o $(OBJ_COMMON)
	$(CC) $(CFLAGS) -o $@ $^ $(LDLIBS) -lbpf -lelf -lz

# ---------------------------------------------------------------------
# Dev / test helpers
# ---------------------------------------------------------------------
schema:
	@rm -f $(DB)
	sqlite3 $(DB) < src/db/schema_prog.sql
	@echo "--- tables in $(DB) ---"
	@sqlite3 $(DB) ".tables"

test: all
	@rm -f $(DB)
	./vnstatprod --db $(DB) --self 12345 67890
	./vnstatprod --db $(DB) --self 111 222
	./vnstatpro  --db $(DB) --list
	./vnstatpro  --db $(DB) --table day

collect: bpf
	sudo ./vnstatprod-bpf --db $(DB) --collect --flush 30 --seconds 60

bpftrace:
	sudo bpftrace src/collector/bpf/sock_bytes.bt

clean:
	rm -f vnstatprod vnstatpro vnstatprod-bpf \
	      src/*.o $(OBJ_COMMON) src/collector/collector.o \
	      src/collector/collector_v2.o \
	      $(BPF_OBJ) $(BPF_SKEL) $(BPF_OBJ_V2) $(BPF_SKEL_V2)

# Don't remove vmlinux.h on clean - it's expensive to regenerate
.PHONY: distclean
distclean: clean
	rm -f $(VMLINUX_H)
