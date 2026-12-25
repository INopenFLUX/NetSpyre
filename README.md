# NetSpyre

NetSpyre is a C-based Linux networking inspection tool built on raw Netlink (`NETLINK_ROUTE`) sockets.
It queries kernel networking state and prints information for common RTNETLINK object types:

- `link`  → network interfaces
- `addr`  → IP addresses
- `route` → routing table entries
- `neigh` → neighbor/ARP table entries

## Features

- Uses low-level Netlink messaging (`sendto`/`recv`) directly in C
- Separate modules for each object family (`link`, `addr`, `route`, `neigh`)
- Simple CLI command dispatch from `main.c`
- Reusable Netlink send/receive helper layer in `src/netlink.c`

## Repository Layout

- `src/main.c` — CLI entry point and command dispatch
- `src/netlink.c` — generic Netlink request/receive helpers
- `src/link.c` — link request/parse logic
- `src/addr.c` — address request/parse logic
- `src/route.c` — route request/parse logic
- `src/neigh.c` — neighbor request/parse logic
- `include/*.h` — module interfaces and shared declarations
- `netlink_test` — binary/artifact currently present in repo root

## Requirements

- Linux (RTNETLINK is Linux-specific)
- C compiler (e.g., `gcc`)
- Sudo/root privileges for raw Netlink socket operations

## Build

Example build command from repository root:

```bash
gcc -Wall -Wextra -O2 -Iinclude src/*.c -o netspyre
```

## Usage

```bash
sudo ./netspyre [link | addr | route | neigh]
```

Examples:

```bash
sudo ./netspyre link
sudo ./netspyre addr
sudo ./netspyre route
sudo ./netspyre neigh
```

## How it works (high level)

1. `main.c` opens a raw Netlink socket with protocol `NETLINK_ROUTE`.
2. Socket is bound to the calling process PID.
3. Selected command sends an RTNETLINK request (`RTM_GET*`) via helper functions.
4. Response messages are received and validated (`NLMSG_OK`, `NLMSG_ERROR`).
5. Module-specific parsers print decoded kernel networking data.

## Hardware, ABI (System V AMD64, Linux x86-64), and OS Analysis

Empirical inspection of the compiled binaries (`build_debug`: `-O0 -g -fno-omit-frame-pointer`; `build_opt`: `-O2 -g -fno-omit-frame-pointer`) on Linux x86-64 (`gcc 13.3.0`) validating ELF layout, System V AMD64 calling conventions, Netlink binary alignment, compiler hardening, and kernel syscall behavior.

### 1. ELF Binary Layout & Dynamic Linking (`readelf`, `nm`)

| Property | Observed Value | Implication |
| :--- | :--- | :--- |
| Section headers | 38 sections (offset `0xc6b8`) | Standard GCC/ELF64 PIE layout |
| `.text` / `.rodata` | `0x20b6` (8,374 B) / `0x741` (1,857 B) | Minimal code and string footprint |
| `.data` / `.bss` | `0x10` (16 B) / `0x10` (16 B, `NOBITS`) | `.bss` shares offset `0x5010` with `.comment`; zero bytes on disk, zero-filled by kernel at load |
| DWARF v5 debug data | Sections 28–34 (26,760 B) | Unstripped debug build (`-g`); over half of the file size |
| `.plt` / `.plt.got` / `.plt.sec` | `0x180` / `0x10` / `0x170` | Intel CET / IBT indirect-branch tracking enabled |
| External dependency (`NEEDED`) | `libc.so.6` only | No `libnl`, `libmnl`, or `libpthread`; direct kernel messaging via raw Netlink sockets |
| Security flags (`FLAGS` / `FLAGS_1`) | `BIND_NOW` / `NOW PIE` | ASLR enabled; dynamic linker resolves all symbols eagerly before `main()` |
| RELRO layout | `.init_array`, `.fini_array`, `.dynamic`, `.got` contiguous (`0x5d08`–`0x6000`); no `.got.plt` | Full RELRO: GOT is mapped read-only prior to execution |
| Relocations | `JMPREL`: 552 B (`23` PLT entries @ 24 B); `RELA`: 216 B (`9` entries, `RELACOUNT=3` PIE relative) | Low dynamic-linking overhead at process startup |

**Symbol validation (`nm -n ./build_debug`):**
- **24 undefined (`U`) glibc symbols**, including socket/Netlink primitives (`socket`, `bind`, `sendto`, `recv`, `close`), formatting/memory helpers (`malloc`, `free`, `memset`, `memcpy@GLIBC_2.14`, `snprintf`, `printf`, `fprintf`, `puts`, `putchar`, `fwrite`, `perror`, `strcmp`), network helpers (`htonl`, `inet_ntop`, `if_indextoname`), runtime/process helpers (`getpid`, `exit`, `__libc_start_main@GLIBC_2.34`), and stack protection (`__stack_chk_fail@GLIBC_2.4`).
- **2 weak (`w`) ITM symbols**: `_ITM_deregisterTMCloneTable`, `_ITM_registerTMCloneTable`.
- All 14 project functions (plus `_init`, `_start`, `_fini`, and `main`) reside directly in `.text`.

### 2. System V AMD64 ABI & Netlink Wire Layout (`objdump -d -M intel -S ./build_opt`)

Disassembly of `netlink_send_helper` (address `0x2620`, `-O2` build) confirms exact register passing, macro expansion, struct packing, and compiler hardening:

- **Function prologue & calling convention:** Begins with `endbr64` (CET). All 6 integer arguments arrive in registers per the System V AMD64 ABI and are preserved across `malloc`/`__memset_chk`/`getpid` calls:
  - `edi` → `sock_fd` (spilled to `[rbp-0x54]`)
  - `esi` → `msg_type` (saved in `r15d`)
  - `edx` → `flags` (spilled to `[rbp-0x58]`)
  - `ecx` → `seq_num` (spilled to `[rbp-0x5c]`)
  - `r8` → `payload` (saved in `r13`)
  - `r9` → `payload_len` (saved in `r12`)
- **Netlink macro expansion (4-byte alignment):**
  - `NLMSG_SPACE(payload_len)` → `lea rbx, [r9+0x13]; and ebx, 0xfffffffc` (`payload_len + 16 + 3`, masked with `~3`).
  - `NLMSG_LENGTH(payload_len)` → `lea eax, [r12+0x10]` (`payload_len + 16`).
  - `NLMSG_DATA(nlh)` → `lea rdi, [r14+0x10]` (skips 16-byte `struct nlmsghdr`).
- **Heap layout of `struct nlmsghdr` (16 B at `r14`):** `+0x0` `nlmsg_len` (4 B), `+0x4` `nlmsg_type` (2 B), `+0x6` `nlmsg_flags` (2 B), `+0x8` `nlmsg_seq` (4 B), `+0xc` `nlmsg_pid` (4 B, return value of `getpid@plt`).
- **Stack layout of `struct sockaddr_nl` (12 B at `[rbp-0x44]`):** `+0x0` `nl_family = 0x10` (`AF_NETLINK`), followed by 10 zeroed bytes (`nl_pad`, `nl_pid = 0` targeting the kernel, `nl_groups = 0` unicast). Passed to `sendto@plt` with `r9d = 0xc` (12 B).
- **Compiler optimizations & hardening:**
  - **Cold-block splitting:** Allocation and `sendto` error paths jump out-of-line to `netlink_send_helper.cold` (`0x1353`), keeping the hot instruction path compact.
  - **`_FORTIFY_SOURCE`:** Bounds-checked `__memset_chk@plt` and `__memcpy_chk@plt` replace raw `memset`/`memcpy` with buffer length `rbx`.
  - **Stack canary:** Loaded from `fs:0x28` into `[rbp-0x38]` on entry and verified before `ret` (`__stack_chk_fail@plt` on mismatch).

### 3. OS Response & Syscall Analysis (`strace`)

Traced all four NetSpyre subcommands (`strace -tt -T ./build_opt <cmd> > /dev/null`) and compared syscall profiles against `iproute2` (`strace -c ip <cmd> > /dev/null`).

#### Request & Response Wire Validation

| Command | Request Type | Request Size (`NLMSG_HDRLEN + payload`) | `recvfrom` Chunks (bytes) | Entries Returned | `NLMSG_DONE` Delivery |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `link` | `RTM_GETLINK` | 32 B (`16 + 16`, `ifinfomsg`) | `3000`, `3832`, `20` | 4 interfaces (`lo`, `wlp1s0`, `virbr0`, `docker0`) | Separate `recvfrom` (20 B) |
| `addr` | `RTM_GETADDR` | 24 B (`16 + 8`, `ifaddrmsg`) | `628`, `20` | 8 addresses (4 IPv4, 4 IPv6) | Separate `recvfrom` (20 B) |
| `route` | `RTM_GETROUTE` | 28 B (`16 + 12`, `rtmsg`) | `1724`, `20` | 21 routes (13 IPv4, 8 IPv6) | Separate `recvfrom` (20 B) |
| `neigh` | `RTM_GETNEIGH` | 28 B (`16 + 12`, `ndmsg`) | `1672` | 20 neighbors (9 IPv4, 11 IPv6) | Coalesced into same `recvfrom` |

#### Syscall Count Comparison: NetSpyre vs. `iproute2`

| Command | NetSpyre Total Syscalls | `SIOCGIFNAME` Triplets (`socket`+`ioctl`+`close`) | NetSpyre `write()` Flushes | `ip` Total Syscalls | `ip` Kernel Time (`strace -c`) |
| :--- | :---: | :---: | :--- | :---: | :---: |
| `link` | 45 | 0 (0 extra syscalls) | 1 (`1183` B) | 125 | `0.000999 s` |
| `addr` | 68 | 8 (24 extra syscalls) | 1 (`1737` B) | 138 | `0.001186 s` |
| `route` | 108 | 21 (63 extra syscalls) | 2 (`4096` + `414` B) | 146 | `0.001066 s` |
| `neigh` | 103 | 20 (60 extra syscalls) | 1 (`4064` B) | 122 | `0.002001 s` |

*(Startup overhead for every NetSpyre invocation is 29 dynamic-linker/loader syscalls plus 9 socket/stdio/heap setup syscalls prior to `sendto`.)*

#### Key OS & Implementation Observations

1. **Per-entry `if_indextoname()` syscall amplification:** In `addr.c`, `route.c`, and `neigh.c`, `if_indextoname()` is invoked per entry rather than cached. On this system, glibc implements `if_indextoname()` by opening an `AF_UNIX` `SOCK_DGRAM|SOCK_CLOEXEC` socket, issuing `ioctl(SIOCGIFNAME)`, and closing the descriptor **every time**. This accounts for **24** (`addr`), **63** (`route`), and **60** (`neigh`) extra syscalls—all repeatedly resolving the same 4 interfaces (`lo`, `wlp1s0`, `virbr0`, `docker0`). By contrast, `link.c` extracts `IFLA_IFNAME` directly from the `RTM_NEWLINK` attribute stream and incurs **0** extra syscalls.
2. **Comparison with `iproute2`:** NetSpyre executes fewer total syscalls across all four commands because it performs no `setsockopt`, `capget`/`capset`, `prctl`, or `getsockname` configuration calls. However, `iproute2` executes **zero** `SIOCGIFNAME` `ioctl`s—showing its advantage at scale on hosts with large routing or neighbor tables.
3. **Redundant `getpid()` syscalls:** `getpid()` executes twice per run (once in `main.c` for `bind()`, once in `netlink_send_helper()` for `nlh->nlmsg_pid`). Modern glibc does not cache PIDs, so each call crosses into kernel space (`14–96 µs` under `strace`).
4. **Heap arena & entropy initialization:** The small `malloc()` in `netlink_send_helper()` triggers `getrandom(..., 8, GRND_NONBLOCK)` and a `brk()` expansion (`0x21000` = 132 KiB heap arena) to allocate a 24–32 B Netlink request header.
5. **Stdio buffering behavior:** With stdout redirected to `/dev/null`, glibc's `ioctl(1, TCGETS)` returns `-ENOTTY`, switching stdout to full buffering (4,096 B). `route` therefore emits two `write()` calls (`4096` + `414` B) instead of one.
6. **Privilege validation:** All four read-only `RTM_GET*` dumps succeeded **without `sudo`**, confirming that `CAP_NET_ADMIN` is not required for standard `NETLINK_ROUTE` inspection queries on this kernel.

## Performance Analysis and Benchmarking

Measured across 50-run repetitions (`perf stat -r 50`) on an Intel hybrid x86-64 CPU (P-core `cpu_core` pinned via `taskset -c 0` and unpinned default scheduler / `cpu_atom`), with stdout redirected to `/dev/null` to isolate runtime and kernel costs from terminal rendering. Memory safety and cache behavior were verified via Valgrind Memcheck and Cachegrind (`build_debug` for Memcheck, `build_opt` for `perf` and Cachegrind).

### 1. NetSpyre (`build_opt`): Unpinned vs. P-Core Pinned (`perf stat -r 50`)

| Command | Unpinned Elapsed | P-Core Elapsed (`cpu 0`) | P-Core Speedup | `task-clock` (P-Core) | P-Core Cycles | P-Core Freq | P-Core Instructions | IPC | Branch Miss | Page Faults |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `addr` | `1.25 ms` (±2.29%) | `0.76 ms` (±6.30%) | `1.64×` | `0.37 ms` | `897,608` | `2.4 GHz` | `994,250` | `1.1` | `2.8%` | `66` |
| `link` | `1.13 ms` (±3.46%) | `0.45 ms` (±4.31%) | `2.51×` | `0.23 ms` | `913,590` | `4.0 GHz` | `963,981` | `1.1` | `3.0%` | `66` |
| `route` | `1.60 ms` (±1.83%) | `0.48 ms` (±2.51%) | `3.34×` | `0.24 ms` | `1,040,775` | `4.3 GHz` | `1,241,219` | `1.2` | `2.4%` | `66` |
| `neigh` | `1.52 ms` (±2.05%) | `0.46 ms` (±3.70%) | `3.30×` | `0.24 ms` | `975,604` | `4.0 GHz` | `1,171,527` | `1.2` | `2.4%` | `66` |

*(Across all runs: `0` context switches and `0` CPU migrations per invocation. Unpinned `route` split execution across both core types—`67.24%` `cpu_core` and `32.76%` `cpu_atom`—explaining the higher variance when unpinned.)*

### 2. Head-to-Head Comparison: NetSpyre (`build_opt`) vs. `iproute2` (`ip`)

#### P-Core Pinned (`sudo taskset -c 0 perf stat -r 50`)

| Command | Metric | NetSpyre | `iproute2` | NetSpyre Advantage |
| :--- | :--- | :---: | :---: | :--- |
| `addr` | Elapsed Time | `0.76 ms` (±6.30%) | `1.10 ms` (±15.78%) | `1.44×` faster |
| | Instructions | `994,250` | `2,454,790` | `59.5%` fewer |
| | CPU Cycles | `897,608` | `2,041,335` | `56.0%` fewer |
| | Page Faults | `66` | `131` | `49.6%` fewer |
| `link` | Elapsed Time | `0.45 ms` (±4.31%) | `0.68 ms` (±4.32%) | `1.51×` faster |
| | Instructions | `963,981` | `2,299,023` | `58.1%` fewer |
| | CPU Cycles | `913,590` | `1,835,498` | `50.2%` fewer |
| | Page Faults | `66` | `130` | `49.2%` fewer |
| `route` | Elapsed Time | `0.48 ms` (±2.51%) | `0.64 ms` (±4.50%) | `1.33×` faster |
| | Instructions | `1,241,219` | `2,224,238` | `44.2%` fewer |
| | CPU Cycles | `1,040,775` | `1,783,746` | `41.7%` fewer |
| | Page Faults | `66` | `127` | `48.0%` fewer |
| `neigh` | Elapsed Time | `0.46 ms` (±3.70%) | `0.62 ms` (±4.24%) | `1.35×` faster |
| | Instructions | `1,171,527` | `2,254,530` | `48.0%` fewer |
| | CPU Cycles | `975,604` | `1,782,041` | `45.3%` fewer |
| | Page Faults | `66` | `129` | `48.8%` fewer |

#### Unpinned Default Scheduler (`sudo perf stat -r 50`)

| Command | NetSpyre Elapsed | `iproute2` Elapsed | Speedup |
| :--- | :---: | :---: | :---: |
| `addr` | `1.25 ms` | `2.21 ms` | `1.77×` faster |
| `link` | `1.13 ms` | `2.29 ms` | `2.04×` faster |
| `route` | `1.60 ms` | `1.88 ms` | `1.18×` faster |
| `neigh` | `1.52 ms` | `2.20 ms` | `1.45×` faster |

### 3. TopdownL1 Microarchitectural Profile (P-Core `cpu 0`)

| Metric | NetSpyre (`addr`/`link`/`route`/`neigh`) | `iproute2` (`addr`/`link`/`route`/`neigh`) |
| :--- | :---: | :---: |
| Frontend Bound | `46.0%–47.7%` | `40.9%–42.1%` |
| Backend Bound | `19.9%–22.3%` | `20.4%–23.4%` |
| Bad Speculation | `9.5%–10.2%` | `13.1%–14.1%` |
| Retiring | `20.7%–23.4%` | `22.3%–23.6%` |

### 4. Unpinned Hardware Cache Counters (`cpu_atom`, explicit `-e` run)

| Command | `task-clock` | Elapsed | `cache-references` | `cache-misses` | Miss Rate |
| :--- | :---: | :---: | :---: | :---: | :---: |
| `addr` | `0.62 ms` | `1.37 ms` | `22,605` | `4,109` | `18.2%` (±10.41%) |
| `link` | `0.54 ms` | `1.23 ms` | `23,842` | `2,490` | `10.4%` (±14.41%) |
| `neigh` | `0.72 ms` | `1.59 ms` | `21,619` | `3,891` | `18.0%` (±12.61%) |
| `route` | `0.57 ms` | `1.22 ms` | `24,302` | `3,880` | `16.0%` (±12.37%) |

*(High miss-rate variance reflects unpinned scheduling across hybrid E-cores and short `<1 ms` execution windows.)*

### 5. Memory Safety & Heap Audit (`valgrind --leak-check=full --track-origins=yes ./build_debug`)

| Command | Heap Usage | Total Allocated | Breakdown | In Use at Exit | Errors |
| :--- | :---: | :---: | :--- | :---: | :---: |
| `link` | 2 allocs, 2 frees | `4,128 B` | `4,096 B` (`stdout`) + `32 B` (`RTM_GETLINK`) | `0 B` | `0` |
| `addr` | 2 allocs, 2 frees | `4,120 B` | `4,096 B` (`stdout`) + `24 B` (`RTM_GETADDR`) | `0 B` | `0` |
| `route` | 2 allocs, 2 frees | `4,124 B` | `4,096 B` (`stdout`) + `28 B` (`RTM_GETROUTE`) | `0 B` | `0` |
| `neigh` | 2 allocs, 2 frees | `4,124 B` | `4,096 B` (`stdout`) + `28 B` (`RTM_GETNEIGH`) | `0 B` | `0` |

### 6. Cachegrind Simulation (`valgrind --tool=cachegrind --cache-sim=yes ./build_opt`)

| Command | `I refs` (User) | `I1` / `LLi` Misses | `I1` / `LLi` Rate | `D refs` (`rd` + `wr`) | `D1` Misses (Rate) | `LLd` Misses (Rate) | Overall `LL` Rate |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `addr` | `265,203` | `1,457` / `1,449` | `0.55%` / `0.55%` | `107,857` (`52,485` + `55,372`) | `2,086` (`1.9%`) | `1,723` (`1.6%`) | `0.9%` |
| `link` | `271,222` | `1,569` / `1,559` | `0.58%` / `0.57%` | `119,697` (`50,348` + `69,349`) | `2,123` (`1.8%`) | `1,748` (`1.5%`) | `0.8%` |
| `neigh` | `316,858` | `1,477` / `1,471` | `0.47%` / `0.46%` | `116,021` (`66,708` + `49,313`) | `2,126` (`1.8%`) | `1,757` (`1.5%`) | `0.7%` |
| `route` | `337,672` | `1,458` / `1,451` | `0.43%` / `0.43%` | `135,508` (`68,095` + `67,413`) | `2,140` (`1.6%`) | `1,767` (`1.3%`) | `0.7%` |

*(Valgrind adjusted simulated L3 associativity from `8` to `12` for the 12 MiB / 64 B cache geometry; this does not affect the cold-miss pattern.)*

### Key Performance & Microarchitectural Observations

1. **Minimal process footprint (`66` vs. `127–131` page faults):** Linking only `libc.so.6` keeps NetSpyre at a flat `66` minor page faults per invocation—roughly half of `iproute2`—and `0` bytes leaked with `0` uninitialized reads under `--track-origins=yes`.
2. **Exact heap accounting:** Valgrind's `2` allocations match `4,096 B` (glibc's `stdout` buffer) plus the exact `NLMSG_SPACE` request size (`24 B` `addr`, `28 B` `route`/`neigh`, `32 B` `link`) from `malloc()` in `netlink_send_helper()`. Replacing that `malloc`/`free` with a small stack buffer removes the only project-owned heap allocation.
3. **DVFS explains `addr`'s apparent P-core wall-time outlier:** On CPU 0, `addr` used the **fewest CPU cycles** (`897,608`) of all four commands, yet reported longer wall time (`0.76 ms`) and `task-clock` (`0.37 ms`) than `route` (`0.48 ms` / `0.24 ms`) and `neigh` (`0.46 ms` / `0.24 ms`). The core ran at `2.4 GHz` during `addr` vs. `4.0–4.3 GHz` during the other runs—confirming that short sub-millisecond benchmarks are sensitive to CPU frequency ramp-up.
4. **User-space vs. kernel-mode instruction split (connecting Part 1 & Part 2):** Comparing Cachegrind's user-space `I refs` against P-core `perf` total instructions shows **~72%–73% of instructions execute in kernel mode** across all subcommands (e.g., `link`: `271k` user / `964k` total; `route`: `338k` user / `1.24M` total). Moving from `link` (`0` `SIOCGIFNAME` triplets) to `route` (`21` triplets = `63` extra syscalls) adds ~`66k` user instructions but ~`211k` kernel instructions—quantifying the cost of uncached `if_indextoname()` calls.
5. **Hidden `memset(out_buffer, 0, 16384)` write overhead visible in Cachegrind:** `link` executes fewer instructions (`271k` vs. `338k`) and fewer data reads (`50k` vs. `68k`) than `route`, yet performs **more data writes** (`69,349` vs. `67,413`). Similarly, `addr` produces less than half the stdout of `neigh` (`1,737 B` vs. `4,064 B`) yet performs `6,059` more writes (`55,372` vs. `49,313`). This correlates directly with `netlink_receive_helper()` zeroing all `16,384 B` before every `recv()` call (`3` calls for `link`, `2` for `addr`/`route`, `1` for `neigh`).
6. **Frontend-bound uniform profile & cold instruction cache:** All four subcommands sit tightly at `46.0%–47.7%` Frontend Bound (with lower Bad Speculation than `iproute2`: `9.5%–10.2%` vs. `13.1%–14.1%`). In Cachegrind's cold-cache model, `I1` misses nearly equal `LLi` misses (`1,457` vs. `1,449` in `addr`), indicating compulsory cold misses with virtually no capacity/conflict evictions. Under real repeated `perf stat` runs, pages are warm in DRAM/L3, so the `~47%` Frontend Bound figure reflects cold instruction-fetch/decode and post-syscall frontend stalls rather than full DRAM round-trips for every miss.
7. **Sequential spatial locality in parsing:** Out of `108k–136k` user-space data accesses, only `1,723–1,767` cache lines (`~110–113 KiB`) miss `LLd`, confirming that stack-resident buffers and sequential `rtattr` traversal stay cache-friendly.
8. **Hybrid CPU scheduling effect:** Default unpinned runs frequently land on E-cores (`cpu_atom`, `1.5–2.1 GHz`, IPC `0.8–0.9`, branch miss `3.8%–4.6%`), making `taskset` pinning essential for reproducible benchmarking. Note also that `elapsed` is consistently ~`2×` `task-clock` (`0.45–0.76 ms` vs. `0.23–0.37 ms`) because short CLI workloads include process launch/teardown latency outside the active `task-clock` window.

## Notes

- Current CLI commands are strict and positional: one command argument is required.
- This project is focused on inspection/query behavior (not configuration changes).
- Spelling in some function names (for example `recieve_*`) follows current source as-is.

## Output

The following screenshots demonstrate the NetSpyre commands and their parsed kernel networking information.

<table>
  <tr>
    <td align="center" valign="top">
      <strong>Network Interfaces</strong><br>
      <code>sudo ./netspyre link</code><br><br>
      <img src="Output/link.png" alt="NetSpyre link command output" width="720">
    </td>
    <td align="center" valign="top">
      <strong>IP Addresses</strong><br>
      <code>sudo ./netspyre addr</code><br><br>
      <img src="Output/addr.png" alt="NetSpyre addr command output" width="720">
    </td>
  </tr>
  <tr>
    <td align="center" valign="top">
      <strong>Routing Table</strong><br>
      <code>sudo ./netspyre route</code><br><br>
      <img src="Output/route.png" alt="NetSpyre route command output" width="720">
    </td>
    <td align="center" valign="top">
      <strong>Neighbor Table</strong><br>
      <code>sudo ./netspyre neigh</code><br><br>
      <img src="Output/neigh.png" alt="NetSpyre neigh command output" width="720">
    </td>
  </tr>
</table>