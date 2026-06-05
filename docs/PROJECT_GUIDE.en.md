# CVE-2026-43284 + CVE-2026-43500 Project Guide

This document is the complete English project manual for the
**CVE-2026-43284 + CVE-2026-43500 Research Project**. It covers purpose,
structure, build workflow, development workflow, test workflow, runtime
controls, file responsibilities, safety rules, cleanup, affected version scope,
and maintenance guidance.

> Important: this repository contains a Linux local privilege-escalation PoC.
> Analyze and test it only on systems you own or are explicitly authorized to
> assess. PoC execution can contaminate page-cache state. After any authorized
> lab run, clear page cache or reboot the system.

## Project Purpose

This is a C research project for studying the Dirty Frag vulnerability chain
and organizing the PoC into maintainable modules:

- `CVE-2026-43284`: ESP/xfrm Page-Cache Write branch;
- `CVE-2026-43500`: RxRPC/rxkad Page-Cache Write fallback branch;
- top-level branch selection and marker checks;
- user-space fcrypt helper logic;
- PTY bridge logic;
- canonical CMake build system;
- safe CTest entry for fcrypt self-testing;
- complete English and Traditional Chinese documentation.

The build system is portable across CMake generators and CPU architectures.
The runtime PoC itself is Linux-specific because it depends on Linux kernel APIs
and Linux UAPI headers.

## Version Scope

The ranges below describe upstream kernel commit windows. Distribution kernels
may backport fixes, so verify real exposure against the vendor kernel package.

| CVE | Component | In-scope upstream range | Fixed by upstream mainline commit |
| --- | --- | --- | --- |
| `CVE-2026-43284` | xfrm-ESP Page-Cache Write | from `cac2661c53f3` on 2017-01-17 up to, but not including, `f4c50a4034e6` on 2026-05-05 | `f4c50a4034e6` |
| `CVE-2026-43500` | RxRPC Page-Cache Write | from `2dc334f1a63a` on 2023-06-08 up to, but not including, `aa54b1d27fe0` on 2026-05-10 | `aa54b1d27fe0` |

Recorded tested distribution examples:

- Ubuntu 24.04.4: `6.17.0-23-generic`
- RHEL 10.1: `6.12.0-124.49.1.el10_1.x86_64`
- openSUSE Tumbleweed: `7.0.2-1-default`
- CentOS Stream 10: `6.12.0-224.el10.x86_64`
- AlmaLinux 10: `6.12.0-124.52.3.el10_1.x86_64`
- Fedora 44: `6.19.14-300.fc44.x86_64`

## Repository Layout

```text
dirtyfrag/
├── README.md
├── CMakeLists.txt
├── CMakePresets.json
├── Makefile
├── .gitignore
├── dirtyfrag.h
├── dirtyfrag.c
├── esp_xfrm_branch.c
├── rxrpc_branch.c
├── rxrpc_trigger.c
├── rxrpc_trigger.h
├── fcrypt_user.c
├── fcrypt_user.h
├── docs/
│   ├── PROJECT_GUIDE.en.md
│   └── PROJECT_GUIDE.zh-TW.md
└── tools/
    └── fcrypt_selftest.c
```

## Requirements

Recommended environment:

- Linux;
- CMake 3.20 or newer;
- Ninja;
- GCC or Clang;
- Linux UAPI headers;
- CTest, usually installed with CMake;
- optional: clangd, VS Code, CLion, or another CMake-aware IDE.

Check the toolchain:

```bash
cmake --version
ninja --version
cc --version
```

## Standard Build

All commands are run from the project root.

### Debug Build

```bash
cmake --preset linux-debug
cmake --build --preset debug
```

Generated directory:

```text
build/debug/
```

Main outputs:

```text
build/debug/dirtyfrag
build/debug/fcrypt-selftest
```

### Release Build

```bash
cmake --preset linux-release
cmake --build --preset release
```

Generated directory:

```text
build/release/
```

Main outputs:

```text
build/release/dirtyfrag
build/release/fcrypt-selftest
```

### Strict Build

```bash
cmake --preset linux-debug-strict
cmake --build --preset debug-strict
```

This preset enables:

```text
DIRTYFRAG_WARNINGS_AS_ERRORS=ON
```

Use it before handing off changes to verify that compiler warnings remain
clean.

## Testing

CTest currently registers one safe test:

```bash
cmake --build --preset debug
ctest --preset debug

cmake --build --preset release
ctest --preset release
```

Registered test:

```text
fcrypt-selftest
```

This test validates only the user-space logic in `fcrypt_user.c`. It does not
exercise kernel trigger paths, modify system files, or contaminate page cache.

Direct invocation:

```bash
./build/debug/fcrypt-selftest
```

Expected output:

```text
fcrypt self-test: ok
```

## Development Workflow

Recommended loop:

```bash
cmake --preset linux-debug
cmake --build --preset debug
ctest --preset debug
```

After source edits:

```bash
cmake --build --preset debug
ctest --preset debug
```

Before a handoff or commit:

```bash
cmake --preset linux-debug-strict
cmake --build --preset debug-strict
ctest --preset debug
```

Remove all build trees:

```bash
rm -rf build
```

or:

```bash
make distclean
```

## IDE and clangd

The presets enable:

```text
CMAKE_EXPORT_COMPILE_COMMANDS=ON
```

After configuration, CMake generates:

```text
build/debug/compile_commands.json
build/release/compile_commands.json
```

If clangd expects the database in the repository root:

```bash
ln -sf build/debug/compile_commands.json compile_commands.json
```

The root `compile_commands.json` symlink is ignored by `.gitignore`.

## CMake Targets and Options

### Targets

| Target | Output | Purpose |
| --- | --- | --- |
| `dirtyfrag` | `dirtyfrag` | Main PoC binary. |
| `fcrypt-selftest` | `fcrypt-selftest` | Safe fcrypt self-test tool. |
| `project-docs` | none | Prints the documentation index. |

### Options

| Option | Default | Purpose |
| --- | --- | --- |
| `DIRTYFRAG_BUILD_POC` | `ON` | Build the main binary. |
| `DIRTYFRAG_BUILD_TOOLS` | `ON` | Build support tools and tests. |
| `DIRTYFRAG_WARNINGS_AS_ERRORS` | `OFF` | Treat warnings as errors. |

Custom configuration example:

```bash
cmake -S . -B build/custom -G Ninja \
  -DDIRTYFRAG_BUILD_POC=ON \
  -DDIRTYFRAG_BUILD_TOOLS=ON \
  -DDIRTYFRAG_WARNINGS_AS_ERRORS=ON
cmake --build build/custom
```

## Makefile Compatibility Wrapper

The root `Makefile` is a compatibility wrapper around CMake presets. The real
build rules live in `CMakeLists.txt`.

```bash
make help
make configure
make build
make check
make docs
make clean
make distclean
```

Default preset values:

```text
CMAKE_PRESET=linux-debug
BUILD_PRESET=debug
```

Release through the wrapper:

```bash
make configure CMAKE_PRESET=linux-release
make build BUILD_PRESET=release
make check BUILD_PRESET=release
```

## Main Program: `dirtyfrag`

Source file: `dirtyfrag.c`.

Built binary locations:

```text
build/debug/dirtyfrag
build/release/dirtyfrag
```

`dirtyfrag` is a local privilege-escalation PoC runtime artifact. It should only be
used in an isolated, authorized lab with a recovery path and cleanup plan.

### Command-Line Flags

Top-level flags:

| Flag | Effect |
| --- | --- |
| `-h`, `--help` | Print runtime controls and exit without running a branch. |
| `-v`, `--verbose` | Keep detailed branch output visible. |
| `--force-esp` | Select only the ESP/xfrm branch. |
| `--force-rxrpc` | Select only the RxRPC branch. |

Internal compatibility flag:

| Flag | Effect |
| --- | --- |
| `--corrupt-only` | Added by the wrapper so branch code stops after its target-state stage. |

### Pre-Run System Checks

Before running the PoC, record the lab environment state:

```bash
# Record kernel version and distribution
uname -r
cat /etc/os-release

# Check if vulnerable kernel modules are loaded
lsmod | grep -E 'esp4|esp6|rxrpc'

# Check unprivileged user namespace policy
cat /proc/sys/kernel/unprivileged_userns_clone 2>/dev/null || echo "N/A"
cat /proc/sys/user/max_user_namespaces 2>/dev/null || echo "N/A"

# Record pre-run marker state
xxd -l 16 -s 0x78 /usr/bin/su 2>/dev/null || echo "/usr/bin/su not found"
head -c 32 /etc/passwd

# Check current user (must be unprivileged)
id
```

### Runtime-Control Inspection

Use the help entry to inspect supported controls without entering a branch:

```bash
./build/debug/dirtyfrag --help
```

Behavior notes for authorized lab analysis:

- default branch selection starts with the ESP/xfrm branch and can fall back to the RxRPC branch if the ESP marker is not visible;
- `--force-esp` restricts branch selection to ESP/xfrm;
- `--force-rxrpc` restricts branch selection to RxRPC/rxkad;
- `-v` or `DIRTYFRAG_VERBOSE=1` keeps branch diagnostics visible;
- the wrapper appends `--corrupt-only` internally so marker checks and final PTY handling remain centralized.

The documentation intentionally describes controls, state checks, cleanup, and defensive validation rather than copy-paste attack execution sequences.

### Post-Run Verification

After a successful run, verify the result:

```bash
# Check if su was patched (ESP branch)
xxd -l 16 -s 0x78 /usr/bin/su
# Should show 31 ff 31 f6 31 c0 b0 6a at offset 0x78

# Check if passwd was patched (RxRPC branch)
head -1 /etc/passwd
# Should show: root::0:0:...

# Independent verification via NSS
getent passwd root
```

### Post-Run Cleanup

After any authorized lab run, restore system state:

```bash
# Clear page cache to remove contaminated pages
echo 3 | sudo tee /proc/sys/vm/drop_caches

# Or reboot the system for a full clean state
sudo reboot

# After cleanup, verify target files read normally
xxd -l 16 -s 0x78 /usr/bin/su
head -1 /etc/passwd
```

### Recommended Lab Notes

Record the following before and after any PoC run:

- exact kernel release and distribution package version;
- vendor backport status for both CVEs;
- loaded state of `esp4`, `esp6`, and `rxrpc`;
- unprivileged user namespace policy;
- selected branch mode, if any;
- pre-run marker state for `/usr/bin/su` and `/etc/passwd`;
- cleanup action performed after the run.

## ESP/xfrm Branch

Source file: `esp_xfrm_branch.c`.

Responsibilities:

- create user and network namespace context;
- configure uid/gid mapping;
- bring loopback up;
- register XFRM state;
- process target state in small chunks;
- verify the expected marker at `/usr/bin/su` offset `0x78`.

Relevant constants:

| Constant | Value | Meaning |
| --- | --- | --- |
| `TARGET_PATH` | `/usr/bin/su` | ESP branch target path. |
| `PAYLOAD_LEN` | `192` | Embedded ELF payload length. |
| `ENTRY_OFFSET` | `0x78` | Entry and marker offset. |
| `ENC_PORT` | `4500` | ESP-in-UDP related port. |

Public entry:

```c
int dirtyfrag_esp_branch_main(int argc, char **argv);
```

## RxRPC/rxkad Branch

Source file: `rxrpc_branch.c`.

Responsibilities:

- optionally prepare namespace context;
- check AF_RXRPC availability;
- open and map the first page of the target;
- check whether target state already exists;
- read three 8-byte windows;
- run fcrypt self-test;
- search three session keys;
- call the RxRPC trigger helper in order;
- sanity-check resulting target state;
- include a standalone PTY bridge path when invoked outside the wrapper flow.

Public entry:

```c
int dirtyfrag_rxrpc_branch_main(int argc, char **argv);
```

## RxRPC Trigger Helper

Source file: `rxrpc_trigger.c`.

Header: `rxrpc_trigger.h`.

Public API:

```c
int rxrpc_trigger_decrypt_at(int target_fd,
        off_t splice_off,
        size_t splice_len,
        const uint8_t session_key[8]);
```

Responsibilities:

- build an rxrpc token;
- create AF_RXRPC client state;
- create a plain UDP fake server;
- handle the minimal challenge/response exchange;
- compute rxkad checksum fields;
- send data assembled from a header and target window;
- clean up sockets and temporary key state.

## fcrypt Helper

Source file: `fcrypt_user.c`.

Header: `fcrypt_user.h`.

Responsibilities:

- initialize fcrypt S-box tables;
- implement user-space fcrypt decrypt;
- provide self-test;
- provide key-search helper;
- evaluate caller-provided plaintext predicates.

Public API:

```c
void fcrypt_init(void);
int fcrypt_selftest(void);
int fcrypt_find_key(const uint8_t ciphertext[8],
        uint64_t max_iters,
        fcrypt_plaintext_check_fn check,
        uint8_t key_out[8],
        uint8_t plaintext_out[8],
        uint64_t seed_init,
        const char *label);
```

## `fcrypt-selftest` Tool

Source file: `tools/fcrypt_selftest.c`.

Responsibilities:

- call `fcrypt_selftest()`;
- print the result;
- serve as the safe CTest entry.

## Environment Variables

| Variable | Parsed by | Effect |
| --- | --- | --- |
| `DIRTYFRAG_VERBOSE` | `dirtyfrag.c`, `esp_xfrm_branch.c` | Enables verbose mode. |
| `DIRTYFRAG_CORRUPT_ONLY` | `rxrpc_branch.c` | Same intent as `--corrupt-only` for the RxRPC branch. |
| `POC_TARGET_FILE` | `rxrpc_branch.c` | Overrides the default RxRPC target path. |
| `POC_UNSHARE` | `rxrpc_branch.c` | Requests namespace setup in the RxRPC branch. |
| `POC_NO_UNSHARE` | `rxrpc_branch.c` | Suppresses namespace setup in the RxRPC branch. |
| `LPE_MAX_ITERS` | `rxrpc_branch.c` | Caps fcrypt key-search iterations. |
| `LPE_SEED` | `rxrpc_branch.c` | Sets the fcrypt key-search seed. |
| `LPE_AUTO_VERIFY` | `rxrpc_branch.c` | Enables non-interactive verification in standalone bridge mode. |

## Control Flow

```text
main(dirtyfrag.c)
  |
  +-- parse flags/env
  |
  +-- already root?
  |     `-- yes: exec /bin/bash
  |
  +-- append --corrupt-only
  |
  +-- branch selection
  |     |
  |     +-- --force-esp
  |     |     `-- dirtyfrag_esp_branch_main()
  |     |
  |     +-- --force-rxrpc
  |     |     `-- dirtyfrag_rxrpc_branch_main()
  |     |
  |     `-- default
  |           +-- dirtyfrag_esp_branch_main()
  |           `-- if ESP marker absent: dirtyfrag_rxrpc_branch_main()
  |
  +-- check markers
  |
  `-- marker present?
        +-- yes: run_root_pty()
        `-- no: print failure
```

## Marker Model

The wrapper uses PoC-specific markers:

- ESP marker: 8 bytes at `/usr/bin/su` offset `0x78`;
- RxRPC marker: `/etc/passwd` prefix matching `root::0:0`.

These markers indicate expected local PoC state. They are not general-purpose
vulnerability or patch-status detectors.

## File Responsibility Table

| File | Purpose |
| --- | --- |
| `README.md` | Project entry and documentation index. |
| `CMakeLists.txt` | Canonical CMake build definition. |
| `CMakePresets.json` | Debug, Release, and strict presets. |
| `Makefile` | Compatibility wrapper around CMake. |
| `.gitignore` | Ignores build outputs and local temporary files. |
| `dirtyfrag.h` | Declarations for the two main branch entries. |
| `dirtyfrag.c` | Top-level wrapper, marker checks, PTY bridge. |
| `esp_xfrm_branch.c` | ESP/xfrm branch implementation. |
| `rxrpc_branch.c` | RxRPC fallback orchestration. |
| `rxrpc_trigger.c` | RxRPC/rxkad trigger helper. |
| `rxrpc_trigger.h` | Public API for the trigger helper. |
| `fcrypt_user.c` | User-space fcrypt helper and key search. |
| `fcrypt_user.h` | Public API for fcrypt helper. |
| `tools/fcrypt_selftest.c` | Safe fcrypt self-test tool. |
| `docs/PROJECT_GUIDE.en.md` | Complete English manual. |
| `docs/PROJECT_GUIDE.zh-TW.md` | Complete Traditional Chinese manual. |

## Safety and Cleanup

Dirty Frag affects page-cache state. Even if bytes on disk are not directly
written, later readers can observe contaminated cached data.

After an authorized lab run:

- clear page cache;
- or reboot;
- verify target file reads after cleanup;
- if validating mitigation, confirm relevant modules are blocked.

Defensive validation signals:

- kernel release and vendor backport status;
- loaded state of `esp4`, `esp6`, and `rxrpc`;
- unprivileged user namespace policy;
- presence or absence of the PoC markers;
- whether the host was rebooted or page cache was dropped after testing.

## Maintenance Notes

The project is now intentionally minimal:

- no demo media;
- no extra language documentation beyond English and Traditional Chinese;
- CMake is canonical;
- CTest covers the safe fcrypt self-test;
- strict build passes with warnings treated as errors.

Non-behavioral improvements that can still be made:

- extract `pty_bridge.c`;
- extract `log.h`;
- extract `config.h` and `config.c`;
- consolidate repeated cleanup paths with `goto cleanup`;
- add more fcrypt test vectors;
- add a callgraph document if needed.
