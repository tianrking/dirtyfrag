# CVE-2026-43284 + CVE-2026-43500 Research Project

This repository is a clean CMake-based C research project for the Dirty Frag
vulnerability chain:

- `CVE-2026-43284`: xfrm-ESP Page-Cache Write.
- `CVE-2026-43500`: RxRPC Page-Cache Write.

The display name is **CVE-2026-43284 + CVE-2026-43500 Research Project**. The
CMake project identifier is `dirtyfrag`.

Dirty Frag belongs to the broad page-cache contamination family also associated
with Dirty Pipe and Copy Fail, but this project focuses on page-cache writes
through `struct sk_buff` fragment handling.

## Authorized Research Use

This repository contains a Linux local privilege-escalation PoC. Build,
analysis, and testing should happen only on systems you own or are explicitly
authorized to assess. PoC execution can contaminate page-cache state. After any
authorized lab run, clear page cache or reboot the system.

## Version Scope

The table below documents upstream kernel commit windows. Distribution kernels
may backport fixes, so real exposure must be validated against the vendor
kernel package and patch level.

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

## Build

All commands are run from the repository root:

```bash
cd /home/w0x7ce/Downloads/dm_candrive/dirtyfrag
```

### Debug

```bash
cmake --preset linux-debug
cmake --build --preset debug
```

Outputs:

```text
build/debug/dirtyfrag
build/debug/fcrypt-selftest
```

### Release

```bash
cmake --preset linux-release
cmake --build --preset release
```

Outputs:

```text
build/release/dirtyfrag
build/release/fcrypt-selftest
```

### Strict Warning Build

```bash
cmake --preset linux-debug-strict
cmake --build --preset debug-strict
```

This enables `DIRTYFRAG_WARNINGS_AS_ERRORS=ON` and is the recommended
pre-handoff build check.

## Test

The registered CTest entry is safe:

```bash
cmake --build --preset debug
ctest --preset debug
```

It runs only:

```text
fcrypt-selftest
```

Direct invocation:

```bash
./build/debug/fcrypt-selftest
```

Expected output:

```text
fcrypt self-test: ok
```

The self-test validates `fcrypt_user.c` only. It does not run kernel trigger
paths, modify system files, or contaminate page cache.

## Development Workflow

Recommended development loop:

```bash
cmake --preset linux-debug
cmake --build --preset debug
ctest --preset debug
```

After code changes:

```bash
cmake --build --preset debug
ctest --preset debug
```

Before handoff:

```bash
cmake --preset linux-debug-strict
cmake --build --preset debug-strict
ctest --preset debug
```

Clean all CMake build trees:

```bash
make distclean
```

or:

```bash
rm -rf build
```

## IDE and clangd

CMake presets enable:

```text
CMAKE_EXPORT_COMPILE_COMMANDS=ON
```

Generated files:

```text
build/debug/compile_commands.json
build/release/compile_commands.json
```

For clangd in the repository root:

```bash
ln -sf build/debug/compile_commands.json compile_commands.json
```

The symlink is ignored by `.gitignore`.

## CMake Targets and Options

Targets:

| Target | Output | Purpose |
| --- | --- | --- |
| `dirtyfrag` | `dirtyfrag` | Main PoC binary. |
| `fcrypt-selftest` | `fcrypt-selftest` | Safe fcrypt self-test tool. |
| `project-docs` | none | Prints documentation files. |

Options:

| Option | Default | Purpose |
| --- | --- | --- |
| `DIRTYFRAG_BUILD_POC` | `ON` | Build the main binary. |
| `DIRTYFRAG_BUILD_TOOLS` | `ON` | Build tools and tests. |
| `DIRTYFRAG_WARNINGS_AS_ERRORS` | `OFF` | Treat compiler warnings as errors. |

Custom build example:

```bash
cmake -S . -B build/custom -G Ninja \
  -DDIRTYFRAG_BUILD_POC=ON \
  -DDIRTYFRAG_BUILD_TOOLS=ON \
  -DDIRTYFRAG_WARNINGS_AS_ERRORS=ON
cmake --build build/custom
```

## Makefile Compatibility Wrapper

The root `Makefile` is only a compatibility wrapper around CMake presets. The
real build rules live in `CMakeLists.txt`.

```bash
make help
make configure
make build
make check
make docs
make clean
make distclean
```

Defaults:

```text
CMAKE_PRESET=linux-debug
BUILD_PRESET=debug
```

Release through Make:

```bash
make configure CMAKE_PRESET=linux-release
make build BUILD_PRESET=release
make check BUILD_PRESET=release
```

## Runtime Controls

The main PoC binary is `dirtyfrag`. After a Debug build it is located at
`build/debug/dirtyfrag`; after a Release build it is located at `build/release/dirtyfrag`.
It is a local privilege-escalation PoC and must be treated as a destructive
lab-only runtime artifact because successful runs can contaminate page-cache
state.

Use the binary only in an isolated, authorized environment with a recovery path
and cleanup plan.

### Command-Line Flags

Top-level flags parsed by `dirtyfrag.c`:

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

### Environment Variables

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

# Check current user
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
- whether the kernel package includes vendor backports for the two CVEs;
- loaded state of `esp4`, `esp6`, and `rxrpc`;
- unprivileged user namespace policy;
- selected branch mode, if any;
- pre-run marker state for `/usr/bin/su` and `/etc/passwd`;
- cleanup action performed after the run.

## Functional Modules

### `dirtyfrag.c`

Top-level chain wrapper.

- Parses top-level flags.
- Checks whether the process is already root.
- Appends `--corrupt-only` before calling branch entry points.
- Selects ESP/xfrm or RxRPC branch.
- Checks target-state markers.
- Handles the shared PTY bridge after a marker is observed.

### `esp_xfrm_branch.c`

ESP/xfrm branch for `CVE-2026-43284`.

- Creates user and network namespace context.
- Configures uid/gid mapping.
- Brings loopback up.
- Registers XFRM state.
- Processes target state in small chunks.
- Verifies the marker at `/usr/bin/su` offset `0x78`.

Important constants:

| Constant | Value |
| --- | --- |
| `TARGET_PATH` | `/usr/bin/su` |
| `PAYLOAD_LEN` | `192` |
| `ENTRY_OFFSET` | `0x78` |
| `ENC_PORT` | `4500` |

### `rxrpc_branch.c`

RxRPC fallback branch for `CVE-2026-43500`.

- Optionally prepares namespace context.
- Checks AF_RXRPC availability.
- Opens and maps the first page of the target.
- Runs fcrypt self-test.
- Searches session keys.
- Calls the RxRPC trigger helper.
- Validates resulting target-state layout.

### `rxrpc_trigger.c`

Low-level RxRPC/rxkad helper.

Public API:

```c
int rxrpc_trigger_decrypt_at(int target_fd,
        off_t splice_off,
        size_t splice_len,
        const uint8_t session_key[8]);
```

### `fcrypt_user.c`

User-space fcrypt helper.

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

### `tools/fcrypt_selftest.c`

Safe standalone test tool used by CTest.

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

- ESP marker: 8 bytes at `/usr/bin/su` offset `0x78`.
- RxRPC marker: `/etc/passwd` prefix matching `root::0:0`.

These markers identify local PoC state. They are not general-purpose
vulnerability or patch-status detectors.

## File Responsibility Table

| File | Purpose |
| --- | --- |
| `README.md` | Project entry, build instructions, usage controls, version scope. |
| `CMakeLists.txt` | Canonical CMake build definition. |
| `CMakePresets.json` | Debug, Release, and strict presets. |
| `Makefile` | CMake compatibility wrapper. |
| `.gitignore` | Ignores build outputs and local temporary files. |
| `dirtyfrag.h` | Declarations for the two main branch entries. |
| `dirtyfrag.c` | Top-level wrapper, marker checks, PTY bridge. |
| `esp_xfrm_branch.c` | ESP/xfrm branch implementation. |
| `rxrpc_branch.c` | RxRPC fallback orchestration. |
| `rxrpc_trigger.c` | RxRPC/rxkad trigger helper. |
| `rxrpc_trigger.h` | Public API for the RxRPC helper. |
| `fcrypt_user.c` | User-space fcrypt helper and key search. |
| `fcrypt_user.h` | Public API for fcrypt helper. |
| `tools/fcrypt_selftest.c` | Safe fcrypt self-test tool. |
| `docs/PROJECT_GUIDE.en.md` | Complete English manual. |
| `docs/PROJECT_GUIDE.zh-TW.md` | Complete Traditional Chinese manual. |

## Cleanup

After an authorized lab run, page-cache state may remain contaminated. Clear it
or reboot:

```bash
echo 3 > /proc/sys/vm/drop_caches
```

or:

```bash
reboot
```

Then verify that target file reads are normal again.

## Mitigation

Local module-blocking mitigation while waiting for vendor patches:

```bash
sh -c "printf 'install esp4 /bin/false\ninstall esp6 /bin/false\ninstall rxrpc /bin/false\n' > /etc/modprobe.d/dirtyfrag.conf; rmmod esp4 esp6 rxrpc 2>/dev/null; echo 3 > /proc/sys/vm/drop_caches; true"
```

Long-term mitigation is to update to a vendor kernel package that includes the
relevant backports or upstream fixes.

## Defensive Validation Signals

Useful host-side signals:

- kernel release and vendor backport status;
- loaded state of `esp4`, `esp6`, and `rxrpc`;
- unprivileged user namespace policy;
- presence or absence of the PoC markers;
- whether page cache was dropped or the host was rebooted after testing.

## Maintenance Notes

The project is intentionally minimal:

- no demo media;
- documentation only in English and Traditional Chinese;
- CMake is canonical;
- CTest covers the safe fcrypt self-test;
- strict build passes with warnings treated as errors.

Possible future non-behavioral refactors:

- extract `pty_bridge.c`;
- extract `log.h`;
- extract `config.h` and `config.c`;
- consolidate repeated cleanup paths with `goto cleanup`;
- add more fcrypt test vectors;
- add a callgraph document if needed.
