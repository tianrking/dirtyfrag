# CVE-2026-43284 + CVE-2026-43500 專案完整指南

本文件是 **CVE-2026-43284 + CVE-2026-43500 Research Project** 的完整繁體中文專案手冊，涵蓋專案目的、目錄結構、編譯流程、開發流程、測試流程、執行控制、檔案職責、安全規則、清理方式、適用版本範圍與維護建議。

> 重要：本專案包含 Linux 本機提權 PoC。請只在你擁有或明確授權的系統上分析與測試。PoC 執行可能污染 page cache 狀態；任何授權實驗結束後，都必須清理 page cache 或重新開機。

## 專案目的

本專案是用於研究 Dirty Frag 漏洞鏈的 C 專案，並將 PoC 整理成可維護的模組：

- `CVE-2026-43284`：ESP/xfrm Page-Cache Write 分支；
- `CVE-2026-43500`：RxRPC/rxkad Page-Cache Write fallback 分支；
- 頂層分支選擇與 marker 檢查；
- 使用者態 fcrypt 輔助邏輯；
- PTY bridge 邏輯；
- 標準 CMake 建置系統；
- 安全的 CTest fcrypt 自測；
- 完整英文與繁體中文文件。

建置系統可跨 CMake 產生器與 CPU 架構使用。PoC 執行本身依賴 Linux 核心 API 與 Linux UAPI 標頭，因此執行目標仍然是 Linux。

## 適用版本範圍

下列範圍描述的是 upstream kernel commit window。各發行版核心可能 backport 修補，因此實際暴露狀態必須依 vendor kernel package 與修補版本確認。

| CVE | 元件 | upstream 影響範圍 | upstream mainline 修補 commit |
| --- | --- | --- | --- |
| `CVE-2026-43284` | xfrm-ESP Page-Cache Write | 自 2017-01-17 的 `cac2661c53f3` 起，到 2026-05-05 的 `f4c50a4034e6` 前為止 | `f4c50a4034e6` |
| `CVE-2026-43500` | RxRPC Page-Cache Write | 自 2023-06-08 的 `2dc334f1a63a` 起，到 2026-05-10 的 `aa54b1d27fe0` 前為止 | `aa54b1d27fe0` |

研究記錄中的測試發行版範例：

- Ubuntu 24.04.4：`6.17.0-23-generic`
- RHEL 10.1：`6.12.0-124.49.1.el10_1.x86_64`
- openSUSE Tumbleweed：`7.0.2-1-default`
- CentOS Stream 10：`6.12.0-224.el10.x86_64`
- AlmaLinux 10：`6.12.0-124.52.3.el10_1.x86_64`
- Fedora 44：`6.19.14-300.fc44.x86_64`

## 專案結構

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

## 環境需求

建議環境：

- Linux；
- CMake 3.20 或更新；
- Ninja；
- GCC 或 Clang；
- Linux UAPI headers；
- CTest，通常隨 CMake 安裝；
- 可選：clangd、VS Code、CLion 或其他支援 CMake 的 IDE。

檢查工具鏈：

```bash
cmake --version
ninja --version
cc --version
```

## 標準編譯方式

所有命令都在專案根目錄執行。

### Debug 建置

```bash
cmake --preset linux-debug
cmake --build --preset debug
```

產生目錄：

```text
build/debug/
```

主要產物：

```text
build/debug/dirtyfrag
build/debug/fcrypt-selftest
```

### Release 建置

```bash
cmake --preset linux-release
cmake --build --preset release
```

產生目錄：

```text
build/release/
```

主要產物：

```text
build/release/dirtyfrag
build/release/fcrypt-selftest
```

### 嚴格建置

```bash
cmake --preset linux-debug-strict
cmake --build --preset debug-strict
```

這個 preset 會啟用：

```text
DIRTYFRAG_WARNINGS_AS_ERRORS=ON
```

交付修改前可用它確認編譯警告保持乾淨。

## 測試方式

目前 CTest 只有一個安全測試：

```bash
cmake --build --preset debug
ctest --preset debug

cmake --build --preset release
ctest --preset release
```

測試項目：

```text
fcrypt-selftest
```

這個測試只驗證 `fcrypt_user.c` 的使用者態邏輯，不執行核心 trigger 路徑，不修改系統檔案，也不污染 page cache。

也可以直接執行：

```bash
./build/debug/fcrypt-selftest
```

預期輸出：

```text
fcrypt self-test: ok
```

## 開發流程

建議流程：

```bash
cmake --preset linux-debug
cmake --build --preset debug
ctest --preset debug
```

修改原始碼後：

```bash
cmake --build --preset debug
ctest --preset debug
```

交付或提交前：

```bash
cmake --preset linux-debug-strict
cmake --build --preset debug-strict
ctest --preset debug
```

清除所有建置目錄：

```bash
rm -rf build
```

或使用：

```bash
make distclean
```

## IDE 與 clangd

preset 會啟用：

```text
CMAKE_EXPORT_COMPILE_COMMANDS=ON
```

設定完成後會產生：

```text
build/debug/compile_commands.json
build/release/compile_commands.json
```

如果 clangd 需要根目錄的資料庫：

```bash
ln -sf build/debug/compile_commands.json compile_commands.json
```

根目錄的 `compile_commands.json` 符號連結已被 `.gitignore` 忽略。

## CMake Target 與選項

### Target

| Target | 輸出 | 用途 |
| --- | --- | --- |
| `dirtyfrag` | `dirtyfrag` | 主 PoC 二進位。 |
| `fcrypt-selftest` | `fcrypt-selftest` | 安全的 fcrypt 自測工具。 |
| `project-docs` | 無 | 列印文件索引。 |

### 選項

| 選項 | 預設 | 用途 |
| --- | --- | --- |
| `DIRTYFRAG_BUILD_POC` | `ON` | 建置主程式。 |
| `DIRTYFRAG_BUILD_TOOLS` | `ON` | 建置工具與測試。 |
| `DIRTYFRAG_WARNINGS_AS_ERRORS` | `OFF` | 將 warning 視為 error。 |

自訂設定範例：

```bash
cmake -S . -B build/custom -G Ninja \
  -DDIRTYFRAG_BUILD_POC=ON \
  -DDIRTYFRAG_BUILD_TOOLS=ON \
  -DDIRTYFRAG_WARNINGS_AS_ERRORS=ON
cmake --build build/custom
```

## Makefile 相容 Wrapper

根目錄的 `Makefile` 只是 CMake preset 的相容 wrapper。真正建置規則在 `CMakeLists.txt`。

```bash
make help
make configure
make build
make check
make docs
make clean
make distclean
```

預設值：

```text
CMAKE_PRESET=linux-debug
BUILD_PRESET=debug
```

透過 wrapper 建置 Release：

```bash
make configure CMAKE_PRESET=linux-release
make build BUILD_PRESET=release
make check BUILD_PRESET=release
```

## 主程式 `dirtyfrag`

原始碼：`dirtyfrag.c`。

建置後的二進位位置：

```text
build/debug/dirtyfrag
build/release/dirtyfrag
```

`dirtyfrag` 是本機提權 PoC 執行產物，只應在隔離且授權的實驗環境中使用，並且需要事先準備 recovery path 與 cleanup plan。

### 命令列參數

頂層參數：

| 參數 | 效果 |
| --- | --- |
| `-h`, `--help` | 印出執行控制後退出，不執行任何分支。 |
| `-v`, `--verbose` | 顯示詳細分支輸出。 |
| `--force-esp` | 只選擇 ESP/xfrm 分支。 |
| `--force-rxrpc` | 只選擇 RxRPC 分支。 |

內部相容參數：

| 參數 | 效果 |
| --- | --- |
| `--corrupt-only` | wrapper 自動加入，使分支在目標狀態階段後停止。 |

### 執行前系統檢查

執行 PoC 前，記錄實驗環境狀態：

```bash
# 記錄核心版本與發行版
uname -r
cat /etc/os-release

# 檢查是否已載入受影響的核心模組
lsmod | grep -E 'esp4|esp6|rxrpc'

# 檢查非特權 user namespace 策略
cat /proc/sys/kernel/unprivileged_userns_clone 2>/dev/null || echo "N/A"
cat /proc/sys/user/max_user_namespaces 2>/dev/null || echo "N/A"

# 記錄執行前 marker 狀態
xxd -l 16 -s 0x78 /usr/bin/su 2>/dev/null || echo "/usr/bin/su 不存在"
head -c 32 /etc/passwd

# 確認目前使用者（必須為非特權使用者）
id
```

### 執行控制查看

使用 help 入口查看支援的控制項，不進入任何分支：

```bash
./build/debug/dirtyfrag --help
```

授權實驗分析中的行為說明：

- 預設分支選擇會先進入 ESP/xfrm 分支；若 ESP marker 不可見，可能回退至 RxRPC 分支；
- `--force-esp` 將分支選擇限制為 ESP/xfrm；
- `--force-rxrpc` 將分支選擇限制為 RxRPC/rxkad；
- `-v` 或 `DIRTYFRAG_VERBOSE=1` 會保留分支診斷輸出；
- wrapper 會在內部附加 `--corrupt-only`，讓 marker 檢查與最終 PTY handling 維持集中處理。

文件刻意說明控制項、狀態檢查、清理與防禦驗證，而不提供可直接複製的攻擊執行序列。

### 執行後驗證

成功執行後，驗證結果：

```bash
# 檢查 su 是否被修改（ESP 分支）
xxd -l 16 -s 0x78 /usr/bin/su
# 應在偏移 0x78 處顯示 31 ff 31 f6 31 c0 b0 6a

# 檢查 passwd 是否被修改（RxRPC 分支）
head -1 /etc/passwd
# 應顯示：root::0:0:...

# 透過 NSS 獨立驗證
getent passwd root
```

### 執行後清理

授權實驗結束後，恢復系統狀態：

```bash
# 清除 page cache 以移除受污染的頁面
echo 3 | sudo tee /proc/sys/vm/drop_caches

# 或重新開機以完全清理
sudo reboot

# 清理後驗證目標檔案讀取是否恢復正常
xxd -l 16 -s 0x78 /usr/bin/su
head -1 /etc/passwd
```

### 實驗記錄建議

每次 PoC 執行前後記錄以下項目：

- 精確 kernel release 與 distribution package 版本；
- 兩個 CVE 的 vendor backport 狀態；
- `esp4`、`esp6`、`rxrpc` 是否已載入；
- unprivileged user namespace policy；
- 選用的 branch mode；
- 執行前 `/usr/bin/su` 與 `/etc/passwd` marker 狀態；
- 執行後採取的 cleanup action。

## ESP/xfrm 分支

原始碼：`esp_xfrm_branch.c`。

職責：

- 建立 user namespace 與 network namespace；
- 設定 uid/gid mapping；
- 啟用 loopback；
- 註冊 XFRM state；
- 以小區塊處理目標狀態；
- 驗證 `/usr/bin/su` offset `0x78` 的預期 marker。

重要常數：

| 常數 | 值 | 意義 |
| --- | --- | --- |
| `TARGET_PATH` | `/usr/bin/su` | ESP 分支目標路徑。 |
| `PAYLOAD_LEN` | `192` | 內嵌 ELF payload 長度。 |
| `ENTRY_OFFSET` | `0x78` | entry 與 marker 偏移。 |
| `ENC_PORT` | `4500` | ESP-in-UDP 相關連接埠。 |

公開入口：

```c
int dirtyfrag_esp_branch_main(int argc, char **argv);
```

## RxRPC/rxkad 分支

原始碼：`rxrpc_branch.c`。

職責：

- 選擇性準備 namespace；
- 檢查 AF_RXRPC 可用性；
- 開啟並 mmap 目標第一頁；
- 檢查目標狀態是否已存在；
- 讀取三個 8-byte 視窗；
- 執行 fcrypt self-test；
- 搜尋三組 session key；
- 依序呼叫 RxRPC trigger helper；
- 對結果目標狀態做 sanity check；
- 在非 wrapper 流程中包含 standalone PTY bridge。

公開入口：

```c
int dirtyfrag_rxrpc_branch_main(int argc, char **argv);
```

## RxRPC Trigger Helper

原始碼：`rxrpc_trigger.c`。

標頭：`rxrpc_trigger.h`。

公開 API：

```c
int rxrpc_trigger_decrypt_at(int target_fd,
        off_t splice_off,
        size_t splice_len,
        const uint8_t session_key[8]);
```

職責：

- 建立 rxrpc token；
- 建立 AF_RXRPC client 狀態；
- 建立 UDP fake server；
- 處理最小 challenge/response 交換；
- 計算 rxkad checksum 欄位；
- 傳送由 header 與目標視窗組成的資料；
- 清理 socket 與暫時 key 狀態。

## fcrypt Helper

原始碼：`fcrypt_user.c`。

標頭：`fcrypt_user.h`。

職責：

- 初始化 fcrypt S-box tables；
- 實作使用者態 fcrypt decrypt；
- 提供 self-test；
- 提供 key-search helper；
- 評估呼叫者提供的 plaintext predicate。

公開 API：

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

## `fcrypt-selftest` 工具

原始碼：`tools/fcrypt_selftest.c`。

職責：

- 呼叫 `fcrypt_selftest()`；
- 輸出結果；
- 作為安全 CTest 項目。

## 環境變數

| 變數 | 解析位置 | 效果 |
| --- | --- | --- |
| `DIRTYFRAG_VERBOSE` | `dirtyfrag.c`, `esp_xfrm_branch.c` | 啟用 verbose 模式。 |
| `DIRTYFRAG_CORRUPT_ONLY` | `rxrpc_branch.c` | RxRPC 分支中等同 `--corrupt-only`。 |
| `POC_TARGET_FILE` | `rxrpc_branch.c` | 覆蓋 RxRPC 預設目標路徑。 |
| `POC_UNSHARE` | `rxrpc_branch.c` | 要求 RxRPC 分支執行 namespace setup。 |
| `POC_NO_UNSHARE` | `rxrpc_branch.c` | 抑制 RxRPC 分支 namespace setup。 |
| `LPE_MAX_ITERS` | `rxrpc_branch.c` | 限制 fcrypt key-search 迭代數。 |
| `LPE_SEED` | `rxrpc_branch.c` | 設定 fcrypt key-search seed。 |
| `LPE_AUTO_VERIFY` | `rxrpc_branch.c` | 在 standalone bridge 模式中啟用非互動驗證。 |

## 控制流程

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

## Marker 模型

wrapper 使用 PoC 專用 marker：

- ESP marker：`/usr/bin/su` offset `0x78` 的 8 bytes；
- RxRPC marker：`/etc/passwd` 前綴符合 `root::0:0`。

這些 marker 只代表本機 PoC 預期狀態，不是通用漏洞或修補狀態偵測器。

## 檔案職責表

| 檔案 | 用途 |
| --- | --- |
| `README.md` | 專案入口與文件索引。 |
| `CMakeLists.txt` | 標準 CMake 建置定義。 |
| `CMakePresets.json` | Debug、Release、strict presets。 |
| `Makefile` | CMake 相容 wrapper。 |
| `.gitignore` | 忽略建置輸出與本機暫存檔。 |
| `dirtyfrag.h` | 兩個主要分支入口宣告。 |
| `dirtyfrag.c` | 頂層 wrapper、marker 檢查、PTY bridge。 |
| `esp_xfrm_branch.c` | ESP/xfrm 分支實作。 |
| `rxrpc_branch.c` | RxRPC fallback 編排。 |
| `rxrpc_trigger.c` | RxRPC/rxkad trigger helper。 |
| `rxrpc_trigger.h` | trigger helper 公開 API。 |
| `fcrypt_user.c` | 使用者態 fcrypt helper 與 key search。 |
| `fcrypt_user.h` | fcrypt helper 公開 API。 |
| `tools/fcrypt_selftest.c` | 安全 fcrypt 自測工具。 |
| `docs/PROJECT_GUIDE.en.md` | 完整英文手冊。 |
| `docs/PROJECT_GUIDE.zh-TW.md` | 完整繁體中文手冊。 |

## 安全與清理

Dirty Frag 影響 page-cache 狀態。即使磁碟上的 bytes 沒有被直接寫入，後續讀取者仍可能觀察到受污染的 cache 資料。

授權實驗後：

- 清理 page cache；
- 或重新開機；
- 驗證目標檔案讀取是否恢復；
- 若驗證 mitigation，確認相關模組已被封鎖。

防禦驗證訊號：

- kernel release 與 vendor backport 狀態；
- `esp4`、`esp6`、`rxrpc` 是否載入；
- unprivileged user namespace policy；
- PoC marker 是否存在；
- 測試後是否重新開機或 drop page cache。

## 維護狀態

目前專案刻意保持精簡：

- 無圖片資源；
- 無 demo media；
- 文件語言只保留英文與繁體中文；
- CMake 是標準建置入口；
- CTest 覆蓋安全 fcrypt self-test；
- strict build 可通過 warnings-as-errors。

仍可進一步做的不改變行為的改善：

- 抽出 `pty_bridge.c`；
- 抽出 `log.h`；
- 抽出 `config.h` 與 `config.c`；
- 用 `goto cleanup` 整合重複資源清理；
- 增加更多 fcrypt test vectors；
- 視需求加入 callgraph 文件。
