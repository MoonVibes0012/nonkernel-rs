# KNOWLEDGE GRAPH — nonkernel-rs

**Snapshot:** 29 Desember 2026 · `nonkernel-rs@3a8ecec` (0.15.0)
**Slice:** P3 · nonkernel-rs — bagian nonkernel-rs dari knowledge graph portofolio **Tinker · ExeStart · nonkernel-rs**, dipecah per repo pada 30 Desember 2026. ID global dipertahankan (`N-*`, `ED-N*`, `ADR-N-*`, `R-*`, `X-*`, `ADR-X-*`).
**Sumber:** clone utuh repo beserta riwayat git. Setiap node dan edge punya jangkar bukti berupa path file, ID commit, atau ID keputusan.
**Repo saudara:** `Tinker` (P1) dan `ExeStart` (P2) — masing-masing punya `KNOWLEDGE_GRAPH.md` sendiri dengan struktur dan ID yang sama.

> **Cara membaca dokumen ini.** Ini adalah knowledge graph dalam bentuk Markdown: **node** = proyek, komponen, atau keputusan arsitektur; **edge** = hubungan berlabel dan berarah (`from → to`) dengan tipe relasi dan tingkat bukti. Diagram Mermaid adalah tampilan visualnya; tabel edge adalah representasi presisi yang bisa dicari (`Ctrl+F`) dan diparsing.

---

## 0. Legenda

### 0.1 Prefix node

| Prefix | Entitas | Contoh |
|---|---|---|
| `P` | Proyek | `P1 Tinker`, `P2 ExeStart`, `P3 nonkernel-rs` |
| `T` | Komponen/internal Tinker | `T-05 Home` |
| `E` | Komponen/internal ExeStart | `E-04 WinePrefixMgr` |
| `N` | Komponen/internal nonkernel-rs | `N-03 host.rs` |
| `X` | Konsep/keputusan lintas proyek | `X-01 Rust core + shell tipis` |
| `R` | Edge lintas proyek | `R-01` |
| `ED-*` | Edge internal proyek | `ED-T03`, `ED-E05`, `ED-N02` |
| `ADR-*` | Architecture Decision Record | `ADR-T-01`, `ADR-E-01`, `ADR-N-01` |

### 0.2 Tipe edge

| Tipe | Arti | Arah |
|---|---|---|
| `uses` / `uses_tool` | Komponen/proyek memanggil atau memakai yang lain | berarah |
| `depends_on` | Butuh keberadaan/antarmuka pihak lain | berarah |
| `implements` | Kode mewujudkan kontrak/kebijakan | berarah |
| `produces` | Menghasilkan artifact/data | berarah |
| `audits_artifact` | Memeriksa artifact proyek lain | berarah |
| `fetches_ci_artifact` | Mengunduh artifact dari CI proyek lain | berarah |
| `shares_stack` | Sama-sama memakai teknologi/toolchain yang sama (bukan kode bersama) | dua arah |
| `shares_practice` | Sama-sama memakai konvensi/proses yang sama | dua arah |
| `conceptually_related` | Mirip secara konsep/produk | dua arah |
| `evaluated_rejected` | Sempat dinilai lalu ditolak/dibatasi | berarah |
| `documented_by` | Edge hanya didukung dokumen, belum kode/runtime | berarah |
| `planned_for` / `stub_for` | Direncanakan/distub, belum diimplementasi | berarah |
| `explicit_non_goal` | Sengaja tidak didukung | berarah |
| `no_code_link` | Tidak ada hubungan kode (dicatat sebagai batas) | — |

### 0.3 Tingkat bukti

| Label | Arti |
|---|---|
| `VERIFIED` | Terbaca langsung di kode, konfigurasi build, atau workflow repo. |
| `DOCUMENTED` | Tertulis di dokumen repo (README/ADR/HANDOFF/log); belum tentu teruji runtime. |
| `PLANNED` | Ada di roadmap/stub/komentar, belum ada implementasi. |
| `INFERRED` | Analisis dari penulis dokumen ini, bukan klaim eksplisit repo. |

---

## 1. Identitas

| Field | Nilai |
|---|---|
| **Repo** | `nonkernel-rs` (private) · branch `main` · HEAD `3a8ecec` · 187 commit · 65 file · ~38.932 LOC Rust (+~3.498 test) |
| **Asal** | Fork Linux-headless dari `unkernel-rs` (host Rust+Wasmtime untuk kernel `pithings/unkernel`); commit `c2ec51b` rename proyek → `nonkernel-rs`; kredit upstream di `Cargo.toml` (`authors = ["Nils Jannasch"]`) dan `CONTRIBUTORS.md` |
| **Tujuan** | **Embeddable Linux 7.x micro-VM** untuk Python/Rust/CLI/AI Agents (MCP) di atas **`wasmtime`** — tanpa Docker, KVM, WSL2, Node.js, atau root. Boot ~185 ms, RAM ~51 MiB, `VmPool` <1 ms. |
| **Versi** | `0.15.0` (Cargo.toml, PyPI wheel, MCP entry `nonkernel-mcp`); crate & binary `nonkernel-rs`; Python module `nonkernel_rs` |
| **Toolchain** | Rust **edition 2024**, `rust-version = "1.95"` · `wasmtime = "48.0.10"` (cranelift, runtime, threads) · clap 4.5 · pyo3 0.29.3 · zip 9.10.1 · rustls/ring · ureq · serde/serde_json · sha2 · flate2 · tar · rcgen · tempfile · url · webpki-roots · wasm-encoder/wasmparser 0.254.2 |
| **Platform** | Host **Linux x86_64/ARM64 headless**; guest **aarch64 Linux** (Alpine 3.24.4 / Debian 13.7, kernel 7.x pinned `unkernel v0.3.0-261130-3ef745b`) |
| **Isolasi** | Wasmtime `StoreLimits` + epoch timeout; Landlock ABI v1–v4 + `PR_SET_NO_NEW_PRIVS` (degrade graceful bila ditolak); host FS hanya lewat mount 9P eksplisit; jaringan default OFF |
| **Antarmuka** | CLI (16 subcommand), Rust library, Python SDK (PyO3 abi3-py39), MCP stdio (12 tool), NDJSON `serve`, `wrap-mcp` |
| **Test/CI** | 215 atribut `#[test]` di source; pytest Python 14 test; `scripts/verify-sandbox.sh` (fmt + clippy + test locked + pytest + smoke opsional); CI `ci.yml` fetch pinned artifact lalu test |
| **Lisensi** | MIT OR Apache-2.0; artifact `unkernel.wasm` (GPL-2.0-only) + distro `.erofs` diunduh runtime ke cache, **tidak di-commit** |

## 2. Node graph (komponen)

| ID | Node | Peran | Path kunci |
|---|---|---|---|
| **N-01** | CLI `nonkernel-rs` | `main.rs` (~179 KB): `fetch`, `images`, `exec`, `install-diagnose`, `compat-check`, `artifact-audit`, `github-artifact list/download`, `shell`, `serve`, `mcp`, `wrap-mcp`, `audit-pkg`, `bench`, `doctor`, `lab`, `replay` (list/inspect/fork/prune/diff-ram) | `src/main.rs` |
| **N-02** | Library API | Re-export publik: `Vm`, `VmConfig`, `ExecOptions`, `ExecResult`, `MountSpec`, `VmSnapshot`, `VmPool`, `RamSnapshot`, `TimelineRecorder`, `MonitorConfig`, `ApprovalDecision`, `NetConfig`, `PortForward`, `SandboxStatus`, `MCP`, dll. | `src/lib.rs` |
| **N-03** | `host.rs` inti | VM Wasmtime: `SharedMemory` 128 MiB (shared), multi-`Store` per task, cooperative switching antar OS thread, per-vCPU globals, WASI, block disk, IRQ, vsock, kwtty, 9P, JIT, `StoreLimits`, epoch, Landlock; 1–16 vCPU (default 1). | `src/host.rs` (197 KB) |
| **N-04** | `kwpatch.rs` | Parser native bundle `unkernel.wasm` + patch SMP `unkernel.kernel.smp.kwpatch` (KWP1) — menghapus kebutuhan Node.js untuk unpack/patch. | `src/kwpatch.rs` |
| **N-05** | `jit.rs` | Implementasi `kw_host_jit_*`: tiap basic block ARM64 guest dikompilasi via `wasmtime::Module::new` (Cranelift); slot JIT + epoch per vCPU; lock-free epoch check saat resume task. | `src/jit.rs` |
| **N-06** | `vsock.rs` + `kernel_wait.rs` | Transport virtio-vsock host (`wasm_driver_vsock_*`), stream blocking; `kernel_wait` membuat atomic wait kernel terlihat host agar shutdown bisa membangunkan vCPU yang tidur. | `src/vsock.rs`, `src/kernel_wait.rs` |
| **N-07** | `kwtty.rs` | Klien protokol `kwtty` (port 1022) untuk `exec` terstruktur + PTY interaktif; piped stdin → guest `sh -s` pada non-TTY. | `src/kwtty.rs` |
| **N-08** | `fs9p.rs` (+`cow_file.rs`) | Server 9P2000.L (port 564) untuk mount host ber-scope; mode `:ro`, `:rw`, **`:cow`** (overlay in-memory), diff/commit/discard, whiteout; validasi symlink-escape. | `src/fs9p.rs` (167 KB) |
| **N-09** | `sandbox.rs` + `limits.rs` | Landlock ABI v1–v4 + `PR_SET_NO_NEW_PRIVS`; batas resource Wasmtime; telemetri RSS; `fill_random` Linux getrandom. | `src/sandbox.rs`, `src/limits.rs` |
| **N-10** | `net.rs` (+`secrets.rs`, `preface.rs`) | NAT userspace SLiRP 10.0.2.0/24: ARP/DHCP/ICMP/DNS/TCP; proteksi SSRF (blok loopback/RFC1918/link-local/CGNAT/multicast); `--allow-host` (DNS + TLS SNI/HTTP Host); port-forward; `--sinkhole`/time-warp; placeholder secret `UK_SECRET_*` di header HTTPS. | `src/net.rs` (141 KB), `src/net/*` |
| **N-11** | `disk.rs` + `snapshot.rs` | Block device `wda` (distro RO) + `wdb` (ext4 overlay persisten, sparse 4 GiB); `DiskSnapshot`; Tier-A snapshot disk+workspace; template `KWSPARS1`. | `src/disk.rs`, `src/snapshot.rs` |
| **N-12** | `cache.rs` (+`native.rs`) | Resolusi artifact + unduh HTTPS pinned SHA-256; cache `.cwasm` AOT; autentikasi native code dengan key per-user di luar cache; direktori cache default + override `NONKERNEL_RS_CACHE_DIR`. | `src/cache.rs` |
| **N-13** | `oci.rs` (+`registry.rs`, `metadata.rs`) | Pull OCI/Docker Registry v2 tanpa daemon: pilih manifest `linux/arm64`, verifikasi size+SHA-256 tiap manifest/config/layer, unpack gzip/tar + whiteout, cache rootfs private; batas 128 layer / 512 MiB per layer / 2 GiB total / 4 GiB decoded. | `src/oci.rs`, `src/oci/*` |
| **N-14** | Observability: `monitor.rs`, `vmi.rs`, `tls_inspect.rs` | Audit event host-side; approval gate (`--ask-*`, `--freeze-on-ask`); VMI Level-3 dari SharedMemory (task_struct auto-kalibrasi, pid/tgid/ppid/comm) bisa saat VM beku; TLS inspection: ekstraksi key TLS 1.3/1.2 dari RAM (`--vmi-tls`) atau MITM CA (`--mitm-tls`) atau sinkhole. | `src/monitor.rs`, `src/vmi.rs`, `src/tls_inspect.rs` |
| **N-15** | `timeline.rs` + `ram_diff.rs` | Timeline live-RAM `.ukram` dengan budget `max_steps`/`max_bytes`; diff RAM 4 KiB offline (dirty page, proses lahir/mati, artefak forensik). | `src/timeline.rs`, `src/ram_diff.rs` |
| **N-16** | `report.rs` | Verdict akhir `exec --report`: `PASS` / `ERROR` / `SUSPICIOUS`; posture sandbox, blocked DNS/TCP, sensitive read, decrypted TX, unexpected write, comms/domains, boot/JIT, COW diff, frozen_ms, network bytes per target; pure unit-testable. | `src/report.rs` |
| **N-17** | `switch.rs` | Virtual L2 Ethernet switch multi-VM `lab`: MAC learning, forwarding/flooding, chaos (cut/reconnect/drop/delay), PCAPng capture. | `src/switch.rs` |
| **N-18** | `difflines.rs` | Unified line diff dependency-free (LCS terbatas, skip binary/>4000 baris) untuk `:cow --show-diff`; dipakai bersama CLI/MCP/serve (`text_diffs`). | `src/difflines.rs` |
| **N-19** | `mcp.rs` | MCP JSON-RPC 2.0 over stdio; 12 tool (`vm_exec`, `vm_shell`, `vm_snapshot`, `vm_branch_exec`, `vm_diff`, `vm_read_file`, `vm_commit`, `vm_discard`, `vm_ram_snapshot`, `vm_diff_ram`, `vm_inspect`, `vm_serve_audit`); VM boot lazy. | `src/mcp.rs` |
| **N-20** | `bindings/python` | PyO3 `abi3-py39`, crate `nonkernel-rs-py` 0.15.0; `Vm`, `RamSnapshot`, `TimelineRecorder`, MCP entry `nonkernel-mcp`; wheel PyPI (bukan binary CLI). | `bindings/python/*` |
| **N-21** | Audit commands | `compat-check` (klasifikasi APK / Android-ELF / PE / Linux-ELF), `artifact-audit` (SHA/CRC/zip/marker/APK/native ELF/Wine tier), `github-artifact` (list/download artifact Actions + `--sha256` + `--audit`). | `src/main.rs` |
| **N-22** | `install-diagnose` + `exec --pkg` | Instal paket Alpine `apk`/Debian `apt` sebagai root sebelum command; jalankan app, readiness check, diagnostics paralel (built-in + custom), stop TERM→KILL, JSON report; pipe stdin non-TTY; `--timeout-ms 0`; `--max-output-bytes`. | `src/main.rs` |
| **N-23** | CI + verifikasi | `ci.yml` (fmt, clippy, fetch, test), `verify-sandbox.sh` (fmt+clippy+test+pytest+smoke), workflow publish crates/PyPI/release, `SANDBOX_NOTES.md` matriks verifikasi tiap subcommand. | `.github/workflows/*`, `scripts/verify-sandbox.sh` |
| **N-24** | Dokumen | `README` (24 KB), `CHANGELOG` (17 KB), `AGENTS.md`, `ideas.md`, `examples/SANDBOX_NOTES.md`, `CONTRIBUTORS.md`. | root |

## 3. Diagram arsitektur nonkernel-rs

```mermaid
flowchart TB
    CLI["N-01 CLI nonkernel-rs"]
    AUD["N-21 audit commands<br/>compat-check / artifact-audit / github-artifact"]
    LIB["N-02 lib nonkernel_rs"]
    HOST["N-03 host.rs<br/>Wasmtime VM"]
    KW["N-04 kwpatch"]
    JIT["N-05 jit.rs Cranelift"]
    IO["N-06/N-07/N-08 vsock / kwtty / fs9p"]
    ISO["N-09 sandbox / limits"]
    DISK["N-11/N-12/N-13 disk / cache / oci"]
    NET["N-10 net.rs"]
    OBS["N-14 monitor / vmi / tls_inspect"]
    SNAP["N-15 snapshot / timeline / ram_diff"]
    LAB["N-17 switch.rs"]
    MCP["N-19 mcp.rs"]
    PY["N-20 Python binding PyO3"]
    CIN["N-23 CI + verify-sandbox.sh"]
    EXA["ExeStart APK artifact"]

    CLI --> LIB
    CLI --> AUD -->|"audit target"| EXA
    LIB --> HOST
    HOST --> KW
    HOST --> JIT
    HOST --> IO
    HOST --> ISO
    HOST --> DISK
    HOST --> NET
    HOST --> OBS
    HOST --> SNAP
    HOST --> LAB
    MCP --> LIB
    PY --> LIB
    CIN --> CLI
```

**Alur satu command `exec`:**

`main.rs` → `VmConfig`/`ExecOptions` → `host.rs` boot `utf8` kernel (unpack `kwpatch`, instantiate SharedMemory) → JIT Cranelift untuk block ARM64 guest → `kwtty` kirim command via vsock 1022 → env `LD_PRELOAD`/mount 9P sesuai config → output kembali → `report` (opsional) → exit code. Tanpa VM boot untuk `compat-check`/`artifact-audit` (murni host, baca file).

## 4. Edge internal nonkernel-rs

| ID | From → To | Tipe | Detail & bukti | Status |
|---|---|---|---|---|
| **ED-N01** | N-01 CLI → N-02 library | `uses` | `main.rs` memanggil `nonkernel_rs::{Vm, VmConfig, ExecOptions, ...}` untuk semua subcommand VM; `Vm` dibungkus helper. | VERIFIED |
| **ED-N02** | N-01 → N-21 audit commands | `implements` | Tiga subcommand didefinisikan di `enum Commands` (`CompatCheck`, `ArtifactAudit`, `GithubArtifact`) dan implementasi di `main.rs`. | VERIFIED |
| **ED-N03** | N-21 `artifact-audit` → `compat-check` | `classifies_first` | `audit_artifact()` memanggil `classify_artifact()` untuk tiap native lib & file; hasil kind menentukan marker yang dicek. | VERIFIED |
| **ED-N04** | N-02 `Vm` → N-03 `host.rs` | `core_impl` | `Vm::boot`, `exec`, `snapshot`, `branch`, `pause`, `active_processes` semuanya di `host.rs`; `lib.rs` hanya re-export. | VERIFIED |
| **ED-N05** | N-03 `host.rs` → N-04 `kwpatch` | `unpacks_bundle` | Saat load `unkernel.wasm`, section `unkernel.kernel.smp.kwpatch` diparse native; tidak ada Node/Python. | VERIFIED |
| **ED-N06** | N-03 → N-05 `jit.rs` | `compiles_guest_blocks` | `kw_host_jit_*` memakai `wasmtime::Module::new` per block ARM64; JIT stats di `JitStats`. | VERIFIED |
| **ED-N07** | N-03 → N-06 `vsock` → N-07 `kwtty` / N-08 `fs9p` | `transport` | vsock port 1022 = kwtty (exec/PTY), port 564 = 9P2000.L; host memegang server/listener. | VERIFIED |
| **ED-N08** | N-03 → N-09 `sandbox` + `limits` | `enforces` | `StoreLimits` + epoch interruption per store; Landlock dipasang sebelum eksekusi; `--require-sandbox` fail-closed bila tidak tersedia. | VERIFIED |
| **ED-N09** | N-03 → N-11 disk / N-12 cache / N-13 oci | `backed_by` | Block device `wda` (RO erofs) + `wdb` (ext4 overlay); OCI image pull → cache → mount COW; sparse disk template. | VERIFIED |
| **ED-N10** | N-03 → N-10 `net.rs` | `optional_device` | `NetDeviceFactory`/`NetConfig` opt-in; `--net`, `--allow-host`, `-p`, `--sinkhole`; default tidak ada NIC. | VERIFIED |
| **ED-N11** | N-03 → N-14 monitor/vmi/tls | `observability` | `monitor.rs` menerima event audit dari host; `vmi.rs` membaca `SharedMemory`; `tls_inspect.rs` ekstraksi session key atau MITM proxy. | VERIFIED |
| **ED-N12** | N-03 → N-15 snapshot/timeline | `snapshots` | `Vm::snapshot`/`branch_from_snapshot`, `RamSnapshot` `.ukram`; timeline menyimpan step + metadata; `ram_diff` membaca file offline tanpa boot. | VERIFIED |
| **ED-N13** | N-03 → N-17 `switch.rs` | `lab_only` | `lab` membuat 2+ VM dalam proses dan menyambungkannya ke `VirtualSwitch`; chaos per port + PCAPng. | VERIFIED |
| **ED-N14** | N-14 `monitor` → N-16 `report` | `aggregates` | `report.rs` menyusun verdict dari event audit, posture sandbox, boot/JIT, COW diff, network bytes, frozen_ms. | VERIFIED |
| **ED-N15** | N-08 `fs9p` → N-18 `difflines` → CLI/MCP/serve | `shared_diff` | `Vm::workspace_text_hunks` => hunk unified di `exec --show-diff --json` (`cow_text_diffs`), MCP `vm_diff`/`vm_branch_exec` (`text_diffs`), serve `diff`. | VERIFIED |
| **ED-N16** | N-19 `mcp.rs` / N-20 Python → N-02 `lib.rs` | `interface_binding` | MCP stdio memanggil API yang sama; PyO3 `_native` bergantung path `../../`; `nonkernel-mcp` entry memakai Python module. | VERIFIED |
| **ED-N17** | N-13 `oci.rs` → N-12 cache + N-11 disk + N-08 fs9p | `pull_mount` | Registry v2 HTTPS → unpack layer → rootfs cache; image di-mount `:cow` di `/mnt/oci`. | VERIFIED |
| **ED-N18** | N-12 `cache.rs` → pinned artifacts | `verifies_sha256` | Konstanta `DEFAULT_BUNDLE_SHA256`, `DEFAULT_ALPINE_SHA256`, `DEFAULT_DEBIAN_SHA256`, `DEFAULT_SMP_SHA256`; unduh ditolak bila digest beda; `cache/native.rs` autentikasi `.cwasm`. | VERIFIED |
| **ED-N19** | N-14 `tls_inspect` → N-14 `vmi` | `reads_shared_memory` | Pass 1–3 mencari `client_random`/traffic secret di SharedMemory; tanpa CA/agent; `--tls-keylog` juga tersedia. | VERIFIED |
| **ED-N20** | N-21 `artifact-audit` → ExeStart artifact | `audits_artifact` | Marker `AndroidManifest.xml`, `classes.dex`, `resources.arsc`; cek `libexestart_jni.so`, `libbox64.so`, `libwine64.so`/`libwineserver.so`, `assets/wine/TIER.txt`. | VERIFIED (lintas — R-03) |
| **ED-N21** | N-22 `install-diagnose` → package/exec helpers | `reuses` | `prepare_package_install`, `run_package_install`, `validate_package_name`, `reject_android_apk_package` dipakai bersama `exec --pkg`; `--pkg …apk` gagal cepat. | VERIFIED |
| **ED-N22** | N-23 CI/verify → CLI/test | `gates` | `cargo fmt --check`, `cargo clippy -D warnings`, `cargo test --release --locked`, `pytest`, `exec --offline -- uname -a` smoke; CI fetch artifact pinned lalu test. | VERIFIED |
| **ED-N23** | N-01 `doctor` → N-12 cache + host | `reports_readiness` | Cek OS/arch, CPU, RAM, cache writable, gambar ter-cache, catatan `/dev/kvm`, toolchain (`cargo`, `rustc`, `python3`, `uv`), status `NONKERNEL_RS_TLS_INSECURE`. | VERIFIED |
| **ED-N24** | N-01 `exec`/`serve`/`mcp` → N-03 `host.rs` | `execution_limits` | `--timeout-ms` (0 = tanpa deadline command; setup koneksi tetap 30 dtk), `--max-output-bytes` (default 64 MiB; MCP cap 256 MiB), epoch timeout VM. | VERIFIED |

## 5. Batas yang diakui (explicit non-goals)

| Hal | Pernyataan | Bukti |
|---|---|---|
| Menjalankan APK Android | Guest = Linux aarch64 tanpa PackageManager/Bionic/JNI → **tidak bisa**; `compat-check` mengembalikan `android-apk`, `runnable_in_guest=false` | `README.md` Honest Tradeoffs, `main.rs::classify_artifact` |
| Menjalankan PE `.exe`/Wine | Tidak ada Windows API/Wine; Box64 ExeStart adalah build Android; guest hanya Linux | sama; `compat-check` alasan PE |
| Menjalankan binary x86_64 Linux di guest | Guest aarch64 → tidak native; `compat-check` menyarankan build ulang AArch64 | `classify_artifact` |
| Beban berat (cargo build/webpack/video) | Guest userspace emulasi aarch64 + Cranelift JIT; beban berat sebaiknya KVM microVM/native | `README.md` Honest Tradeoffs |
| FreeBSD guest | Dihapus; `--distro freebsd` gagal cepat (Wasmtime shared-memory menolak) | `CHANGELOG`, `SANDBOX_NOTES` |
| GUI / desktop / browser | Dihapus; fokus headless CLI/agent | `AGENTS.md`, `SANDBOX_NOTES` |
| CRIU-style mid-syscall checkpoint | Tidak didukung desain thread-per-task; ganti COW disk/workspace + reboot ~260 ms | `ideas.md` Explicit Non-Goals |
| MITM TLS default-on | Sengaja opt-in (`--mitm-tls`); default zero-touch | `ideas.md` Non-Goals |

## 6. Keputusan arsitektur nonkernel-rs (`ADR-N`)

| ID | Keputusan | Konteks / alasan | Konsekuensi | Bukti |
|---|---|---|---|---|
| **ADR-N-01** | **Fork & rename ke `nonkernel-rs`** (crate, binary, Python module, MCP entry, env prefix, cache dir); **nama upstream dipertahankan** untuk artifact/ABI (`unkernel.wasm`, `unkernel.kernel.smp.kwpatch`, import namespace `unkernel`, `/usr/bin/kwbox`). | Fork dari `pithings/unkernel`; tidak ingin memutus kecocokan kernel/artefak. | Semua env jadi `NONKERNEL_RS_*` kecuali env runtime legacy; docs/links diarahkan ke repo baru; upstream tetap dikreditkan. | `CHANGELOG.md` `[Unreleased]`, commit `c2ec51b`, `Cargo.toml` |
| **ADR-N-02** | **Host native Rust + Wasmtime, tanpa Node/V8/JSPI/Asyncify**: unpack patch SMP native, `SharedMemory` shared, tanpa data segment aktif, globals per-CPU disimpan/dipulihkan lewat `sync_channel(1)`, 1 task per OS thread per vCPU; Cranelift JIT untuk block ARM64 guest. | JSPI tidak stabil; Node menambah RAM/start; butuh zero-KVM/zero-Node. | 1–16 vCPU; boot ~185 ms; RAM ~51–73 MiB; `module_load_ms` 0 ms dengan cache; butuh Rust host + wasmtime 48. | `README.md` Architecture, `AGENTS.md`, `kwpatch.rs`, `host.rs`, `jit.rs` |
| **ADR-N-03** | **Fork Linux-headless-only**: buang path Windows/macOS, GUI-only example, CI non-Linux, guest FreeBSD; target host Linux x86_64/ARM64, guest Linux aarch64; Landlock boleh degrade dengan alasan. | Sandbox evaluasi headless tanpa display/KVM; menjaga permukaan uji bisa direproduksi. | Tidak ada build non-Linux; `--distro freebsd` gagal cepat; fokus CLI/lib/Python/MCP. | `AGENTS.md`, `README.md` Linux-headless fork, `SANDBOX_NOTES.md`, `CHANGELOG.md` |
| **ADR-N-04** | **Isolasi berlapis**: Wasmtime `StoreLimits` + epoch timeout; Landlock ABI v4 + `PR_SET_NO_NEW_PRIVS` (opsional, fail-closed via `--require-sandbox`); FS host hanya lewat 9P eksplisit (ro/rw/cow); TCP diblok di Landlock; jaringan opt-in. | Sandbox harus aman untuk kode/MCP tak tepercaya tanpa KVM/Docker/root. | Di container yang melarang Landlock: `enabled:false` + reason, tetap dibatasi Wasmtime limits; user harus tahu posture di `serve` handshake/`doctor`. | `src/sandbox.rs`, `src/limits.rs`, `README.md` |
| **ADR-N-05** | **`:cow` workspace in-memory** + diff/commit/discard; unified text hunks via `difflines.rs` (LCS bounded, skip binary >4000 baris) dipakai CLI, MCP, serve. | Agent butuh mereview perubahan sebelum menyentuh disk host; diff path saja tidak cukup. | Host directory tidak berubah sampai `commit`; baris diff dibatasi; `WorkspaceSnapshot` untuk portable. | `src/fs9p.rs`, `src/difflines.rs`, `CHANGELOG.md` |
| **ADR-N-06** | **VMI Level-3 dari SharedMemory**: auto-kalibrasi offset `task_struct` tanpa agent/patch kernel; freeze/resume seluruh VM via epoch; proses tetap terbaca saat beku; approval gate membekukan VM di tengah command. | Butuh observasi tak bisa dimanipulasi guest + "freeze-on-ask" untuk agent. | Bergantung layout kernel pinned; `argv` penuh belum ada (hanya `comm` 15 byte); approval callback sinkron. | `src/vmi.rs`, `src/monitor.rs`, `README.md` |
| **ADR-N-07** | **Jaringan opt-in**: NAT SLiRP userspace 10.0.2.0/24; SSRF guard default; `--allow-host` wajib DNS saat ini + TLS SNI/HTTP Host cocok; port-forward `-p`; `--sinkhole` balas 200 OK + `--time-warp`; virtual L2 switch untuk `lab`. | Default harus air-gapped; butuh kontrol egress untuk agent/MCP. | Tanpa `--net` tidak ada NIC; DNS di-preload sebelum Landlock; HTTP chunked body/protocol upgrade ditolak di allow-host; IP private diblok kecuali `--allow-lan`. | `src/net.rs`, `src/switch.rs`, `README.md` |
| **ADR-N-08** | **TLS inspection dua mode + sinkhole**: (a) `--vmi-tls` ekstrak session key TLS 1.3/1.2 langsung dari SharedMemory (zero-MITM, tanpa ubah CA guest); (b) `--mitm-tls` CA transparan opsional; (c) `--sinkhole` trap HTTP lokal. `--secret` placeholder hanya disuntik di header HTTPS host yang diizinkan, response di-scrub. | Forensic tanpa merusak pinning; opsi MITM untuk HTTP/1.1 terbaca; exfiltration trap. | Batas: HTTP/2/HPACK/gzip belum didekode di `--vmi-tls`; TLS 1.2 ChaCha20 terbatas; MITM harus opt-in. | `src/tls_inspect.rs`, `src/net/secrets.rs`, `ideas.md` gaps |
| **ADR-N-09** | **Snapshot murah & time-travel**: Tier-A disk+workspace snapshot + cabang counterfactual; `.ukram` live-RAM gzip; `VmPool` prewarm <1 ms; timeline ber-budget; `replay diff-ram` offline. | Agent butuh rollback/fork cepat tanpa boot ulang; forensik RAM tanpa boot. | Snapshot RAM butuh kernel sama; file `.ukram` ~5 MB; timeline membuang step tertua; CRIU-style ditolak (non-goal). | `src/host.rs`, `src/disk.rs`, `src/timeline.rs`, `src/ram_diff.rs`, `ideas.md` |
| **ADR-N-10** | **OCI image tanpa Docker**: pull Registry v2 HTTPS pure Rust, pilih `linux/arm64`, verifikasi digest/size per layer, whiteout, cache rootfs private; plus distro Alpine/Debian pinned (fetch terpisah untuk Debian). | Banyak workload butuh image Docker; daemon tidak tersedia. | Butuh akses registry (TLS); batas 128 layer/512 MiB per layer; cache wajib diverifikasi tiap boot; `--offline` setelah pull pertama. | `src/oci.rs`, `src/oci/registry.rs`, `README.md` |
| **ADR-N-11** | **Satu core, banyak antarmuka**: CLI + Rust lib + Python (PyO3 abi3) + MCP stdio (12 tool, boot lazy) + NDJSON `serve` + `wrap-mcp`. | Agar agent/controller bisa memilih transport tanpa menduplikasi logika VM. | Kontrak harus sinkron di 4 permukaan; MCP `initialize` <5 ms karena VM lazy; caps berbeda per interface (mis. timeout). | `src/lib.rs`, `src/mcp.rs`, `README.md`, `bindings/python/README.md` |
| **ADR-N-12** | **Audit & kebijakan**: monitor host-side, approval `allow_once/always/deny_once/deny_always`, `exec --report` verdict PASS/ERROR/SUSPICIOUS, `audit-pkg` scorecard, `--secret` placeholder. | Agent/MCP butuh jejak keputusan & gate manusia; `audit-pkg` untuk supply-chain. | Event JSONL; verdict pure function; approval freeze seluruh VM; default tanpa audit. | `src/monitor.rs`, `src/report.rs`, `src/main.rs` (`audit_pkg`), `README.md` |
| **ADR-N-13** | **Workflow paket & shell headless**: `exec --pkg` Alpine apk / Debian apt sebagai root sebelum command (butuh `--net`; persisten dengan `--disk`; nama divalidasi; `.apk` ditolak); `install-diagnose` start app + readiness + diagnostics paralel + TERM/KILL; `shell`/`replay fork` pipe stdin → guest `sh -s`; timeout 0 & output cap configurable. | CI/agent tidak punya TTY; perlu pre-install dependensi & diagnosis hidup. | `--mem 512+` untuk dpkg Debian; `--offline` dengan `--pkg` ditolak; app exit dini mempertahankan exit code; stdout cap. | `src/main.rs`, `CHANGELOG.md`, `SANDBOX_NOTES.md` |
| **ADR-N-14** | **Verifikasi artifact ExeStart sebagai command pertama-class**: `compat-check` (klasifikasi format & bisa-tidaknya di guest), `artifact-audit` (SHA/CRC/ZIP/marker/ELF Bionic/Wine tier — pure Rust, tanpa aapt/unzip), `github-artifact list/download` (token env, streaming SHA-256, `--audit` ekstrak APK). | Sandbox tidak bisa menjalankan APK/PE; perlu audit statis artifact ExeStart di CI headless; `unzip`/SDK tidak selalu ada. | Command ini **tidak** membuktikan runtime; hanya memeriksa struktur/digest; exit nonzero untuk CRC/marker hilang; token dibaca dari env. | `src/main.rs` `compat_check`/`audit_artifact`/`github_artifact`; `README.md`; `SANDBOX_NOTES.md` |
| **ADR-N-15** | **Gate & TLS proxy**: `scripts/verify-sandbox.sh` (fmt+clippy+test+pytest+smoke); CI fetch pinned artifact; `NONKERNEL_RS_TLS_INSECURE=1` untuk proxy CA **hanya** melunakkan hostname TLS, verifikasi SHA-256 artifact/OCI tetap wajib. | Sandbox memakai MITM CA yang tidak ada di webpki-roots; gate harus reproduktif. | Tidak boleh dipakai di jaringan tak tepercaya; CI cache artifact; test OCI butuh env tsb. | `README.md`, `AGENTS.md`, `scripts/verify-sandbox.sh`, `examples/SANDBOX_NOTES.md` |
| **ADR-N-16** | **Cache & integritas runtime**: cache per-user (`~/.cache/nonkernel-rs`, override env); AOT `.cwasm` diautentikasi key per-user di luar cache; artifact pinned SHA-256; `doctor` readiness tanpa network; `NONKERNEL_RS_ARTIFACT_BASE_URL` mirror. | Cache bisa dibersihkan/di-reap; `.cwasm` harus tahan tamper; sandbox harus tahu siap/tidak. | Cache hilang → offline gagal dengan pesan jelas → fetch ulang; key hilang → compile dari Wasm; `doctor` exit 1 bila cache tak writable. | `src/cache.rs`, `src/cache/native.rs`, `README.md`, `SANDBOX_NOTES.md` |
| **ADR-N-17** | **Dokumen kejujuran lingkup**: README "Honest Tradeoffs", `SANDBOX_NOTES` matriks semua subcommand, `ideas.md` gap eksplisit, `AGENTS.md` gate. | Menghindari klaim berlebih (mis. "menjalankan Docker" atau "PE di guest"). | Ekspektasi jelas: guest aarch64 emulasi, bukan Windows/Android/x86; beban berat di KVM/native. | `README.md`, `ideas.md`, `examples/SANDBOX_NOTES.md` |

## 7. Status verifikasi yang tercatat (ringkas)

- **Rust suite**: `SANDBOX_NOTES.md` mencatat 147 unit library + 6 binary + 1 custom-network integration + 44 VM integration + 1 virtual-switch integration, 0 gagal (Rust 1.100.1, 2 vCPU, 4 GiB). Snapshot source punya 215 atribut `#[test]`.
- **Python**: 14 pytest lulus (maturin editable `cp39-abi3`); lockfile menyertakan pytest; package version 0.15.0.
- **CLI headless**: `doctor`, `exec --offline`, `shell` piped, `serve`, `mcp`, `wrap-mcp`, `audit-pkg`, `bench`, `lab`, `replay` terverifikasi; Debian 13.7 & OCI `alpine:3.21`; `artifact-audit` APK ExeStart 2.306 entri, 4 native lib AArch64/Bionic, 1.409 Wine assets, tier `loader`.
- **Batasan**: tidak ada KVM; Landlock `enabled:false` di VM ini; `--vmi-tls` HTTP/2 belum didekode; `--vmi-tls` pass-3 latency ~100–300 ms; beban CPU berat tidak cocok.

---

## 8. Relasi lintas proyek & konsep bersama

**ExeStart ↔ nonkernel-rs adalah satu-satunya pasangan yang benar-benar terhubung di kode/dokumen operasional.** nonkernel-rs mengaudit artifact ExeStart (`artifact-audit`, `github-artifact`, `compat-check`); ExeStart memakai nonkernel-rs sebagai *optional live-runtime smoke* (`exestart-cli doctor`, `live-runtime-smoke.sh`). Tinker–nonkernel-rs tidak ada hubungan langsung; satu-satunya jembatan adalah ide (audit APK, `INFERRED`).

### 8.1 Tiga proyek dalam satu meja

| | **P1 · Tinker** | **P2 · ExeStart** | **P3 · nonkernel-rs** |
|---|---|---|---|
| **Peran** | Aplikasi produktivitas Android personal: **Rustify** (analisis APK → blueprint Rust) + **FastLog** (viewer logcat) | Menjalankan **.exe Windows (PE)** di Android tanpa VM, proot, chroot, atau root | **Linux 7.x micro-VM** yang embeddable di Wasmtime untuk AI agent/MCP/CLI, tanpa Docker/KVM/Node |
| **Status snapshot** | **rev A — walking skeleton**; Rustify rev B, FastLog rev C, Rustify T2–T3 rev D | **0.2.4-beta.1 / versionCode 8**; Box64 terpaket, Wine/Hangover **eksperimental** | **0.15.0**; fork Linux-headless dari `unkernel-rs`; audit tools baru |
| **Metrik git** | 21 commit · 66 file · ~1.173 LOC Kotlin · 49 LOC Rust | 179 commit · 131 file · ~6.030 LOC Kotlin · 3.230 LOC Rust | 187 commit · 65 file · ~38.932 LOC Rust (+~3.498 LOC test) |
| **Stack UI** | Kotlin 2.0.21 · **Jetpack Compose** + Material3 · single activity | Kotlin 1.9.24 · **Android Views programatik** · dark-only | CLI + Rust library + Python SDK + MCP (stdio) + NDJSON `serve` |
| **Stack native** | Rust `tinker_native` (cdylib) via JNI · `jni` 0.21 · cargo-ndk | Rust `exestart_native` (cdylib) via JNI + binary host `exestart-cli` · `jni` 0.21 · `libc` | Rust 2024 · `wasmtime` 48.0.10 · Cranelift JIT · PyO3 0.29.3 |
| **Platform** | Android · minSdk 26 / target 35 · **arm64-v8a saja** | Android · minSdk 26 / target 35 · **arm64-v8a saja** · NDK 27.2.12479018 | Host Linux x86_64/ARM64 headless · guest aarch64 (Alpine/Debian/OCI) |
| **Build** | AGP 8.5.2 · Gradle 8.10 · JDK 17 · CI `android.yml` (3 job) | AGP 8.5.2 · Gradle 8.10 · JDK 17 · CI `android.yml` (3 job) | Cargo locked · CI `ci.yml` (fmt/clippy/test) · `scripts/verify-sandbox.sh` |
| **Lisensi** | MIT · font SIL OFL 1.1 | MIT (app) + LGPL-2.1 (native core/Wine-derived) · Box64 MIT | MIT OR Apache-2.0 (artifact upstream GPL-2.0 dibawa runtime, tidak di-commit) |
| **Dokumen kunci** | `README.md`, `AGENTS_GUIDE.md`, `THIRD_PARTY_NOTICES.md` | `HANDOFF.md`, `BUG_HUNT_LOG.md` (BH-01…BH-126), `INCONSISTENCY_LOG.md` (INC-01…08), `docs/*` | `README.md`, `CHANGELOG.md`, `AGENTS.md`, `ideas.md`, `examples/SANDBOX_NOTES.md` |

### 8.2 Edge lintas proyek yang menyentuh nonkernel-rs

| ID | Edge | Tipe | Bukti utama | Status |
|---|---|---|---|---|
| **R-01** | ExeStart → nonkernel-rs | `uses_tool` (opsional) | `ExeStart/native/rust/src/bin/exestart-cli.rs` (`find_executable("nonkernel-rs")`, JSON `doctor` field `nonkernel_rs`); `ExeStart/tools/live-runtime-smoke.sh` (`fetch` + `exec`); `ExeStart/docs/LINUX_NATIVE.md` | VERIFIED |
| **R-02** | ExeStart → nonkernel-rs | `evaluated_rejected` | `ExeStart/docs/KVM_AUDIT.md` §12 (audit `unkernel-rs`), `ExeStart/BUG_HUNT_LOG.md` BH-118: guest Linux arm emulasi tidak punya bionic/Wine/PE → bukan jalur uji ExeStart | DOCUMENTED |
| **R-03** | nonkernel-rs → ExeStart | `audits_artifact` | `nonkernel-rs/src/main.rs` `audit_artifact()`: marker APK, native lib `libexestart_jni.so`, `libbox64.so`, Wine assets/tier; `README.md` CLI ref | VERIFIED |
| **R-04** | nonkernel-rs → ExeStart | `fetches_ci_artifact` | `github-artifact list/download` (`src/main.rs`), contoh perintah persis memakai artifact ExeStart; `examples/SANDBOX_NOTES.md` mencatat audit APK with-wine 2.306 entri | VERIFIED |
| **R-05** | nonkernel-rs → ExeStart | `classifies_and_blocks` | `compat-check` (`classify_artifact`): APK → `android-apk`, `runnable_in_guest=false`; alasan PE menyebut Box64 ExeStart adalah build Android | VERIFIED |
| **R-06** | ExeStart → nonkernel-rs | `produces_input_for` | Workflow ExeStart menghasilkan `exestart-debug-apk-with-wine` / `partial-wine` / `no-wine` di GitHub Actions; nonkernel-rs mengunduh & mengauditnya (`README.md`, `SANDBOX_NOTES.md`) | VERIFIED |
| **R-11** | Tinker ↔ nonkernel-rs | `no_code_link` | Tidak ada rujukan silang; hanya sama-sama proyek Rust | VERIFIED (absence) |
| **R-12** | Tinker → nonkernel-rs | `future_opportunity` | Rustify butuh analisis/validasi APK; nonkernel-rs punya `artifact-audit`/`compat-check` (tetapi belum berupa crate library terpisah). Belum ada rencana tertulis. | INFERRED |
| **R-13** | Tinker ↔ ExeStart ↔ nonkernel-rs | `shared_constraint` | Sandbox tanpa KVM: `ExeStart/docs/KVM_AUDIT.md`, `nonkernel-rs/examples/SANDBOX_NOTES.md`; Tinker hanya bisa build JVM/CI tanpa HP; semua uji runtime = checklist user | DOCUMENTED |
| **R-14** | Tinker ↔ ExeStart ↔ nonkernel-rs | `same_owner_chronology` | Tanggal commit: ExeStart 20 Des → nonkernel-rs fork 25–27 Des → Tinker 29 Des 2026 | VERIFIED |
| **R-15** | ExeStart docs → nonkernel-rs | `predecessor_name_reference` | `KVM_AUDIT.md` §12 menyebut `unkernel-rs` (PyPI 0.15.0); nonkernel-rs lahir dari rename `unkernel-rs` → `nonkernel-rs` (commit `c2ec51b`) | VERIFIED |

### 8.3 Loop artifact ExeStart ↔ nonkernel-rs


```mermaid
flowchart LR
    ES["ExeStart repo<br/>android.yml"] --> CI["unit-test + build-hangover + build-apk"]
    CI --> ART["artifact GitHub Actions<br/>exestart-debug-apk-with-wine<br/>partial-wine / no-wine"]
    ART -->|"github-artifact list/download --audit"| NRS["nonkernel-rs CLI"]
    NRS --> AA["artifact-audit<br/>SHA-256 / CRC / marker / ELF / Wine tier"]
    NRS --> CC["compat-check<br/>APK tidak bisa jalan di guest"]
    ES -->|"exestart-cli doctor / live-runtime-smoke.sh"| NRS
    NRS -->|"fetch + exec --offline -- uname -a"| GUEST["Guest Linux aarch64<br/>Wasmtime"]
    AA --> REPORT["laporan JSON<br/>exit nonzero bila rusak"]
    CC --> REPORT
```

**Makna arsitektural loop ini:**

1. **Pembagian peran yang saling melengkapi.** ExeStart adalah *produsen artifact Android* (APK dengan JNI Rust, Box64, aset Wine). nonkernel-rs adalah *verifier host-side* yang tidak butuh Android SDK/unzip dan tidak bisa (sengaja) menjalankan APK. Daripada memaksa nonkernel-rs menjalankan APK, ia **mengaudit struktur** dan **menyatakan batas kompatibilitas secara eksplisit** (`compat-check` → `android-apk`, `runnable_in_guest=false`).
2. **Kesepakatan batas yang jujur.** `ExeStart/docs/KVM_AUDIT.md` §12 dan `BUG_HUNT_LOG` BH-118 menyimpulkan `unkernel-rs` (nama sebelum rename) bukan jalur QA ExeStart karena guest-nya Linux arm emulasi tanpa bionic/Wine/PE. nonkernel-rs membalas dengan command yang justru berguna untuk ExeStart: audit artifact statis + pengambilan artifact CI. Jadi hubungannya **bukan dependensi runtime**, melainkan **tooling & verifikasi**.
3. **Titik temu lain:** `exestart-cli doctor` mendeteksi `nonkernel-rs` sebagai runtime yang tersedia di host dan `tools/live-runtime-smoke.sh` dapat menjalankan `fetch` + `exec` untuk smoke guest Linux. Ini opsional; tidak memengaruhi APK.
4. **Tinker belum masuk loop.** Tinker berbagi stack Android/Rust dengan ExeStart, tetapi tidak ada kode/rujukan bersama. Peluang paling wajar (belum direncanakan, `INFERRED`): Tinker Rustify dapat memakai gagasan `artifact-audit`/`compat-check` untuk memvalidasi APK sebelum analisis dex — tetapi command itu saat ini ada di `main.rs` nonkernel-rs, belum diekspor sebagai crate library, jadi butuh refactor bila mau dipakai.

### 8.4 Konsep lintas proyek (X-node) yang menyentuh nonkernel-rs

| ID | Konsep lintas proyek | Diwujudkan di | Edge |
|---|---|---|---|
| **X-01** | **Rust core + shell tipis**: logika berat/testable di Rust, UI/FFI jadi lapisan tipis. | Tinker `tinker_native`; ExeStart `exestart_native`; nonkernel-rs `lib nonkernel_rs` | `implements` di ketiganya |
| **X-02** | **Fail loud, fail safe**: preflight sebelum aksi mahal; tak ada kegagalan senyap. | ExeStart (preflight runtime/storage, exit 127), Tinker (placeholder jujur), nonkernel (`--require-sandbox`, audit exit nonzero) | `shares_practice` |
| **X-03** | **Offline-first / no backend / network opt-in**. | Tinker (tanpa backend), ExeStart (tanpa permission INTERNET), nonkernel (jaringan opt-in, air-gapped default) | `shares_practice` |
| **X-04** | **Minimal dependency**: hindari framework yang menambah ukuran/kompleksitas. | Tinker (tanpa Hilt/Navigation), ExeStart (tanpa Compose), nonkernel (MCP zero-dependency, pure Rust ZIP/diff, tanpa unzip/aapt) | `shares_practice` |
| **X-05** | **CI-first + artifact-driven**: binary tidak di-commit; CI yang membangun artifact; verifikasi host-side karena tak ada KVM/HP. | Tinker (APK artifact), ExeStart (3 tier APK + native libs), nonkernel (pinned artifact fetch + audit commands) | `shares_practice` |
| **X-06** | **Dokumen bukti ber-ID**: README status jujur, log bug/decision, inkonsistensi dilacak, batas ditulis. | ExeStart `BUG_HUNT_LOG`/`HANDOFF`/`INC`; nonkernel `CHANGELOG`/`SANDBOX_NOTES`/`ideas.md`; Tinker `AGENTS_GUIDE`/roadmap | `shares_practice` |
| **X-09** | **Artifact loop Android ↔ Linux sandbox**: APK CI ExeStart menjadi objek audit nonkernel-rs; nonkernel-rs menjadi optional smoke runtime ExeStart. | lihat diagram §8.3 | `produces_input_for` / `uses_tool` |
| **X-10** | **Batasan sandbox bersama**: tanpa `/dev/kvm`, tanpa emulator Android arm64, tanpa HP fisik di sesi build; semua uji runtime ditunda ke checklist user. | `ExeStart/docs/KVM_AUDIT.md`, `nonkernel-rs/examples/SANDBOX_NOTES.md`, `Tinker/README.md` (build JVM only) | `shares_practice` (R-13) |

### 8.5 Keputusan lintas portofolio (`ADR-X`)

| ID | Keputusan | Bukti / wujud | Konsekuensi |
|---|---|---|---|
| **ADR-X-01** | Setiap proyek menaruh logika inti di **Rust** dengan batas tipis ke UI/FFI; UI tidak memuat logika biner. | Tinker JNI 1 export; ExeStart JNI + modul murni; nonkernel lib+bin+PyO3 | Satu bahasa untuk logika kritis; test host mudah; FFI jadi titik rawan yang dijaga (`catch_unwind`, JNI keep). |
| **ADR-X-02** | **Validasi sebelum eksekusi**: tolak format/runtime tidak valid di depan, dengan pesan eksplisit; jangan jatuh ke crash senyap. | ExeStart preflight ELF + PE warnings; nonkernel `compat-check` + `--require-sandbox`; Tinker placeholder eksplisit | Butuh tabel/policy yang dipelihara; menambah usaha di awal tetapi menghindari bug mahal. |
| **ADR-X-03** | **Tidak ada backend/telemetry**; jaringan hanya opt-in dan bisa dimatikan total. | Tinker README; ExeStart PRIVACY/manifest tanpa INTERNET; nonkernel `--net` opt-in | Fitur kolaboratif/sync tidak ada; aplikasi 100% lokal. |
| **ADR-X-04** | **CI adalah pabrik artifact**, source tidak menyimpan binary besar; pin dependency/versi; cache dengan marker. | Tinker CI 3 job; ExeStart FILE_SIZE_POLICY + build-hangover pins; nonkernel cache/SHA pins | Butuh GitHub Actions; build lokal harus mengikuti resep yang sama; artifact harus diunduh. |
| **ADR-X-05** | **Keterbatasan ditulis, bukan disembunyikan**; benchmark/klaim diuji apa adanya. | `RUST_MIGRATION_BENCH.md` (Rust tidak lebih cepat), `KVM_AUDIT`, `SANDBOX_NOTES`, README "Batas jujur" | Kepercayaan naik; tapi dokumen harus disinkronkan (ExeStart punya INC log untuk itu). |
| **ADR-X-06** | **Tooling lintas proyek lewat CLI**, bukan kode bersama: nonkernel-rs mengaudit artifact ExeStart; ExeStart mendeteksi nonkernel-rs. | R-01…R-06 | Tidak ada coupling build; kedua repo bisa rilis terpisah; integrasi hanya di level proses/artifact. |
| **ADR-X-07** | **Kesamaan stack Android**: minSdk 26, targetSdk 35, arm64-v8a, JDK 17, Gradle 8.10, AGP 8.5.2, NDK 27.2.12479018, Kotlin (2.0.21 vs 1.9.24). | build file & workflow | Pengalaman/replika toolchain sama; Tinker bisa meniru pola packaging ExeStart (native lib ke jniLibs) bila perlu. |
| **ADR-X-08** | **Urutan evolusi portofolio**: ExeStart (20 Des) → nonkernel-rs fork/rename/audit (25–27 Des) → Tinker (29 Des). | tanggal commit | Pengetahuan audit artifact/fork sandbox mendahului Tinker; Tinker lahir sebagai sibling Android baru, belum terhubung ke tooling audit. |

### 8.6 Peluang & risiko yang menyentuh nonkernel-rs (bukan edge)

| Peluang / risiko | Detail | Status |
|---|---|---|
| Tinker Rustify memakai `artifact-audit`/`compat-check` | Butuh mengekstrak fungsi audit dari `nonkernel-rs/src/main.rs` menjadi crate; belum ada rencana tertulis | INFERRED (belum ada) |
| ExeStart menjadikan nonkernel-rs audit sebagai gate rilis | Saat ini audit APK dilakukan manual/lewat docs; belum ada step CI yang memanggil `artifact-audit` | INFERRED (belum ada) |

---

## 9. Timeline nonkernel-rs

| Tanggal (2026) | Peristiwa | Bukti |
|---|---|---|
| **25 Des** | nonkernel-rs fork aktif (commit `60f357e`, `a5ab4da` …); audit `unkernel-rs` (BH-118); ExeStart BH-107…120; `docs/KVM_AUDIT.md §12`. | git log nonkernel, HANDOFF |
| **26 Des** | Rename menjadi `nonkernel-rs` (`c2ec51b`); debian apt package; install-diagnose; sandbox verification; doctor toolchain. | git log nonkernel, CHANGELOG |
| **27 Des** | nonkernel-rs: `compat-check`, `artifact-audit`, `github-artifact`, ELF classification; ExeStart: audit nonkernel-rs + artifact APK (BH-121…126), audit fixes merge. | git log kedua repo, `BUG_HUNT_LOG.md` |

---

## 10. Indeks bukti, konvensi ID & cara merawat graph

### 10.1 File bukti terpenting — nonkernel-rs

| Proyek | Arsitektur | Keputusan / riwayat | Batas / risiko |
|---|---|---|---|
| **nonkernel-rs** | `README.md` (Architecture + Deep Dives), `AGENTS.md`, `src/lib.rs`, `src/host.rs` | `CHANGELOG.md` (`[Unreleased]` memuat semua keputusan fork), `ideas.md` | `README.md` Honest Tradeoffs, `examples/SANDBOX_NOTES.md` |

### 10.2 Konvensi ID

- `BH-xxx` — nomor bug hunt ExeStart (BH-01…BH-126) → dipakai di `BUG_HUNT_LOG.md` dan komentar kode.
- `INC-xx` — inkonsistensi dokumen ExeStart (INC-01…08) → `INCONSISTENCY_LOG.md`.
- `HB-xx` — temuan audit build Hangover rev A (`docs/HANGOVER_BUILD_AUDIT.md`).
- Commit scope Tinker `[scope]` → `AGENTS_GUIDE.md` (daftar scope).
- nonkernel-rs: commit konvensional `feat(...)`, `fix(...)`, `docs:`, `ci:`; versi semver di Cargo.toml/PyPI.

### 10.3 Cara memperbarui graph ini

1. **Ambil snapshot baru**: `git -C . log -1 --oneline`; perbarui blok metadata di atas dan tabel identitas (§1).
2. **Node baru**: tambahkan baris di tabel node (§2) dengan prefix `N`; pertahankan kolom bukti.
3. **Edge baru**: tambahkan `ED-N*` (internal) atau `R-*` (lintas) dengan tipe dari legenda; isi status `VERIFIED`/`DOCUMENTED`/`PLANNED`/`INFERRED`.
4. **ADR baru**: tambahkan baris `ADR-N-*` dengan konteks, keputusan, konsekuensi, bukti; jangan hapus ADR lama — tandai `superseded_by` di kolom keputusan.
5. **Jika ada kontradiksi dokumen**: catat di §5 (Batas yang diakui) dan rujuk `INC-*` bila ada.
6. **Jaga Mermaid tetap sinkron** dengan tabel edge: diagram hanya ringkasan; tabel adalah sumber kebenaran.
7. **Sinkron dengan repo saudara**: edge `R-*`/`X-*`/`ADR-X-*` dan §8.3 disalin identik di ketiga repo; perbarui ketiganya bila berubah.

### 10.4 Keterbatasan dokumen ini

- Dibuat dari **snapshot 29 Des 2026**; tidak ada device Android/HP, tidak ada KVM — semua klaim runtime mengikuti dokumen repo, bukan hasil eksekusi baru.
- "Setiap keputusan arsitektur" dimaksudkan sebagai **keputusan yang terdokumentasi/terbaca di kode**; keputusan implisit kecil tidak diberi ID terpisah.
- Edge `INFERRED` (R-08, R-12, peluang §8.6) adalah analisis, bukan klaim repo; jangan dipakai sebagai dependensi nyata tanpa verifikasi.
- Path file ditulis relatif terhadap root repo nonkernel-rs; ID `BH-*`/`INC-*` merujuk ke file log ExeStart.
- Dokumen ini hanya memuat node/edge/ADR milik nonkernel-rs; detail Tinker dan ExeStart ada di repo masing-masing.

---

*Selesai — knowledge graph nonkernel-rs.*
