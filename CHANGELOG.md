# Changelog

Notable changes to `unkernel-rs`. Full commit history and compare links are available on [GitHub Releases](https://github.com/MoonVibes0012/unkernel-rs/releases).

## [Unreleased]

- **`--pkg` package pre-install for `exec`:** repeatable/comma-separated `--pkg jq,python3` installs as root before the user command — Alpine `apk add --no-cache` (default; default `https://dl-cdn` repo line rewritten to plain HTTP because the guest CA store lacks the intercepting proxy root) or Debian `apt-get install -y --no-install-recommends` under `--distro debian` (sources already plain `http://deb.debian.org`; set `DEBIAN_FRONTEND=noninteractive`; use `--mem 512+` for dpkg). With `--disk` the overlay upperdir persists on the ext4 disk, so a later `--offline --disk` boot reuses installed binaries. Guard rails fail fast when `--offline` is set, `--net` is missing, the distro is unsupported, or a package name contains shell metacharacters. CLI integration tests cover offline, missing-net, unsafe-name, and unsupported-distro rejection; live smoke installed Alpine `jq 1.8.2` + `Python 3.14.11` and Debian `jq 1.7`, then reused both on offline second boots.
- **`text_diffs` across MCP and serve NDJSON:** `vm_diff`, `vm_branch_exec`, and the `serve` `diff` command now group unified hunks under `text_diffs` (one entry per workspace with `{path, diff}`) alongside the created/modified/deleted path lists; `exec --json --show-diff` returns the same grouped structure via the shared `Vm::workspace_text_hunks` helper. The MCP integration test asserts a parent `vm_diff` hunk for a new file and a branch-exec hunk for its own staged file.
- **Unified text hunks for `:cow --show-diff`:** new pure `src/difflines.rs` renders a bounded LCS unified diff (`--- a/`, `+++ b/`, `@@ ... @@` hunks with 3 lines of context; binary files and >4 000-line files are skipped). `exec --show-diff` now prints `diff <path>` hunks for changed/new text files after the path listing; `--json` payloads gain a `cow_text_diffs` array with the same hunks. `Vm::read_workspace_base_file` exposes host baseline bytes (ignoring the overlay) for before/after comparison; six unit tests cover modifications, additions, deletions, binary skip, and oversized skip.
- **Compact human `--report` summary:** non-JSON `exec --report` now prints a compact verdict block on stderr (verdict/exit, isolation posture, event counters, comms/domains, boot timings, COW diffs); `exec --json --report` still emits the full machine-readable JSON. New pure `render_human_report` helper with unit tests covering PASS/ERROR rendering. The verdict also aggregates per-connection `net.close` counters into `network_tx_bytes` / `network_rx_bytes` (rendered as a compact `net io : tx=… rx=…` line when traffic flowed) and a top-10 `network_connections` breakdown sorted by bytes; the human report lists up to five `host:port` targets with TX/RX totals. The verdict also sums `vm.resumed.paused_ms` into `summary.frozen_ms` (human `freeze  : host-paused N ms` line) so paused/zero-CPU time is visible alongside boot timings.
- **Headless `shell` / `replay fork` mode:** both commands keep the interactive PTY REPL on a real TTY; when stdin is piped (agent/CI, no terminal) they now bridge a guest `sh -s` over the stdio pipe protocol and exit on EOF with the guest code instead of blocking in a PTY read loop. A CLI integration test feeds a command through piped stdin and asserts clean exit and output.
- **Headless sandbox hardening pass (x86_64, no KVM/Docker/display):** removed the unusable FreeBSD guest download/boot flow (`prepare_freebsd_artifacts`, `freebsd_base_url`, the multi-vCPU FreeBSD guard, and the non-Linux readiness branch in `src/host.rs`); `--distro freebsd` now fails fast with a clear Linux/Wasmtime compatibility error. The `serve` NDJSON handshake reports the sandbox degrade `reason`; the Landlock integration test accepts either `enabled:true` + ABI or `enabled:false` + reason. Verified on this VM: `cargo test --release --locked` → 142 library unit + 43 VM integration + 7 supporting tests, 0 failed; `cargo fmt --check` and `cargo clippy --all-targets -- -D warnings` clean; offline Alpine boot reports `Linux unkernel 7.3.4+ … aarch64`; `bench --offline --json` JIT speedup ~1.68×, peak RSS ~109 MiB; `mcp --offline` initialize + tools/list over stdio OK. Python SDK gate also green here: `maturin 1.17 develop --release` builds the `cp39-abi3` extension and `pytest bindings/python/tests` → 14 passed in ~37 s. Optional Debian guest verified offline too: `exec --distro debian --mem 384` boots Debian 13.7 (trixie) aarch64 with matching `/etc/os-release` after the pinned ~75 MiB `debian.erofs` pull.
- **Linux-headless fork adaptation:** Removed non-Linux build paths (`windows-sys`, Windows console/credential/extern blocks, macOS gates), non-Linux CI/release/PyPI jobs, and GUI-only assets (`desktop_vnc.py`, `catch_me_if_you_can.rs/.html`). Linux `exec`/`shell`/`serve`/`mcp`/`wrap-mcp`/`bench`/`lab`/`replay`, the library, Python SDK, Alpine/Debian/OCI guest paths, Landlock self-sandboxing, and the full test suite are unchanged and green on a headless x86_64 sandbox without `/dev/kvm` or Docker.
- **Local Linux verification hardened:** Removed the last `#[cfg(unix)]` / `#[cfg(target_os = "linux")]` test gates and the non-Linux `/dev/urandom` fallback from `sandbox::fill_random` (Linux `getrandom(2)` only). The Python wheel builds locally with `maturin --release` (`cp39-abi3 manylinux x86_64`) and `pytest bindings/python/tests` passes 14/14 VM cases; Rust suite: 138 unit + 51 integration, 0 failed.
- **Full CLI smoke matrix on the headless VM:** `doctor`, `images`, `exec`, `shell`, `serve` NDJSON, `mcp` stdio (12 tools), `wrap-mcp` stdio bridge, `audit-pkg --json` (PASS), `bench` (JIT vs interpreter), `lab` (switch stats/MACs), and `replay list/inspect/diff-ram` all verified offline; the sandbox-notes matrix records the exact commands and outputs.
- **Advanced feature verification:** Debian 13 offline boot, OCI `alpine:3.21` pull + COW boot, persistent ext4 `/data` disk across two boots, `--sinkhole` audit events, `-p` host→guest TCP forward, MCP `vm_snapshot`/`vm_branch_exec`/`vm_inspect`, and serve `snapshot`/`restore` round-trips all exercised. The dormant Linux-`None` OCI metadata store was audited and retained to preserve COW link/whiteout semantics; notes document why.
- **Security-flag and console verification:** Landlock ABI v3 reports `enabled: true` under `--sandbox`; `--require-sandbox` fail-closed path, `--console` kernel stream, `--tcp-console` listener, `--secret NAME=HOST_ENV@host` placeholder injection, `--vmi-tls --tls-keylog` audit event, and the release example build were all exercised; the lockfile's optional Windows transitive entries were audited and kept for `--locked` consistency.
- **Additional image and cache-path checks:** `debian:bookworm-slim` OCI boot verified upstream (Debian 12 aarch64); `UNKERNEL_RS_CACHE_DIR` override fetch/doctor/offline-boot verified; the FreeBSD guest path was removed in this sandbox pass; a repo-wide secret/link scan found only synthetic test fixtures and valid fork attribution links.
- **Structured end-of-run verdict (`exec --report`):** new pure aggregation in `src/report.rs` emits `PASS` / `ERROR` / `SUSPICIOUS` JSON with sandbox posture, blocked DNS/TCP decisions, sensitive reads, decrypted-TX and unexpected POST/PUT writes, unique comms/domains, pending approvals, boot/JIT stats, and `:cow` diffs; four pure unit tests cover verdict rules; `exec --json` embeds the report under `report`.
- **`doctor` readiness command:** `unkernel-rs doctor` (with `--json`) reports OS/arch, CPU count, host memory, cache-directory writability, cached distro images, the informational `/dev/kvm` note, and the TLS-override state. It performs no network download and exits 1 when the cache directory cannot be created or written.
- **Sandbox TLS fallback:** `UNKERNEL_RS_TLS_INSECURE=1` accepts a TLS-intercepting proxy certificate whose CA is absent from `webpki-roots`; hostname verification is relaxed but pinned SHA-256 artifact verification remains mandatory. `doctor` reports whether the override is active.
- **Headless compatibility audit:** README and `examples/SANDBOX_NOTES.md` document the workloads that run without KVM/Docker/display (exec, serve, MCP wrap, audit-pkg, snapshots, Alpine/Debian/OCI pulls); GUI-only examples were removed from this Linux-headless fork.
- **Install-path clarity:** `README.md` and `bindings/python/README.md` now state that the PyPI wheel provides the Python SDK plus the `unkernel-mcp` stdio entry only; the `unkernel-rs` CLI (`exec`, `shell`, `serve`, `bench`, `doctor`, ...) is installed from `cargo install unkernel-rs`.
- **Scope documentation:** The README tradeoffs section explicitly states the guest is emulated `aarch64` Linux userspace (Alpine/Debian) and does not run FreeBSD kernels, Windows PE/Wine, Android bionic/APK workloads, or x86_64 binaries; those require a separate kernel/hypervisor stack or KVM-capable hardware.

## [v0.15.0] - 2026-12-24

**Time-travel debugging & offline RAM forensics for sandboxed Linux VMs — diff live memory without booting a VM or needing KVM.**

- **Bounded live-RAM timelines (`--timeline` / `replay`):** Capture rolling `.ukram` checkpoints with automatic `max_steps` / `max_bytes` budgets, rewind or fork any step in milliseconds, and drive timelines over `serve` NDJSON (`checkpoint`, `rewind`, `timeline`, `timeline_prune`, `diff_ram`).
- **Deterministic 4 KiB RAM diffing (`replay diff-ram`):** Compare any two `.ukram` snapshots offline for dirty page stats, VMI process births/exits, and priority-ranked forensic artifacts (novel ELFs, scripts, env secrets, JSON configs, high-entropy pages, URLs).
- **MCP & Python bindings + hardening:** Added `vm_ram_snapshot` / `vm_diff_ram` MCP tools, Python `TimelineRecorder` / `RamSnapshot.diff()` / `diff_ram_files()`, symlink rejection on timeline loads/prunes, `0600` snapshot permissions, and 16-vCPU offline diff support.

```bash
unkernel-rs serve --timeline ./tl --timeline-max-steps 10 --timeline-max-mb 64
unkernel-rs replay ./tl diff-ram 0 1 --json
```

## [v0.14.0] - 2026-12-23

- **Host-side secret injection & response scrubbing (`--secret`):** Pass `[NAME=]ENV_VAR@host[,host2]` so the guest only sees a random `UK_SECRET_*` placeholder. Real secrets are injected on the host into allowed HTTPS request headers (including `Authorization: Basic` for `git push`), blocked on plaintext HTTP / disallowed hosts / URLs / bodies, and scrubbed length-preservingly from upstream responses.
- **Git worktree hook defense:** Flag writes to `.git/hooks`, `.git/config`, and `.git/index` in the sensitive-path monitor.
- **JIT & vsock hardening:** Reject WebAssembly data segments in `validate_jit_wasm` and enforce `src_cid` matching on guest virtio-vsock frames.

```bash
unkernel-rs exec --secret GITHUB_TOKEN@api.github.com -- sh -c 'wget -qO- --header="Authorization: Bearer $GITHUB_TOKEN" https://api.github.com/user'
```

## [v0.13.1] - 2026-12-21

- **Runtime & I/O hardening:** Tightened TLS inspection, remote cache transport, and snapshot integrity validation.
- **Stricter bounds & JIT checks:** Bounded 9P filesystem, buffer, and parsing limits; improved host locking and error propagation; restricted unsupported WebAssembly table and element ops during JIT validation.

## [v0.13.0] - 2026-12-16

- **Pooled live RAM snapshots:** Added `VmPool::from_ram_snapshot` with offline and timeout `RestoreOptions` overrides (#6).
- **Fast snapshot archives & disk checks:** Added uncompressed `UKRM3` RAM snapshots and data disk identity verification (#7).

## [v0.12.0] - 2026-12-12

- **Custom networking hooks:** Added `NetDeviceFactory` support in `VmConfig` and `RamSnapshot::restore_with_options` (#5).
