# Sandbox / headless compatibility notes

Audit for containers without `/dev/kvm`, Docker/Podman, a display, or a browser.
This crate runs on Wasmtime/Cranelift, so KVM and a container daemon are not
required. This fork targets a headless **Linux x86_64** sandbox; items below
show what runs here and what was removed because it could not run here.

## Usable headless (this fork)

| Path | Why it works here |
|---|---|
| `nonkernel-rs exec --offline -- uname -a` | Boots cached Wasm Linux guest on the CPU interpreter/JIT |
| `shell`, `serve`, `mcp`, `wrap-mcp` | stdio/NDJSON agent workloads, no GUI |
| `audit-pkg` | Detonates npm/pip/apk commands inside the disposable guest |
| `bench`, `images`, `doctor` | Local reporting; `doctor --json` for automation |
| `lab`, `replay`, ram snapshots | In-process network lab and offline RAM forensics |
| Alpine / Debian distro images | Headless rootfs under `~/.cache/nonkernel-rs/` |
| OCI `--image alpine:3.21` | HTTPS pull without Docker; needs registry reachability |
| Python SDK (`bindings/python`) | Headless VM object API over stdio/VSOCK; no GUI; local `maturin` wheel build + 14 pytest cases green |

Fetch behind a TLS-intercepting proxy whose CA is absent from `webpki-roots`:

```bash
NONKERNEL_RS_TLS_INSECURE=1 cargo run --release -- fetch
```

The insecure flag relaxes certificate-hostname verification only; downloaded
artifacts are still rejected unless their SHA-256 matches the pinned constants.

The default cache on this host resolves to `/runtime/cache/user/nonkernel-rs`
(see `doctor --json`). That directory can be reaped between sessions, so after
a wipe an offline boot fails with a clear `unkernel.wasm not cached` message;
re-run `fetch` (with the insecure-TLS flag behind a proxy) before using
`--offline`. Point `NONKERNEL_RS_CACHE_DIR` at a durable directory to keep the
kernel/rootfs across restarts.

## Local verification on this headless x86_64 VM

The reproducible gate is:

```bash
scripts/verify-sandbox.sh --proxy --fetch --smoke
```

`--proxy` sets `NONKERNEL_RS_TLS_INSECURE=1` for the TLS-intercepting sandbox
network; `--fetch` downloads pinned artifacts; `--smoke` boots the cached
guest. Artifact SHA-256 and OCI digest verification remain enforced.

- `cargo fmt --all -- --check`, `cargo clippy --all-targets -- -D warnings`,
  and `cargo check --locked --all-targets` green on this VM
  (Rust 1.100.1, x86_64, 2 vCPU, 4 GiB RAM).
- `NONKERNEL_RS_TLS_INSECURE=1 cargo test --release --locked -- --test-threads=2`:
  147 library unit tests + 6 binary unit tests + 1 custom-network integration
  test + 44 VM integration tests + 1 virtual-switch integration test,
  0 failed (SMP JIT, OCI Alpine import,
  mitm/sinkhole TLS, VMI, RAM snapshots, `serve` sandbox handshake).
- Without `NONKERNEL_RS_TLS_INSECURE=1`, the only live-network failure observed
  was `oci_image_import_runs_alpine_without_docker`: the Docker Hub TLS
  handshake failed with `UnknownIssuer` because this sandbox terminates TLS.
  The test passes when the same proxy override used by `fetch` is set. The
  override only relaxes certificate-hostname verification; artifact SHA-256
  pins and OCI layer digest verification remain enforced.
- Fetch behind the TLS-intercepting proxy: `NONKERNEL_RS_TLS_INSECURE=1 cargo run
  --release -- fetch`; every downloaded artifact is still rejected unless its
  pinned SHA-256 matches. Without this flag the proxy CA is not trusted by
  rustls/webpki-roots and the download fails at TLS setup.
- Python SDK (`bindings/python`): `uv run --frozen pytest -q` builds the
  editable `cp39-abi3` extension and runs 14 tests in ~37 s. The lockfile now
  includes the pytest dev dependency group and matches package version
  `0.15.0`; the previous minimal lockfile still advertised `0.14.0` and did
  not declare pytest.
- Smoke run: `exec --offline -- uname -a` reports the emulated aarch64 Alpine
  guest (`Linux unkernel 7.3.4+ ... aarch64`); `doctor --json` reports
  `kvm_present:false`, `cache_writable:true`, `toolchain` with cargo/rustc/
  python3/uv available, and one warning until the distro image is fetched.
  After `fetch`, the cached Alpine image is present and the warning count is 0.

### CLI command matrix (headless, this VM)

| Command | Verified behavior here |
|---|---|
| `doctor --json` | READY; reports `kvm_present:false` informally; cache writable; 0 warnings once artifacts are cached |
| `images` | Lists cached `alpine.erofs` with size and release |
| `exec --offline -- …` | Boots Alpine aarch64; shell math/env/identity commands exit 0 |
| `shell` | TTY → interactive PTY REPL; piped/non-TTY stdin (headless/CI) bridges a guest `sh -s`, streams output, and exits cleanly on EOF |
| `serve --offline …` | NDJSON ready handshake, `exec` response, clean shutdown; when Landlock is denied the handshake reports `enabled:false` + a reason, and the guest is still bounded by wasmtime StoreLimits/epoch timeouts |
| `mcp --offline` | `initialize` + `tools/list` (12 tools) + `vm_exec` JSON-RPC over stdio |
| `wrap-mcp --offline -- …` | stdio bridge to a guest command (`cat`) round-trips bytes |
| `audit-pkg --ecosystem custom --cmd … --json` | Scorecard `verdict:"PASS"`; proc.exec and workspace diff telemetry collected |
| `bench --offline --json` | JIT-on sort 50k ~2.26 s vs interpreter ~3.77 s; boot ~0.49 s; peak RSS ~109 MiB |
| `lab --nodes 1 --run stats --run macs --json` | Switch0 node boots; port stats and MAC table emitted and exits 0 |
| `replay <dir> list / inspect / diff-ram` | Records boot + exec `.ukram` steps; inspect metadata and offline RAM diff JSON work |

### Advanced feature checks (this VM)

| Feature | Verified behavior here |
|---|---|
| `exec --distro debian --mem 384 -- …` | Debian 13.7 (trixie) aarch64 boots; `uname -a` → `aarch64 GNU/Linux`; `/etc/os-release` matches after the optional ~75 MiB `debian.erofs` pull (not downloaded by default `fetch`) |
| `exec --image alpine:3.21 -- …` | OCI/Docker Hub pull over HTTPS (insecure-TLS proxy flag) and COW rootfs boot; `/etc/apk` present |
| `--disk ./state.ext4` (two boots) | ext4 `/dev/wdb` mounted at `/data`; marker file survives a second offline boot; sparse 4 GiB host file; with `--disk`, the overlay upperdir lives under `/data/distros/<distro>/upper`, so `apk add` packages persist too |
| `exec --net --disk ./state.ext4 --pkg jq -- jq --version` | Alpine `apk` pre-install as root over the HTTP mirror before the user command; `--distro debian --mem 768 --pkg jq` uses `apt-get` the same way; a later `--offline --disk` boot reuses persisted binaries. Guard rails fail fast on `--offline`, missing `--net`, unsupported distros, and shell-metacharacter package names |
| `install-diagnose --offline --app "sleep 2" --diagnose "echo ok" --no-builtin-diagnostics --json` | Starts the app, runs user diagnostics in parallel, collects logs, and stops the app with TERM/KILL. A terminated long-running app reports `app_exit_code:143` while the workflow exits 0; an early nonzero app exit preserves that code after diagnostics run. Built-in system/process/memory/disk/network/app-log checks are enabled unless `--no-builtin-diagnostics` is passed |
| `artifact-audit ./app-debug.apk --json` | Pure-Rust SHA-256/CRC/ZIP audit works without Android SDK or `unzip`; on the ExeStart with-wine APK it reported 2,306 entries, valid CRC, four AArch64/Bionic native libraries, and 1,409 Wine assets with tier `loader` |
| `github-artifact list/download ...` | Uses `GITHUB_TOKEN`/`GH_TOKEN` and honors `NONKERNEL_RS_TLS_INSECURE=1`; list and small artifact download were verified against the private ExeStart run, then the downloaded ZIP was inspected with `unzip -l` |
| `github-artifact download ... --sha256 ... --audit` | Streaming SHA-256 verification and nested-APK extraction/audit are pure Rust and do not require `unzip`, Android SDK, or a device. A wrong digest removes the partial file and exits nonzero; an APK passed to `--pkg` is rejected before package-manager execution |
| `fetch --distro none --json` + `exec --json` | Verified live guest boot in the compact sandbox: kernel/initrd fetch and compile, then `uname -a` returned `Linux unkernel ... aarch64`; cached warm boot was about 0.5 s and peak RSS about 80 MiB. The proxy TLS CA required `NONKERNEL_RS_TLS_INSECURE=1` for the initial fetch; pinned digest verification remained active |
| `--sinkhole --audit` | DNS/TCP answered locally; JSONL emits `net.dns`, `net.connect`, `net.http`, `net.tls_decrypted` |
| `-p 127.0.0.1:HOST:GUEST` publish | Host TCP listener forwards into the guest; guest `nc` response reaches the host client |
| MCP `vm_snapshot` / `vm_branch_exec` / `vm_inspect` | Named in-memory snapshot, isolated branch exec, and VMI process list all return JSON |
| `serve` NDJSON `snapshot` / `restore` | Snapshot recorded (`ok:true`); restore reports `restored:"s1"` with fresh boot timings |
| `--net` outbound TLS | TCP/DNS egress exists; guest `wget` fails certificate verification behind the host MITM CA. Allow/deny policy itself is covered by Rust + Python tests; real external TLS depends on the network policy |
| `--sandbox` serve ready | Reports `enabled:true` + `landlock_abi` when the container permits Landlock; otherwise `enabled:false` with a degrade reason (this locked-down VM takes the latter). `--require-sandbox` fails closed when enforcement is unavailable |
| `--console` | Early kernel log (~102 lines, version banner, command line, memory zones) streams to guest stderr |
| `--tcp-console 127.0.0.1:PORT` | Listener binds and accepts; bytes are pushed only to attached PTY clients during interactive use (non-interactive `exec` emits no console stream) |
| `--secret NAME=HOST_ENV@host` | Guest receives a random `UK_SECRET_NAME_<16hex>` placeholder; the host value is injected only on allowed-host HTTPS flows |
| `--vmi-tls --tls-keylog --audit` | `net.tls_decrypted` audit event emitted; real key-log material and MITM TLS paths are covered by the Rust TLS integration tests (offline sinkhole answers plain HTTP) |
| `cargo build --release --examples` | Remaining example `python_warm_snapshot` builds as a release binary |
| `NONKERNEL_RS_CACHE_DIR=/tmp/...` | Fresh fetch populates the override directory; `doctor --json` reports it and a subsequent `--offline` boot succeeds |

The optional `--distro debian` rootfs (`debian.erofs`, ~75 MiB) was pulled
through the same TLS-insecure proxy fallback and SHA-256 pin check, then booted
offline; it stays out of the default `fetch` set to keep the base cache small.

### Lockfile note

`Cargo.lock` still lists target-specific `windows-sys` crates as transitive
optional entries; Cargo retains them for all platforms when resolving, and the
current Linux build ignores them. Removing the entries by hand would break
`--locked` consistency for cargo resolution without shrinking any compiled
artifact, so the lockfile is regenerated through normal `cargo` updates only.

## Removed: unusable in a display-less, Linux-only sandbox

| Removed item | Blocker in this sandbox |
|---|---|
| Windows target (`windows-sys`, `src/cache/native/windows.rs`, Windows console/extern blocks) | No Windows host; code cannot compile or run here |
| macOS target (`cfg(target_os = "macos")` paths, macOS CI/release/wheel jobs) | No macOS runner; not exercisable here |
| `bindings/python/examples/desktop_vnc.py` | Needs a VNC viewer / graphical host (Xvfb + x11vnc) |
| `examples/catch_me_if_you_can.rs` + `.html` | Browser-only red/blue WebUI demo; no display/browser here |
| Windows/macOS CI, release matrix entries, and PyPI wheel jobs | Non-Linux build targets unavailable in this environment |
| FreeBSD guest path (`prepare_freebsd_artifacts`, `freebsd_base_url`, `--distro freebsd` download/boot flow) | Wasmtime shared-memory model rejects the FreeBSD kernel image at instantiation; `--distro freebsd` now fails fast with a clear error |
| `/dev/kvm` microVM comparisons (`Firecracker`, `libkrun`) | No `/dev/kvm` device; host model is Wasmtime/Cranelift |

### Kept intentionally (compiles, Linux-hosted, but not exercised here)

- `src/oci/metadata.rs` and the `image_metadata` option threaded through
  `fs9p.rs`: production always supplies `None` on Linux (native filesystem
  modes/symlinks are used directly). The dormant store exists to keep the COW
  mode/link abstraction and its tests stable for OCI mounts; deleting it would
  change `validate_symlink_target` / whiteout semantics without a runtime
  benefit in this sandbox, so it was audited and retained behind `None`.
- `examples/python_warm_snapshot.rs` and `bindings/python/examples/ssh_into_vm.py`:
  build-only examples needing guest package setup; covered by compile gates,
  not executed headlessly.

## Platform notes

- The build assumes Linux: platform `cfg(windows)` / `cfg(target_os = …)` gates
  (including the remaining test-level gates) were removed; Linux paths are
  unconditional and `#[cfg(test)]` is the only `cfg` attribute left in the tree.
- Landlock self-sandboxing reports `enabled: false` with a reason when the
  kernel/container denies the syscall (e.g. kernels older than ABI v4); the VM
  still runs under wasmtime StoreLimits and epoch timeouts.
