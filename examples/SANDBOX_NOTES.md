# Sandbox / headless compatibility notes

Audit for containers without `/dev/kvm`, Docker/Podman, a display, or a browser.
This crate runs on Wasmtime/Cranelift, so KVM and a container daemon are not
required. This fork targets a headless **Linux x86_64** sandbox; items below
show what runs here and what was removed because it could not run here.

## Usable headless (this fork)

| Path | Why it works here |
|---|---|
| `unkernel-rs exec --offline -- uname -a` | Boots cached Wasm Linux guest on the CPU interpreter/JIT |
| `shell`, `serve`, `mcp`, `wrap-mcp` | stdio/NDJSON agent workloads, no GUI |
| `audit-pkg` | Detonates npm/pip/apk commands inside the disposable guest |
| `bench`, `images`, `doctor` | Local reporting; `doctor --json` for automation |
| `lab`, `replay`, ram snapshots | In-process network lab and offline RAM forensics |
| Alpine / Debian distro images | Headless rootfs under `~/.cache/unkernel-rs/` |
| OCI `--image alpine:3.21` | HTTPS pull without Docker; needs registry reachability |
| Python SDK (`bindings/python`) | Headless VM object API over stdio/VSOCK; no GUI; local `maturin` wheel build + 14 pytest cases green |

Fetch behind a TLS-intercepting proxy whose CA is absent from `webpki-roots`:

```bash
UNKERNEL_RS_TLS_INSECURE=1 cargo run --release -- fetch
```

The insecure flag relaxes certificate-hostname verification only; downloaded
artifacts are still rejected unless their SHA-256 matches the pinned constants.

## Local verification on this headless x86_64 VM

- `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, and
  `cargo build --release --locked` green.
- `cargo test --release`: 138 unit + 43 VM integration + 8 other Rust tests,
  0 failed (SMP JIT, OCI Alpine import, mitm/sinkhole TLS, VMI, RAM snapshots,
  Landlock `serve`).
- Python SDK: `maturin build --release` produces
  `unkernel_rs-0.15.0-cp39-abi3-manylinux_2_34_x86_64.whl`;
  `pytest bindings/python/tests` → 14 passed (exec/shell/COW branching,
  VMI TLS audit, freeze-on-ask, port forwarding, snapshot round-trip, MCP stdio).
- Smoke run: `exec --offline -- uname -a` reports the emulated aarch64 Alpine
  guest (`Linux unkernel 7.3.4+ ... aarch64`).

### CLI command matrix (headless, this VM)

| Command | Verified behavior here |
|---|---|
| `doctor --json` | READY; reports `kvm_present:false` informally; cache writable; 0 warnings once artifacts are cached |
| `images` | Lists cached `alpine.erofs` with size and release |
| `exec --offline -- …` | Boots Alpine aarch64; shell math/env/identity commands exit 0 |
| `shell` | REPL works on piped stdin; full PTY mode needs a real terminal (no GUI dependency) |
| `serve --offline …` | NDJSON ready handshake, `exec` response, clean shutdown; Landlock degrades to `enabled:false` |
| `mcp --offline` | `initialize` + `tools/list` (12 tools) + `vm_exec` JSON-RPC over stdio |
| `wrap-mcp --offline -- …` | stdio bridge to a guest command (`cat`) round-trips bytes |
| `audit-pkg --ecosystem custom --cmd … --json` | Scorecard `verdict:"PASS"`; proc.exec and workspace diff telemetry collected |
| `bench --offline --json` | JIT-on sort 50k ~2.26 s vs interpreter ~3.77 s; boot ~0.49 s; peak RSS ~109 MiB |
| `lab --nodes 1 --run stats --run macs --json` | Switch0 node boots; port stats and MAC table emitted and exits 0 |
| `replay <dir> list / inspect / diff-ram` | Records boot + exec `.ukram` steps; inspect metadata and offline RAM diff JSON work |

### Advanced feature checks (this VM)

| Feature | Verified behavior here |
|---|---|
| `exec --distro debian -- …` | Debian 13 (trixie) aarch64 boots offline; `/etc/os-release` matches |
| `exec --image alpine:3.21 -- …` | OCI/Docker Hub pull over HTTPS (insecure-TLS proxy flag) and COW rootfs boot; `/etc/apk` present |
| `--disk ./state.ext4` (two boots) | ext4 `/dev/wdb` mounted at `/data`; marker file survives a second offline boot; sparse 4 GiB host file |
| `--sinkhole --audit` | DNS/TCP answered locally; JSONL emits `net.dns`, `net.connect`, `net.http`, `net.tls_decrypted` |
| `-p 127.0.0.1:HOST:GUEST` publish | Host TCP listener forwards into the guest; guest `nc` response reaches the host client |
| MCP `vm_snapshot` / `vm_branch_exec` / `vm_inspect` | Named in-memory snapshot, isolated branch exec, and VMI process list all return JSON |
| `serve` NDJSON `snapshot` / `restore` | Snapshot recorded (`ok:true`); restore reports `restored:"s1"` with fresh boot timings |
| `--net` outbound TLS | TCP/DNS egress exists; guest `wget` fails certificate verification behind the host MITM CA. Allow/deny policy itself is covered by Rust + Python tests; real external TLS depends on the network policy |
| `--sandbox` serve ready | Landlock ABI v3 reports `enabled: true`, `net_blocked: false`; `--require-sandbox` exits green on this host and fails closed when Landlock is unavailable (unit-tested) |
| `--console` | Early kernel log (~102 lines, version banner, command line, memory zones) streams to guest stderr |
| `--tcp-console 127.0.0.1:PORT` | Listener binds and accepts; bytes are pushed only to attached PTY clients during interactive use (non-interactive `exec` emits no console stream) |
| `--secret NAME=HOST_ENV@host` | Guest receives a random `UK_SECRET_NAME_<16hex>` placeholder; the host value is injected only on allowed-host HTTPS flows |
| `--vmi-tls --tls-keylog --audit` | `net.tls_decrypted` audit event emitted; real key-log material and MITM TLS paths are covered by the Rust TLS integration tests (offline sinkhole answers plain HTTP) |
| `cargo build --release --examples` | Remaining example `python_warm_snapshot` builds as a release binary |
| `--image debian:bookworm-slim` | Second OCI image proven: Debian 12 (bookworm) aarch64 boots from pulled layers |
| `UNKERNEL_RS_CACHE_DIR=/tmp/...` | Fresh fetch populates the override directory; `doctor --json` reports it and a subsequent `--offline` boot succeeds |
| `--distro freebsd` | Rejected at instantiation in this Wasmtime model (`expected non-shared memory, found shared memory`); the path is documented as non-active here, not a runtime-supported guest |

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
| `/dev/kvm` microVM comparisons (`Firecracker`, `libkrun`) | No `/dev/kvm` device; host model is Wasmtime/Cranelift |

### Kept intentionally (compiles, Linux-hosted, but not exercised here)

- `src/oci/metadata.rs` and the `image_metadata` option threaded through
  `fs9p.rs`: production always supplies `None` on Linux (native filesystem
  modes/symlinks are used directly). The dormant store exists to keep the COW
  mode/link abstraction and its tests stable for OCI mounts; deleting it would
  change `validate_symlink_target` / whiteout semantics without a runtime
  benefit in this sandbox, so it was audited and retained behind `None`.
- FreeBSD rootfs path (`src/cache.rs`): Linux-host download code for a separate
  guest mirror; booting it here aborts in Wasmtime with a shared/non-shared
  memory-type mismatch, so it remains a documented non-active path rather than
  a supported guest in this fork.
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
- FreeBSD rootfs support remains optional code and fetches from its own mirror;
  it is not part of the default Alpine/Debian validation path.
