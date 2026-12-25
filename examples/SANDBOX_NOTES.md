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

## Removed: unusable in a display-less, Linux-only sandbox

| Removed item | Blocker in this sandbox |
|---|---|
| Windows target (`windows-sys`, `src/cache/native/windows.rs`, Windows console/extern blocks) | No Windows host; code cannot compile or run here |
| macOS target (`cfg(target_os = "macos")` paths, macOS CI/release/wheel jobs) | No macOS runner; not exercisable here |
| `bindings/python/examples/desktop_vnc.py` | Needs a VNC viewer / graphical host (Xvfb + x11vnc) |
| `examples/catch_me_if_you_can.rs` + `.html` | Browser-only red/blue WebUI demo; no display/browser here |
| Windows/macOS CI, release matrix entries, and PyPI wheel jobs | Non-Linux build targets unavailable in this environment |
| `/dev/kvm` microVM comparisons (`Firecracker`, `libkrun`) | No `/dev/kvm` device; host model is Wasmtime/Cranelift |

## Platform notes

- The build now assumes Linux (`cfg(unix)` / `cfg(target_os = "linux")` branches
  are unconditional; non-Linux `cfg` gates were deleted).
- Landlock self-sandboxing reports `enabled: false` with a reason when the
  kernel/container denies the syscall (e.g. kernels older than ABI v4); the VM
  still runs under wasmtime StoreLimits and epoch timeouts.
- FreeBSD rootfs support remains optional code and fetches from its own mirror;
  it is not part of the default Alpine/Debian validation path.
