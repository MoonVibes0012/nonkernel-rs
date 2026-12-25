# Sandbox / headless compatibility notes

Audit for containers without `/dev/kvm`, Docker/Podman, a display, or a browser.
This crate runs on Wasmtime/Cranelift, so KVM and a container daemon are not
required; items below are grouped by whether they can be exercised in a
headless Linux CI/agent sandbox.

## Usable headless

| Path | Why it works here |
|---|---|
| `unkernel-rs exec --offline -- uname -a` | Boots cached Wasm Linux guest on the CPU interpreter/JIT |
| `shell`, `serve`, `mcp`, `wrap-mcp` | stdio/NDJSON agent workloads, no GUI |
| `audit-pkg` | Detonates npm/pip/apk commands inside the disposable guest |
| `bench`, `images`, `doctor` | Local reporting; `doctor --json` for automation |
| `lab`, `replay`, ram snapshots | In-process network lab and offline RAM forensics |
| Alpine / Debian distro images | Headless rootfs under `~/.cache/unkernel-rs/` |
| OCI `--image alpine:3.21` | HTTPS pull without Docker; needs registry reachability |

Fetch behind a TLS-intercepting proxy whose CA is absent from `webpki-roots`:

```bash
UNKERNEL_RS_TLS_INSECURE=1 cargo run --release -- fetch
```

The insecure flag relaxes certificate-hostname verification only; downloaded
artifacts are still rejected unless their SHA-256 matches the pinned constants.

## Not usable in a display-less container

| Item | Blocker | Kept for |
|---|---|---|
| `bindings/python/examples/desktop_vnc.py` | Needs a VNC viewer / graphical host | Desktop laptop demonstrations |
| `examples/catch_me_if_you_can.html` | Needs a browser to open the WebUI | Red-team/blue-team lab demos on desktop |
| GPU/audio/evdev passthrough | Headless guest design; none claimed | Future remote-desktop frontends only |
| `/dev/kvm` microVM comparisons (`Firecracker`, `libkrun`) | No KVM device in this sandbox | Real-metal benchmark notes in README |

## Platform notes

- Windows (`windows-sys`) and macOS code paths are compiled by GitHub Actions
  runners; this Linux container does not execute them.
- Landlock self-sandboxing reports `enabled: false` with a reason when the
  kernel/container denies the syscall; the VM still runs under wasmtime limits.
- FreeBSD rootfs support is optional and fetched from its own mirror; it is
  not part of the default Alpine/Debian validation path.
