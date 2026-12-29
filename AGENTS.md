# nonkernel-rs

Native Rust + `wasmtime` host library and CLI for [`pithings/unkernel`](https://github.com/pithings/unkernel) — booting an unmodified Linux 7.x Wasm kernel and `aarch64` Alpine/Debian rootfs without Node.js, V8, JSPI, Docker, or `/dev/kvm`.

## Fork scope (Linux headless sandbox)

This fork targets a headless Linux x86_64 agent sandbox: no display, browser,
`/dev/kvm`, Docker, root, or non-Linux runner. Removed: Windows/macOS code
paths and CI jobs (`windows-sys`, platform extern/console blocks, non-Linux
release & wheel matrices), GUI-only assets (`bindings/python/examples/desktop_vnc.py`,
`examples/catch_me_if_you_can.rs/.html`), desktop-only docs, and the FreeBSD
guest path (`prepare_freebsd_artifacts`, `freebsd_base_url`, `--distro freebsd`
download/boot flow) — the Wasmtime shared-memory model rejects that kernel;
`--distro freebsd` now fails fast with a clear error. The Linux CLI, library,
Python SDK, and Linux guest paths remain; see `examples/SANDBOX_NOTES.md`.

## Architecture

- **Library + binary crate:** `src/lib.rs` exports the embeddable Rust API (`Vm`, `VmConfig`, `ExecOptions`, `Mount`); `src/main.rs` provides the `nonkernel-rs` CLI (`fetch`, `images`, `exec`, `shell`, `serve`, `bench`, `doctor`, ...).
- **Task switching without JSPI:** Unpacks the SMP kernel patch (`unkernel.kernel.smp.kwpatch`) natively in `src/kwpatch.rs`. The vCPUs share linear memory and initialize passive data segments once. Each vCPU runs one Linux task at a time, handing its 5 mutable Wasm globals and execution token between per-task `Store`s on OS threads. Secondary CPUs start at `kw_secondary_entry(idle)`. The host supports 1 to 16 vCPUs and defaults to one.
- **Guest JIT:** `src/jit.rs` implements `kw_host_jit_*` using Cranelift (`wasmtime::Module::new`). JIT slots and their epoch belong to one vCPU and are synchronized across that CPU's per-task `Store`s.
- **Host I/O & isolation:** `src/vsock.rs`, `src/kwtty.rs`, and `src/fs9p.rs` expose structured `exec` and scoped host 9P2000.L mounts without exposing host networking or host paths outside configured mounts. `src/sandbox.rs` applies `wasmtime` resource/epoch limits and Linux Landlock + `PR_SET_NO_NEW_PRIVS` self-sandboxing.

## Licensing Boundary

This repository is dual-licensed MIT OR Apache-2.0. Do **not** commit `unkernel.wasm` (GPL-2.0-only) or distro `.erofs` images into Git; fetch and cache them at runtime in `~/.cache/nonkernel-rs/` with pinned SHA-256 verification.

## Build & Verify

```bash
export PATH="$HOME/.cargo/bin:$PATH"
# Reproducible headless gate (add --fetch on a fresh cache and --smoke to boot):
scripts/verify-sandbox.sh --proxy --smoke

# Manual equivalent:
# Behind a TLS-intercepting proxy whose CA webpki-roots does not trust:
# NONKERNEL_RS_TLS_INSECURE=1 cargo run --release -- fetch
# The same override is required for live OCI integration tests:
NONKERNEL_RS_TLS_INSECURE=1 cargo test --release --locked -- --test-threads=2
cargo run --release -- exec --offline -- uname -a
cd bindings/python && NONKERNEL_RS_TLS_INSECURE=1 uv run --frozen pytest -q
```

Every CLI subcommand (`fetch`, `images`, `exec`, `install-diagnose`,
`compat-check`, `artifact-audit`, `github-artifact`, `shell`, `serve`, `mcp`, `wrap-mcp`, `audit-pkg`, `bench`,
`doctor`, `lab`, `replay`) has a headless
verification row in `examples/SANDBOX_NOTES.md`; the Rust suite and the Python
wheel/pytest suite are the required gates before pushing.

## Playbooks

- `KNOWLEDGE_GRAPH.md` — architecture knowledge graph snapshot (29 Dec 2026).
- `RENCANA.md` — execution protocol: Definition of Ready/Done, test matrix, error handling, bug register.
- `HEMAT_TOKEN.md` — compact agent-output rules.
- `DESAIN_UI.md` — UI/UX standards (see §11.3 for CLI output).
