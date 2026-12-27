use clap::{Args, Parser, Subcommand};
use nonkernel_rs::cache::{
    DEFAULT_UNKERNEL_VERSION, KernelCacheMode, default_cache_dir, insecure_tls_config,
    list_cached_distro_images, prepare_artifacts_for_cpus, tls_insecure_enabled,
};
use nonkernel_rs::{
    ApprovalDecision, AuditEvent, ExecOptions, MonitorConfig, MountSpec, NetConfig, RamSnapshot,
    RestoreOptions, StepMeta, SwitchAttachment, TimelineConfig, TimelineRecorder, VirtualSwitch,
    Vm, VmConfig, VmSnapshot, open_audit_file, peak_rss_mib, terminal_approval_callback,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::io::{self, BufRead, IsTerminal, Read, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use wasmtime::{Config, Engine, Result, bail};
use zip::ZipArchive;

const MAX_STDIN_LINE_BYTES: usize = 16 * 1024 * 1024;
const MAX_SERVE_WORKERS: usize = 32;
const MAX_SERVE_SNAPSHOTS: usize = 64;
const MAX_AUDIT_PKG_EVENTS: usize = 10_000;

enum BoundedLine {
    Eof,
    Line(String),
    TooLong,
}

fn read_bounded_line<R: BufRead>(reader: &mut R, max_bytes: usize) -> io::Result<BoundedLine> {
    let mut buf = Vec::new();
    let mut oversized = false;
    loop {
        let chunk = reader.fill_buf()?;
        if chunk.is_empty() {
            if buf.is_empty() && !oversized {
                return Ok(BoundedLine::Eof);
            }
            break;
        }
        if let Some(pos) = chunk.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            if !oversized && buf.len() + take <= max_bytes {
                buf.extend_from_slice(&chunk[..take]);
            } else {
                oversized = true;
            }
            reader.consume(take);
            break;
        }
        let len = chunk.len();
        if !oversized && buf.len() + len <= max_bytes {
            buf.extend_from_slice(chunk);
        } else {
            oversized = true;
            buf.clear();
        }
        reader.consume(len);
    }
    if oversized {
        return Ok(BoundedLine::TooLong);
    }
    let line = String::from_utf8(buf).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    Ok(BoundedLine::Line(line))
}

#[derive(Parser, Debug)]
#[command(
    name = "nonkernel-rs",
    version,
    about = "Native Rust + Wasmtime Linux sandbox powered by unkernel (zero Node, zero JSPI, zero KVM)"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Args, Debug, Clone)]
struct CommonVmArgs {
    /// Guest Linux RAM in MiB (48..=2048)
    #[arg(long, default_value_t = 128)]
    mem: u32,

    /// Guest virtual CPUs (1..=16)
    #[arg(long, default_value_t = 1, value_parser = clap::value_parser!(u32).range(1..=i64::from(nonkernel_rs::host::MAX_VCPUS)))]
    cpus: u32,

    /// Distro image name to boot (e.g. "alpine", "debian", or "none")
    #[arg(long, default_value = "alpine")]
    distro: String,

    /// Explicit path to a local .erofs/.ext4 distro image
    #[arg(long)]
    distro_file: Option<PathBuf>,

    /// Pull & run an OCI/Docker image (e.g. alpine:3.21, python:3.13-alpine) over HTTPS without Docker
    #[arg(long)]
    image: Option<String>,

    /// Explicit path to a local unkernel.wasm bundle
    #[arg(long)]
    bundle: Option<PathBuf>,

    /// Override the nonkernel-rs artifact cache directory
    #[arg(long)]
    cache_dir: Option<PathBuf>,

    /// Upstream unkernel release version to fetch/verify
    #[arg(long, default_value = DEFAULT_UNKERNEL_VERSION)]
    unkernel_version: String,

    /// Never access the network; fail if artifacts are not already cached
    #[arg(long)]
    offline: bool,

    /// Force recompilation of the guest kernel
    #[arg(long)]
    rebuild_cache: bool,

    /// Compile the kernel from Wasm without reading or writing compiled code on disk
    #[arg(long)]
    no_disk_cache: bool,

    /// Disable Cranelift guest aarch64 JIT (run kwemu interpreter-only)
    #[arg(long)]
    no_jit: bool,

    /// Mount host directory inside guest via 9P2000.L: HOST_DIR:GUEST_PATH[:ro|rw|cow]
    #[arg(short = 'm', long = "mount")]
    mounts: Vec<String>,

    /// Attach a persistent ext4 data/overlay disk (/dev/wdb; auto-created sparse 4 GiB if missing)
    #[arg(long = "disk", alias = "data")]
    data_disk: Option<PathBuf>,

    /// Attach --disk read-only
    #[arg(long)]
    disk_ro: bool,

    /// Keep writes to --disk in an in-memory COW overlay (never modifies the host image)
    #[arg(long)]
    disk_snapshot: bool,

    /// Enable opt-in user-space outbound networking (DHCP + DNS + TCP NAT; LAN/loopback blocked by default)
    #[arg(long)]
    net: bool,

    /// Restrict outbound DNS & TCP to allowed domain/subdomain(s) (repeatable; implies --net)
    #[arg(long = "allow-host")]
    allow_hosts: Vec<String>,

    /// Allow outbound connections to private/LAN/loopback IPv4 ranges when --net is enabled
    #[arg(long)]
    allow_lan: bool,

    /// Forward host TCP port into guest ([HOST_IP:]HOST_PORT:GUEST_PORT, defaults to 127.0.0.1; keeps outbound egress blocked unless --net is also set)
    #[arg(short = 'p', long = "publish")]
    publish: Vec<String>,

    /// Method 1: Zero-touch VMI SharedMemory TLS key extraction & HTTPS plaintext auditing (implies --net)
    #[arg(long)]
    vmi_tls: bool,

    /// Append Wireshark SSLKEYLOGFILE entries extracted via --vmi-tls to a host file (pre-opened before Landlock)
    #[arg(long)]
    tls_keylog: Option<PathBuf>,

    /// Method 2: Transparent host TLS MITM proxy with an ephemeral per-VM lab Root CA (implies --net)
    #[arg(long)]
    mitm_tls: bool,

    /// Skip upstream server certificate verification in `--mitm-tls` mode (for self-signed local lab servers)
    #[arg(long)]
    mitm_insecure_upstream: bool,

    /// Host-side secret placeholder injection (`[NAME=]ENV_VAR@host[,host2]`, implies --mitm-tls & --net)
    #[arg(long = "secret")]
    secrets: Vec<String>,

    /// Zero-egress fake-internet 200-OK sinkhole: resolve all DNS locally and answer HTTP/HTTPS with 200 OK while auditing payloads
    #[arg(long)]
    sinkhole: bool,

    /// Hard VM wall-clock timeout in milliseconds (enforced via Wasmtime epoch interruption)
    #[arg(long)]
    vm_timeout_ms: Option<u64>,

    /// Fast-forward idle guest clock sleeps (sleep()/nanosleep()) to defeat malware time-bombs
    #[arg(long)]
    time_warp: bool,

    /// Enable outer Linux Landlock + PR_SET_NO_NEW_PRIVS self-sandboxing
    #[arg(long)]
    sandbox: bool,

    /// Require Landlock sandboxing (fail closed if kernel lacks support)
    #[arg(long)]
    require_sandbox: bool,

    /// Forward raw Linux kernel dmesg/console output to host stderr
    #[arg(long)]
    console: bool,

    /// Stream structured host-side audit telemetry as JSONL (stderr in exec/shell, stdout in serve)
    #[arg(long)]
    audit: bool,

    /// Append structured host-side audit JSONL events to a file (pre-opened before Landlock)
    #[arg(long)]
    audit_file: Option<PathBuf>,

    /// Print a structured end-of-run verdict: compact human summary on stderr
    /// (or the full JSON object inline with `--json`); covers verdict, isolation
    /// posture, telemetry counters, and COW workspace diffs.
    #[arg(long)]
    report: bool,

    /// Internal collector for `--report` (not a CLI flag)
    #[clap(skip)]
    report_events: Option<Arc<Mutex<Vec<serde_json::Value>>>>,

    /// Require host approval before opening outbound TCP connections (implies --net)
    #[arg(long)]
    ask_net: bool,

    /// Require host approval before mutating files on mounted 9P directories
    #[arg(long)]
    ask_fs_write: bool,

    /// Require host approval before reading sensitive credential paths (.env, .npmrc, .ssh/*, etc.) on mounted 9P dirs
    #[arg(long)]
    ask_sensitive: bool,

    /// Freeze the entire guest Linux VM (epoch interruption + paused guest clock) while awaiting approval
    #[arg(long)]
    freeze_on_ask: bool,

    /// Bind a host TCP port (e.g. 127.0.0.1:2323) forwarding raw guest console stdin/stdout
    #[arg(long)]
    tcp_console: Option<String>,

    /// Record bounded per-step live-RAM timeline checkpoints into DIR for time-travel & replay
    #[arg(long)]
    timeline: Option<PathBuf>,

    /// Maximum number of live .ukram snapshots retained in --timeline (oldest pruned first)
    #[arg(long, default_value_t = nonkernel_rs::timeline::DEFAULT_MAX_STEPS)]
    timeline_max_steps: usize,

    /// Maximum disk usage (MiB) for .ukram snapshots retained in --timeline
    #[arg(long, default_value_t = 64)]
    timeline_max_mb: u64,
}

impl CommonVmArgs {
    fn to_vm_config(&self) -> Result<VmConfig> {
        self.to_vm_config_with_serve_out(None, None)
    }

    fn to_vm_config_with_serve_out(
        &self,
        serve_out: Option<Arc<Mutex<io::Stdout>>>,
        ready_gate: Option<Arc<AtomicBool>>,
    ) -> Result<VmConfig> {
        let mut mounts = Vec::with_capacity(self.mounts.len());
        for spec in &self.mounts {
            mounts.push(MountSpec::parse(spec)?);
        }

        let audit_file = match &self.audit_file {
            Some(path) => Some(open_audit_file(path)?),
            None => None,
        };
        let tls_keylog_file = match &self.tls_keylog {
            Some(path) => Some(open_audit_file(path)?),
            None => None,
        };
        let vmi_tls = self.vmi_tls || tls_keylog_file.is_some();
        let any_ask = self.ask_net || self.ask_fs_write || self.ask_sensitive;

        let (audit_callback, approval_callback) = if let Some(out) = serve_out {
            let emit_all = self.audit;
            let cb = if emit_all || any_ask {
                Some(Arc::new(move |ev: AuditEvent| {
                    if let Some(gate) = &ready_gate
                        && !gate.load(Ordering::Acquire)
                    {
                        return;
                    }
                    let should_emit = emit_all
                        || matches!(
                            ev,
                            AuditEvent::ApprovalRequired { .. }
                                | AuditEvent::ApprovalResolved { .. }
                                | AuditEvent::VmPaused { .. }
                                | AuditEvent::VmResumed { .. }
                        );
                    if should_emit && let Ok(line) = serde_json::to_string(&ev) {
                        let mut guard = out.lock().unwrap();
                        let _ = writeln!(guard, "{line}");
                        let _ = guard.flush();
                    }
                }) as nonkernel_rs::AuditCallback)
            } else {
                None
            };
            (cb, None)
        } else {
            let audit_cb: Option<nonkernel_rs::AuditCallback> = {
                let inner: Option<nonkernel_rs::AuditCallback> = if self.audit {
                    Some(Arc::new(|ev: AuditEvent| {
                        if let Ok(line) = serde_json::to_string(&ev) {
                            let mut err = io::stderr().lock();
                            let _ = writeln!(err, "{line}");
                            let _ = err.flush();
                        }
                    }))
                } else {
                    None
                };
                match &self.report_events {
                    Some(collector) => {
                        let collector = collector.clone();
                        Some(Arc::new(move |ev: AuditEvent| {
                            if let Ok(value) = serde_json::to_value(&ev)
                                && let Ok(mut guard) = collector.lock()
                            {
                                guard.push(value);
                            }
                            if let Some(inner) = inner.as_ref() {
                                inner(ev);
                            }
                        }))
                    }
                    None => inner,
                }
            };
            let approval_cb = if any_ask {
                Some(terminal_approval_callback())
            } else {
                None
            };
            (audit_cb, approval_cb)
        };

        let mut port_forwards = Vec::new();
        for spec in &self.publish {
            port_forwards.push(
                nonkernel_rs::PortForward::parse(spec).map_err(|e| wasmtime::format_err!("{e}"))?,
            );
        }

        let mut secret_bindings = Vec::with_capacity(self.secrets.len());
        for spec in &self.secrets {
            secret_bindings.push(
                nonkernel_rs::parse_secret_spec(spec).map_err(|e| wasmtime::format_err!("{e}"))?,
            );
        }

        let explicit_egress = self.net
            || self.sinkhole
            || !self.allow_hosts.is_empty()
            || vmi_tls
            || self.mitm_tls
            || !secret_bindings.is_empty()
            || self.ask_net;
        let has_port_forwards = !port_forwards.is_empty();
        let net_enabled = explicit_egress || has_port_forwards;
        let deny_all_egress = has_port_forwards && !explicit_egress;

        Ok(VmConfig {
            memory_mib: self.mem,
            cpus: self.cpus,
            distro: if self.distro == "none" {
                None
            } else {
                Some(self.distro.clone())
            },
            distro_file: self.distro_file.clone(),
            image: self.image.clone(),
            bundle_file: self.bundle.clone(),
            cache_dir: self.cache_dir.clone(),
            unkernel_version: self.unkernel_version.clone(),
            offline: self.offline,
            rebuild_cache: self.rebuild_cache,
            no_disk_cache: self.no_disk_cache,
            jit: !self.no_jit,
            mounts,
            data_disk: self.data_disk.clone(),
            data_disk_ro: self.disk_ro,
            data_disk_snapshot: self.disk_snapshot,
            data_disk_snapshot_state: None,
            workspace_snapshots: Vec::new(),
            net: NetConfig {
                enabled: net_enabled,
                allow_lan: self.allow_lan,
                allow_hosts: self.allow_hosts.clone(),
                deny_all_egress,
                sinkhole: self.sinkhole,
                port_forwards,
                vmi_tls,
                tls_keylog_file,
                mitm_tls: self.mitm_tls || !secret_bindings.is_empty(),
                mitm_insecure_upstream: self.mitm_insecure_upstream,
                secrets: secret_bindings,
            },
            switch: None,
            net_device: None,
            monitor: MonitorConfig {
                audit_callback,
                audit_file,
                audit_enabled: self.audit,
                ask_net: self.ask_net,
                ask_fs_write: self.ask_fs_write,
                ask_sensitive_read: self.ask_sensitive,
                freeze_on_ask: self.freeze_on_ask,
                approval_callback,
            },
            vm_timeout: self.vm_timeout_ms.map(Duration::from_millis),
            time_warp: self.time_warp,
            sandbox: self.sandbox,
            require_sandbox: self.require_sandbox,
            forward_console: self.console,
            tcp_console: self.tcp_console.clone(),
        })
    }
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Download and verify the kernel and distro image, then export compiled code
    Fetch {
        #[command(flatten)]
        vm: CommonVmArgs,

        /// Emit structured JSON instead of human-readable progress
        #[arg(long)]
        json: bool,
    },

    /// List locally cached distro images
    Images {
        /// Override the nonkernel-rs artifact cache directory
        #[arg(long)]
        cache_dir: Option<PathBuf>,
    },

    /// Boot a disposable Linux VM, execute a command, and exit with its status code
    Exec {
        #[command(flatten)]
        vm: CommonVmArgs,

        /// Guest user name or UID (default: "user"; use "root" for isolated fake-root)
        #[arg(short = 'u', long)]
        user: Option<String>,

        /// Guest working directory
        #[arg(short = 'w', long)]
        cwd: Option<String>,

        /// Environment variable KEY=VAL (repeatable)
        #[arg(short = 'e', long = "env")]
        env: Vec<String>,

        /// Per-command timeout in milliseconds; 0 disables the command timeout
        #[arg(long, default_value_t = 30_000)]
        timeout_ms: u64,

        /// Maximum combined stdout/stderr bytes retained for one command
        #[arg(long, default_value_t = 64 * 1024 * 1024)]
        max_output_bytes: usize,

        /// Pipe host stdin into the guest command
        #[arg(long)]
        stdin: bool,

        /// Emit structured JSON result to stdout instead of raw command output
        #[arg(long)]
        json: bool,

        /// Print pending created/modified/deleted file diffs for `:cow` mounts after
        /// command exit, including unified text hunks for changed text files
        #[arg(long)]
        show_diff: bool,

        /// Commit `:cow` workspace changes back to the host directory if the command exits 0
        #[arg(long)]
        commit_cow: bool,

        /// Pre-install packages as root before the command: Alpine `apk add` (default) or Debian
        /// `apt-get install` (`--distro debian`; repeatable or comma-separated, e.g. `--pkg jq`);
        /// requires `--net`, persists across boots with `--disk`, and Debian benefits from `--mem 512+`
        #[arg(long = "pkg", value_delimiter = ',')]
        packages: Vec<String>,

        /// Program and arguments to run inside Linux (pass after `--`)
        #[arg(required = true, trailing_var_arg = true)]
        cmd: Vec<String>,
    },

    /// Install packages, start an app, and run diagnostics while the app is live
    InstallDiagnose {
        #[command(flatten)]
        vm: CommonVmArgs,

        /// Guest user name or UID for the app and diagnostics (default: "user")
        #[arg(short = 'u', long)]
        user: Option<String>,

        /// Guest working directory for the app and diagnostics
        #[arg(short = 'w', long)]
        cwd: Option<String>,

        /// Environment variable KEY=VAL (repeatable)
        #[arg(short = 'e', long = "env")]
        env: Vec<String>,

        /// Packages to install as root before starting the app
        #[arg(long = "pkg", value_delimiter = ',')]
        packages: Vec<String>,

        /// Shell command that starts the app
        #[arg(long)]
        app: String,

        /// Diagnostic shell command; repeatable. All diagnostics run in parallel
        #[arg(long = "diagnose")]
        diagnoses: Vec<String>,

        /// Optional command that must exit 0 before diagnostics start
        #[arg(long)]
        ready_cmd: Option<String>,

        /// Wait this many milliseconds after starting the app when no readiness check is used
        #[arg(long, default_value_t = 1_000)]
        startup_delay_ms: u64,

        /// Maximum time to wait for the app readiness command
        #[arg(long, default_value_t = 30_000)]
        ready_timeout_ms: u64,

        /// Per-diagnostic timeout in milliseconds
        #[arg(long, default_value_t = 30_000)]
        diagnose_timeout_ms: u64,

        /// Grace period before force-killing the app after diagnostics finish
        #[arg(long, default_value_t = 10_000)]
        stop_timeout_ms: u64,

        /// Do not run the built-in process/memory/disk/network/app-log diagnostics
        #[arg(long)]
        no_builtin_diagnostics: bool,

        /// Fail if the app exits before diagnostics can run
        #[arg(long)]
        require_app_running: bool,

        /// Emit structured JSON instead of raw guest output
        #[arg(long)]
        json: bool,

        /// Whole workflow timeout in milliseconds; 0 disables it
        #[arg(long, default_value_t = 300_000)]
        timeout_ms: u64,
    },

    /// Inspect an APK/ELF/PE artifact and explain whether it can run in the guest
    CompatCheck {
        /// Artifact path on the host
        path: String,

        /// Emit structured JSON
        #[arg(long)]
        json: bool,
    },

    /// Verify an APK/ZIP artifact: checksum, CRC, required markers, native ELFs, and Wine assets
    ArtifactAudit {
        /// Artifact path on the host
        path: String,

        /// Emit structured JSON
        #[arg(long)]
        json: bool,

        /// Skip decompressing every ZIP entry for CRC verification
        #[arg(long)]
        skip_crc: bool,
    },

    /// List or download GitHub Actions artifacts for a workflow run
    GithubArtifact {
        #[command(subcommand)]
        action: GithubArtifactAction,
    },

    /// Boot Linux and attach an interactive PTY shell; when stdin is piped
    /// (no TTY, headless/CI) it bridges a guest `sh -s` and exits on EOF.
    Shell {
        #[command(flatten)]
        vm: CommonVmArgs,

        /// Guest user name or UID (default: "user")
        #[arg(short = 'u', long)]
        user: Option<String>,

        /// Guest working directory
        #[arg(short = 'w', long)]
        cwd: Option<String>,
    },

    /// Start a long-lived NDJSON stdin/stdout sandbox daemon for external AI agents
    Serve {
        #[command(flatten)]
        vm: CommonVmArgs,
    },

    /// Start a Model Context Protocol (MCP) JSON-RPC 2.0 server over stdio
    Mcp {
        #[command(flatten)]
        vm: CommonVmArgs,
        /// Directory for MCP snapshot filenames (defaults to snapshots under the cache directory)
        #[arg(long)]
        snapshot_dir: Option<PathBuf>,
    },

    /// Sandbox any third-party stdio MCP server (npx/uvx/python/node) inside an isolated VM
    WrapMcp {
        #[command(flatten)]
        vm: CommonVmArgs,

        /// Optional setup shell command run as root before launching the MCP server (stderr only)
        #[arg(long)]
        setup: Option<String>,

        /// Guest user to run the MCP server as
        #[arg(short = 'u', long)]
        user: Option<String>,

        /// Guest working directory
        #[arg(short = 'w', long)]
        cwd: Option<String>,

        /// Environment variable KEY=VALUE (repeatable)
        #[arg(short = 'e', long = "env")]
        env: Vec<String>,

        /// MCP server command and arguments (after --)
        #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
        cmd: Vec<String>,
    },

    /// Detonate and audit a package install or script inside a disposable VM with VMI + zero-MITM TLS
    AuditPkg {
        #[command(flatten)]
        vm: CommonVmArgs,

        /// Package ecosystem preset: npm, pip, apk, or custom (use with --cmd)
        #[arg(long, default_value = "custom")]
        ecosystem: String,

        /// Package name/spec to install when using --ecosystem npm|pip|apk
        package: Option<String>,

        /// Custom shell command to detonate inside the sandbox (overrides ecosystem default)
        #[arg(long)]
        cmd: Option<String>,

        /// Emit a JSON scorecard (exit 2 for suspicious findings, 1 for a failed command, 0 on success)
        #[arg(long)]
        json: bool,
    },

    /// Run reproducible startup, exec latency, peak RSS, and JIT-on vs JIT-off CPU benchmarks
    Bench {
        #[command(flatten)]
        vm: CommonVmArgs,

        /// Emit benchmark results as JSON
        #[arg(long)]
        json: bool,
    },

    /// Local readiness report: host/CPU/RAM, cache writability, cached images, KVM note.
    /// No network fetch; exits 1 when the cache directory cannot be written.
    Doctor {
        /// Emit one JSON object instead of human lines
        #[arg(long)]
        json: bool,
    },

    /// Boot a multi-VM Linux network lab connected over an in-process virtual Layer-2 Ethernet switch
    Lab {
        #[command(flatten)]
        vm: CommonVmArgs,

        /// Number of nodes to boot (node1..nodeN) when --node is not specified
        #[arg(long, default_value_t = 2)]
        nodes: usize,

        /// Custom node name(s) to boot on switch0 (repeatable, e.g. --node web --node client)
        #[arg(long = "node")]
        node_names: Vec<String>,

        /// Write every L2 Ethernet frame traversing switch0 to a Wireshark-compatible PCAPng file
        #[arg(long)]
        pcap: Option<PathBuf>,

        /// Run scripted lab actions and exit (repeatable): `node:cmd`, `cut:node`, `reconnect:node`, `drop:node:pct`, `delay:node:ms`, `stats`, `macs`
        #[arg(long = "run")]
        run_steps: Vec<String>,

        /// Emit structured JSON output for lab status and commands
        #[arg(long)]
        json: bool,
    },

    /// Inspect, fork, or prune recorded live-RAM timelines (--timeline)
    Replay {
        /// Timeline directory containing timeline.jsonl and step-*.ukram files
        dir: PathBuf,

        #[command(subcommand)]
        action: ReplayAction,
    },
}

#[derive(Subcommand, Debug)]
enum GithubArtifactAction {
    /// List artifacts for a workflow run
    List {
        /// GitHub repository in owner/repo form
        repo: String,

        /// GitHub Actions run ID
        run_id: u64,

        /// Emit structured JSON
        #[arg(long)]
        json: bool,
    },

    /// Download one artifact as a ZIP file
    Download {
        /// GitHub repository in owner/repo form
        repo: String,

        /// GitHub Actions run ID
        run_id: u64,

        /// Artifact name or numeric artifact ID
        artifact: String,

        /// Output file path or directory
        output: PathBuf,

        /// Environment variable containing a GitHub token (default: GITHUB_TOKEN/GH_TOKEN)
        #[arg(long)]
        token_env: Option<String>,

        /// Expected SHA-256 hex digest of the downloaded artifact
        #[arg(long)]
        sha256: Option<String>,

        /// Extract and audit an APK nested in the downloaded ZIP, or audit a direct APK
        #[arg(long)]
        audit: bool,

        /// Emit structured JSON
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand, Debug)]
enum ReplayAction {
    /// List recorded timeline steps and current disk usage vs budget
    List,

    /// Show full forensic metadata for a single step
    Inspect {
        /// Step index to inspect
        step: u64,

        /// Emit JSON output
        #[arg(long)]
        json: bool,
    },

    /// Restore a saved step's live RAM snapshot and run a command or interactive shell
    Fork {
        /// Step index to restore
        step: u64,

        #[command(flatten)]
        vm: Box<CommonVmArgs>,

        /// Optional command to run (omit for interactive PTY shell)
        #[arg(last = true)]
        cmd: Vec<String>,
    },

    /// Prune saved .ukram blobs while preserving lightweight timeline.jsonl metadata
    Prune {
        /// Number of newest live .ukram blobs to keep
        #[arg(long, default_value_t = 0)]
        keep: usize,
    },

    /// Diff two saved .ukram live-RAM snapshots offline (4 KiB pages, processes, artifacts)
    DiffRam {
        /// Baseline step index
        step_a: u64,

        /// Target step index
        step_b: u64,

        /// Emit structured JSON output
        #[arg(long)]
        json: bool,
    },
}

#[derive(Deserialize)]
struct ServeRequest {
    #[serde(default)]
    id: Option<serde_json::Value>,
    #[serde(default)]
    shutdown: bool,
    #[serde(default)]
    pause: bool,
    #[serde(default)]
    resume: bool,
    #[serde(default)]
    pending: bool,
    #[serde(default)]
    procs: bool,
    #[serde(default)]
    diff: Option<String>,
    #[serde(default)]
    discard: Option<String>,
    #[serde(default)]
    commit: Option<String>,
    #[serde(default)]
    snapshot: Option<String>,
    #[serde(default)]
    restore: Option<String>,
    #[serde(default)]
    checkpoint: Option<String>,
    #[serde(default)]
    rewind: Option<u64>,
    #[serde(default)]
    timeline: bool,
    #[serde(default)]
    timeline_prune: bool,
    #[serde(default)]
    timeline_keep: Option<usize>,
    #[serde(default)]
    diff_ram: Option<[u64; 2]>,
    #[serde(default)]
    approve: Option<u64>,
    #[serde(default)]
    decision: Option<ApprovalDecision>,
    #[serde(default)]
    cmd: Option<String>,
    #[serde(default)]
    program: Option<String>,
    #[serde(default)]
    args: Vec<String>,
    #[serde(default)]
    cwd: Option<String>,
    #[serde(default)]
    user: Option<String>,
    #[serde(default)]
    env: BTreeMap<String, String>,
    #[serde(default)]
    input: Option<String>,
    #[serde(default)]
    timeout_ms: Option<u64>,
    #[serde(default)]
    max_output_bytes: Option<usize>,
}

#[derive(Serialize)]
struct ServeResponse {
    id: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    stdout: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    stderr: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    exit_code: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    signal: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    checkpoint_step: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ram_bytes: Option<u64>,
}

fn serve_error(id: Option<serde_json::Value>, message: impl Into<String>) -> ServeResponse {
    ServeResponse {
        id,
        stdout: None,
        stderr: None,
        exit_code: None,
        signal: None,
        error: Some(message.into()),
        checkpoint_step: None,
        ram_bytes: None,
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(code) => ExitCode::from(code.clamp(0, 255) as u8),
        Err(e) => {
            eprintln!("nonkernel-rs error: {e:#}");
            ExitCode::from(1)
        }
    }
}

fn run() -> Result<i32> {
    let cli = Cli::parse();
    match cli.command {
        Commands::Fetch { vm, json } => cmd_fetch(vm, json),
        Commands::Images { cache_dir } => cmd_images(cache_dir),
        Commands::Exec {
            vm,
            user,
            cwd,
            env,
            timeout_ms,
            max_output_bytes,
            stdin,
            json,
            show_diff,
            commit_cow,
            packages,
            cmd,
        } => cmd_exec(
            vm,
            user,
            cwd,
            env,
            timeout_ms,
            max_output_bytes,
            stdin,
            json,
            show_diff,
            commit_cow,
            packages,
            cmd,
        ),
        Commands::InstallDiagnose {
            vm,
            user,
            cwd,
            env,
            packages,
            app,
            diagnoses,
            ready_cmd,
            startup_delay_ms,
            ready_timeout_ms,
            diagnose_timeout_ms,
            stop_timeout_ms,
            no_builtin_diagnostics,
            require_app_running,
            json,
            timeout_ms,
        } => cmd_install_diagnose(
            vm,
            user,
            cwd,
            env,
            packages,
            app,
            diagnoses,
            ready_cmd,
            startup_delay_ms,
            ready_timeout_ms,
            diagnose_timeout_ms,
            stop_timeout_ms,
            no_builtin_diagnostics,
            require_app_running,
            json,
            timeout_ms,
        ),
        Commands::CompatCheck { path, json } => cmd_compat_check(&path, json),
        Commands::ArtifactAudit {
            path,
            json,
            skip_crc,
        } => cmd_artifact_audit(&path, json, !skip_crc),
        Commands::GithubArtifact { action } => match action {
            GithubArtifactAction::List { repo, run_id, json } => {
                cmd_github_artifact_list(&repo, run_id, json)
            }
            GithubArtifactAction::Download { .. } => cmd_github_artifact_download(action),
        },
        Commands::Shell { vm, user, cwd } => cmd_shell(vm, user, cwd),
        Commands::Serve { vm } => cmd_serve(vm),
        Commands::Mcp { vm, snapshot_dir } => {
            let cfg = vm.to_vm_config()?;
            nonkernel_rs::mcp::run_mcp_stdio_in(cfg, snapshot_dir)?;
            Ok(0)
        }
        Commands::WrapMcp {
            vm,
            setup,
            user,
            cwd,
            env,
            cmd,
        } => cmd_wrap_mcp(vm, setup, user, cwd, env, cmd),
        Commands::AuditPkg {
            vm,
            ecosystem,
            package,
            cmd,
            json,
        } => cmd_audit_pkg(vm, ecosystem, package, cmd, json),
        Commands::Bench { vm, json } => cmd_bench(vm, json),
        Commands::Doctor { json } => cmd_doctor(json),
        Commands::Lab {
            vm,
            nodes,
            node_names,
            pcap,
            run_steps,
            json,
        } => cmd_lab(vm, nodes, node_names, pcap, run_steps, json),
        Commands::Replay { dir, action } => cmd_replay(dir, action),
    }
}

fn cmd_fetch(args: CommonVmArgs, json: bool) -> Result<i32> {
    let mut wt_cfg = Config::new();
    wt_cfg.wasm_threads(true);
    wt_cfg.shared_memory(true);
    wt_cfg.wasm_simd(true);
    wt_cfg.epoch_interruption(true);
    let engine = Engine::new(&wt_cfg)?;

    let cache_root = args.cache_dir.clone().unwrap_or_else(default_cache_dir);
    let distro = if args.distro == "none" {
        None
    } else {
        Some(args.distro.as_str())
    };
    let art = prepare_artifacts_for_cpus(
        &engine,
        args.bundle.as_deref(),
        distro,
        args.distro_file.as_deref(),
        &cache_root,
        &args.unkernel_version,
        args.offline,
        true,
        KernelCacheMode::from_options(args.rebuild_cache, args.no_disk_cache),
        args.cpus,
    )?;

    let cwasm = if args.no_disk_cache {
        None
    } else {
        Some(art.cwasm_path.display().to_string())
    };
    let distro = art.distro_path.as_ref().map(|p| p.display().to_string());

    if json {
        println!(
            "{}",
            serde_json::json!({
                "ok": true,
                "status": if art.from_cwasm_cache { "reused_compiled_kernel" } else { "compiled_kernel" },
                "load_ms": art.load_ms,
                "cache_dir": art.cache_dir.display().to_string(),
                "cwasm": cwasm,
                "distro": distro,
                "initrd_kib": art.initrd.len() / 1024,
            })
        );
    } else {
        println!(
            "Ready ({}) in {} ms\n  cache_dir: {}\n  cwasm:     {}\n  distro:    {}\n  initrd:    {} KiB",
            if art.from_cwasm_cache {
                "reused compiled kernel"
            } else {
                "compiled kernel"
            },
            art.load_ms,
            art.cache_dir.display(),
            cwasm.as_deref().unwrap_or("disabled"),
            distro.as_deref().unwrap_or("none"),
            art.initrd.len() / 1024
        );
    }
    Ok(0)
}

fn cmd_images(cache_dir: Option<PathBuf>) -> Result<i32> {
    let cache_root = cache_dir.unwrap_or_else(default_cache_dir);
    let images = list_cached_distro_images(&cache_root)?;
    let mut out = io::stdout().lock();
    writeln!(out, "Cache directory {}", cache_root.display())?;
    if images.is_empty() {
        writeln!(out, "No cached distro images found.")?;
        return Ok(0);
    }

    writeln!(
        out,
        "\n{:<16} {:<24} {:>10}  PATH",
        "IMAGE", "RELEASE", "SIZE (MiB)"
    )?;
    for image in images {
        let name = image.path.file_name().unwrap_or_default().to_string_lossy();
        let size_mib = image.size_bytes as f64 / 1_048_576.0;
        writeln!(
            out,
            "{name:<16} {:<24} {size_mib:>10.1}  {}",
            image.release,
            image.path.display()
        )?;
    }
    Ok(0)
}

/// Local readiness report (no network download): host/CPU/RAM, cache writability,
/// cached distro images, and the informational KVM note. Exits 1 when the cache
/// directory cannot be created or written.
fn cmd_doctor(json: bool) -> Result<i32> {
    let cache_root = default_cache_dir();
    if let Err(e) = std::fs::create_dir_all(&cache_root) {
        bail!("create cache dir {}: {e}", cache_root.display());
    }

    let probe = cache_root.join(".doctor-write-probe");
    let cache_writable = match std::fs::write(&probe, b"ok") {
        Ok(_) => {
            let _ = std::fs::remove_file(&probe);
            true
        }
        Err(_) => false,
    };

    let cpus = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1);
    let mem_mib = host_mem_mib();
    let kvm_present = std::path::Path::new("/dev/kvm").exists();
    let cargo_available = command_available("cargo");
    let rustc_available = command_available("rustc");
    let python_available = command_available("python3");
    let uv_available = command_available("uv");
    let distro_images = list_cached_distro_images(&cache_root).unwrap_or_default();

    let mut warnings: Vec<String> = Vec::new();
    if !cache_writable {
        warnings.push(format!(
            "cache directory not writable: {}",
            cache_root.display()
        ));
    }
    if distro_images.is_empty() {
        warnings.push(
            "no cached distro image; run `nonkernel-rs fetch` before the first `exec`".to_string(),
        );
    }

    if json {
        println!(
            "{{\"version\":\"{}\",\"os\":\"{}\",\"arch\":\"{}\",\"cpus\":{},\"mem_mib\":{},\"cache_dir\":\"{}\",\"cache_writable\":{},\"distro_images\":{},\"kvm_present\":{},\"tls_insecure\":{},\"toolchain\":{{\"cargo\":{},\"rustc\":{},\"python3\":{},\"uv\":{}}},\"warning_count\":{}}}",
            env!("CARGO_PKG_VERSION"),
            std::env::consts::OS,
            std::env::consts::ARCH,
            cpus,
            mem_mib.unwrap_or(0),
            cache_root.display(),
            cache_writable,
            distro_images.len(),
            kvm_present,
            tls_insecure_enabled(),
            cargo_available,
            rustc_available,
            python_available,
            uv_available,
            warnings.len(),
        );
    } else {
        println!("nonkernel-rs doctor {}", env!("CARGO_PKG_VERSION"));
        println!(
            "host: {} {} · cpus: {}{}",
            std::env::consts::OS,
            std::env::consts::ARCH,
            cpus,
            mem_mib
                .map(|m| format!(" · mem: {m} MiB"))
                .unwrap_or_else(|| " · mem: unknown".to_string())
        );
        println!(
            "cache: {} (writable: {})",
            cache_root.display(),
            cache_writable
        );
        println!("distro images cached: {}", distro_images.len());
        for img in &distro_images {
            println!(
                "  - {} · {:.1} MiB · {}",
                img.release,
                img.size_bytes as f64 / 1_048_576.0,
                img.path.display()
            );
        }
        println!(
            "kvm: {} — informational only; this Wasmtime/Cranelift model runs without /dev/kvm.",
            if kvm_present { "present" } else { "absent" }
        );
        println!(
            "tls insecure override: {} — pin SHA-256 artefakt tetap wajib walau CA proxy diterima.",
            if tls_insecure_enabled() {
                "enabled"
            } else {
                "disabled (webpki roots)"
            }
        );
        println!(
            "toolchain: cargo={} rustc={} python3={} uv={}",
            if cargo_available { "yes" } else { "no" },
            if rustc_available { "yes" } else { "no" },
            if python_available { "yes" } else { "no" },
            if uv_available { "yes" } else { "no" }
        );
        println!(
            "python: optional `pip install nonkernel-rs` (entry `nonkernel-mcp` / Python SDK); \
             the `nonkernel-rs` CLI comes from `cargo install nonkernel-rs`."
        );
        if warnings.is_empty() {
            println!("verdict: READY");
        } else {
            println!("verdict: READY (warnings)");
            for warning in &warnings {
                println!("  warning: {warning}");
            }
        }
    }

    Ok(if cache_writable { 0 } else { 1 })
}

fn host_mem_mib() -> Option<u64> {
    let text = std::fs::read_to_string("/proc/meminfo").ok()?;
    let line = text.lines().find(|l| l.starts_with("MemTotal:"))?;
    let kb: u64 = line.split_whitespace().nth(1)?.parse().ok()?;
    Some(kb / 1024)
}

/// (guest_path, rel_path, host baseline bytes, staged overlay bytes).
type CowTextSource = (String, String, Option<Vec<u8>>, Option<Vec<u8>>);

/// Package names go straight into a guest `apk add` / `apt-get install` command,
/// so keep the character set limited to package-name grammar and reject shell metachars.
fn validate_package_name(name: &str) -> Result<()> {
    let ok = !name.is_empty()
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '+'));
    if !ok {
        bail!("invalid --pkg name {name:?}; allowed characters are A-Z a-z 0-9 . _ - +");
    }
    Ok(())
}

fn is_android_apk_package_spec(name: &str) -> bool {
    let trimmed = name.trim();
    trimmed.to_ascii_lowercase().ends_with(".apk") || trimmed.to_ascii_lowercase().contains(".apk?")
}

fn reject_android_apk_package(name: &str) -> Result<()> {
    if is_android_apk_package_spec(name) {
        bail!(
            "{name:?} adalah APK Android, bukan paket Alpine/Debian. Guest nonkernel tidak memiliki PackageManager, Bionic, JNI, atau framework Android. Gunakan `artifact-audit` untuk memeriksa artifact, lalu jalankan APK di perangkat/emulator Android."
        );
    }
    Ok(())
}

fn command_available(name: &str) -> bool {
    let Some(paths) = std::env::var_os("PATH") else {
        return false;
    };
    std::env::split_paths(&paths).any(|dir| {
        let candidate = dir.join(name);
        candidate.is_file()
            && std::fs::metadata(&candidate)
                .map(|meta| !meta.is_dir())
                .unwrap_or(false)
    })
}

fn exec_timeout_ms(timeout_ms: u64) -> Option<u64> {
    (timeout_ms > 0).then_some(timeout_ms)
}

fn validate_output_limit(max_output_bytes: usize) -> Result<usize> {
    if max_output_bytes == 0 {
        bail!("--max-output-bytes must be greater than 0");
    }
    Ok(max_output_bytes)
}

#[allow(clippy::too_many_arguments)]
fn cmd_exec(
    vm_args: CommonVmArgs,
    user: Option<String>,
    cwd: Option<String>,
    env_pairs: Vec<String>,
    timeout_ms: u64,
    max_output_bytes: usize,
    read_stdin: bool,
    json: bool,
    show_diff: bool,
    commit_cow: bool,
    packages: Vec<String>,
    cmd: Vec<String>,
) -> Result<i32> {
    let mut env = BTreeMap::new();
    for pair in env_pairs {
        let Some((k, v)) = pair.split_once('=') else {
            bail!("invalid --env {pair:?} (expected KEY=VAL)");
        };
        env.insert(k.to_string(), v.to_string());
    }

    let stdin_bytes = if read_stdin {
        let mut buf = Vec::new();
        io::stdin().read_to_end(&mut buf)?;
        Some(buf)
    } else {
        None
    };

    let mut vm_args = vm_args;
    if vm_args.report {
        vm_args.report_events = Some(Arc::new(Mutex::new(Vec::new())));
    }
    let mut cfg = vm_args.to_vm_config()?;
    let package_install = prepare_package_install(&vm_args, &mut cfg, &packages)?;
    let cfg_for_report = cfg.clone();
    let vm = Vm::boot(cfg)?;

    if let Some(install) = &package_install {
        run_package_install(&vm, install, &packages)?;
    }

    let mut exec_opts = ExecOptions::new(&cmd[0], &cmd[1..]);
    exec_opts.user = user;
    exec_opts.cwd = cwd;
    exec_opts.env = env;
    exec_opts.stdin = stdin_bytes;
    exec_opts.timeout_ms = exec_timeout_ms(timeout_ms);
    exec_opts.max_buffer_bytes = Some(validate_output_limit(max_output_bytes)?);

    let exec_outcome = vm.exec(&exec_opts);
    let (res, exec_error) = match exec_outcome {
        Ok(res) => (Some(res), None),
        Err(e) => (None, Some(format!("{e:#}"))),
    };
    let timings = vm.timings();
    let jit = vm.jit_stats();
    let sb = vm.sandbox_status().clone();
    let cow_diffs = vm.diff_all_workspaces();
    let pending_approvals = vm.pending_approvals().len();
    // Capture baseline (host) and staged (overlay) bytes for text files before
    // shutdown so `--show-diff` can render unified hunks after the VM powers off.
    let cow_text_sources: Vec<CowTextSource> = if show_diff {
        cow_diffs
            .iter()
            .flat_map(|d| {
                d.created
                    .iter()
                    .chain(d.modified.iter())
                    .filter(|p| !p.contains(" -> "))
                    .filter_map(|p| {
                        let base = vm.read_workspace_base_file(&d.guest_path, p).ok().flatten();
                        let staged = vm.read_workspace_file(&d.guest_path, p).ok().flatten();
                        if base.is_none() && staged.is_none() {
                            None
                        } else {
                            Some((d.guest_path.clone(), p.clone(), base, staged))
                        }
                    })
            })
            .collect()
    } else {
        Vec::new()
    };
    // Structured hunks for `--json --show-diff`, captured before shutdown.
    let cow_text_hunks = vm.workspace_text_hunks(&cow_diffs);
    let code = res
        .as_ref()
        .and_then(|r| r.exit_code)
        .or_else(|| res.as_ref().and_then(|r| r.signal.map(|s| 128 + s)))
        .unwrap_or(1);
    let mut committed = false;
    if commit_cow && code == 0 && !cow_diffs.is_empty() {
        for d in &cow_diffs {
            vm.commit_workspace(&d.guest_path)?;
        }
        committed = true;
    }
    vm.shutdown();

    let report = if vm_args.report {
        let events = vm_args
            .report_events
            .as_ref()
            .map(|c| c.lock().map(|g| g.clone()).unwrap_or_default())
            .unwrap_or_default();
        let workspace_diffs: Vec<serde_json::Value> = cow_diffs
            .iter()
            .map(|d| {
                serde_json::json!({
                    "guest_path": d.guest_path,
                    "created": d.created,
                    "modified": d.modified,
                    "deleted": d.deleted,
                })
            })
            .collect();
        let input = nonkernel_rs::report::ExecReportInput {
            command: cmd.clone(),
            exit_code: res.as_ref().and_then(|r| r.exit_code),
            signal: res.as_ref().and_then(|r| r.signal),
            exec_error: exec_error.clone(),
            sandbox_enabled: sb.enabled,
            landlock_abi: sb.landlock_abi,
            net_enabled: cfg_for_report.net.enabled,
            jit: cfg_for_report.jit,
            data_disk: cfg_for_report.data_disk.is_some(),
            pending_approvals,
            events,
            timings: serde_json::to_value(&timings)?,
            jit_stats: serde_json::to_value(&jit)?,
            workspace_diffs,
        };
        Some(nonkernel_rs::report::build_exec_report(&input))
    } else {
        None
    };

    if json {
        let cow_text_diffs = if show_diff {
            cow_text_hunks.clone()
        } else {
            Vec::new()
        };
        let mut payload = serde_json::json!({
            "stdout": res.as_ref().map(|r| r.stdout_lossy()),
            "stderr": res.as_ref().map(|r| r.stderr_lossy()),
            "exit_code": res.as_ref().and_then(|r| r.exit_code),
            "signal": res.as_ref().and_then(|r| r.signal),
            "pid": res.as_ref().map(|r| r.pid),
            "timings": timings,
            "jit": jit,
            "workspace_diffs": cow_diffs,
            "cow_text_diffs": cow_text_diffs,
            "committed": committed,
            "sandbox": {
                "enabled": sb.enabled,
                "landlock_abi": sb.landlock_abi,
                "net_blocked": sb.net_blocked,
                "reason": sb.reason,
            }
        });
        if let Some(report) = report {
            payload["report"] = report;
        }
        println!("{}", serde_json::to_string_pretty(&payload)?);
    } else {
        if let Some(res) = &res {
            let mut out = io::stdout().lock();
            out.write_all(&res.stdout)?;
            out.flush()?;
            let mut err = io::stderr().lock();
            err.write_all(&res.stderr)?;
            if show_diff {
                for d in &cow_diffs {
                    let status = if committed { "committed" } else { "staged" };
                    let _ = writeln!(
                        err,
                        "[nonkernel-rs :cow {} ({})]: +{} ~{} -{}",
                        d.guest_path,
                        status,
                        d.created.len(),
                        d.modified.len(),
                        d.deleted.len()
                    );
                    for p in &d.created {
                        let _ = writeln!(err, "  + {p}");
                    }
                    for p in &d.modified {
                        let _ = writeln!(err, "  ~ {p}");
                    }
                    for p in &d.deleted {
                        let _ = writeln!(err, "  - {p}");
                    }
                    for (guest, path, base, staged) in &cow_text_sources {
                        if guest != &d.guest_path {
                            continue;
                        }
                        let old = base.as_deref().unwrap_or(&[]);
                        let new = staged.as_deref().unwrap_or(&[]);
                        if let Some(diff) =
                            nonkernel_rs::difflines::unified_text_diff(old, new, path, 3)
                        {
                            let _ = writeln!(err, "    diff {path}:");
                            for line in diff.lines() {
                                let _ = writeln!(err, "      {line}");
                            }
                        }
                    }
                }
            }
            err.flush()?;
        }
        if let Some(report) = report {
            let mut err = io::stderr().lock();
            let _ = writeln!(err, "=== nonkernel-rs report ===");
            let _ = writeln!(
                err,
                "{}",
                nonkernel_rs::report::render_human_report(&report)
            );
            let _ = err.flush();
        }
    }

    Ok(code)
}

#[derive(Debug, Clone)]
struct PackageInstall {
    family: &'static str,
}

fn prepare_package_install(
    vm_args: &CommonVmArgs,
    cfg: &mut VmConfig,
    packages: &[String],
) -> Result<Option<PackageInstall>> {
    if packages.is_empty() {
        return Ok(None);
    }
    if vm_args.offline {
        bail!(
            "--pkg requires network access to download packages; remove --offline (or preinstall with --net once and reuse --disk)"
        );
    }
    for name in packages {
        reject_android_apk_package(name)?;
        validate_package_name(name)?;
    }
    let family = match cfg.distro.as_deref() {
        Some("debian") => "debian",
        Some("alpine") | None => "alpine",
        Some(other) => {
            bail!("--pkg supports Alpine (apk) and Debian (apt); unsupported distro {other:?}")
        }
    };
    if !cfg.net.enabled {
        bail!(
            "--pkg requires outbound networking: pass --net (package mirror fetches need egress)"
        );
    }
    if cfg.net.allow_hosts.is_empty() {
        cfg.net.allow_hosts.push(
            if family == "debian" {
                "deb.debian.org"
            } else {
                "dl-cdn.alpinelinux.org"
            }
            .to_string(),
        );
    }
    Ok(Some(PackageInstall { family }))
}

fn package_install_script(family: &str, packages: &[String]) -> String {
    let mut script = match family {
        "debian" => String::from(
            "apt-get update -qq >/dev/null 2>&1 && apt-get install -y --no-install-recommends",
        ),
        _ => String::from(
            "sed -i 's|https://dl-cdn.alpinelinux.org|http://dl-cdn.alpinelinux.org|g' /etc/apk/repositories 2>/dev/null || true; \
             apk add --no-cache",
        ),
    };
    for name in packages {
        script.push(' ');
        script.push_str(name);
    }
    script
}

fn run_package_install(vm: &Vm, install: &PackageInstall, packages: &[String]) -> Result<()> {
    let mut opts = ExecOptions::shell(package_install_script(install.family, packages));
    if install.family == "debian" {
        opts.env
            .insert("DEBIAN_FRONTEND".to_string(), "noninteractive".to_string());
    }
    opts.user = Some("root".to_string());
    opts.timeout_ms = Some(180_000);
    let result = vm.exec(&opts)?;
    if result.exit_code != Some(0) {
        let tool = if install.family == "debian" {
            "apt-get install"
        } else {
            "apk add"
        };
        bail!(
            "{tool} {packages:?} failed (exit {:?}): {}",
            result.exit_code,
            result.stderr_lossy()
        );
    }
    Ok(())
}

fn shell_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

fn builtin_diagnostic_commands() -> Vec<(&'static str, &'static str)> {
    vec![
        (
            "system",
            "uname -a 2>/dev/null; cat /etc/os-release 2>/dev/null | head -n 8",
        ),
        (
            "processes",
            "ps -ef 2>/dev/null || ps aux 2>/dev/null || for p in /proc/[0-9]*; do pid=${p##*/}; cmd=$(tr '\\0' ' ' < \"$p/cmdline\" 2>/dev/null); [ -n \"$cmd\" ] && printf '%s %s\\n' \"$pid\" \"$cmd\"; done | head -n 200",
        ),
        (
            "memory",
            "free -m 2>/dev/null || cat /proc/meminfo 2>/dev/null",
        ),
        ("disk", "df -h 2>/dev/null || cat /proc/mounts 2>/dev/null"),
        (
            "network",
            "ip addr 2>/dev/null || ifconfig 2>/dev/null || cat /proc/net/dev 2>/dev/null",
        ),
        ("app-log", "tail -n 200 \"$APP_LOG\" 2>/dev/null || true"),
    ]
}

#[derive(Debug, Clone, Serialize)]
struct DiagnosticResult {
    index: usize,
    name: String,
    exit_code: Option<i32>,
    output: String,
}

#[derive(Debug, Clone, Serialize)]
struct InstallDiagnoseReport {
    app_pid: Option<u32>,
    app_exit_code: Option<i32>,
    app_was_running: bool,
    diagnostic_count: usize,
    diagnostics: Vec<DiagnosticResult>,
}

fn parse_install_diagnose_report(output: &str) -> InstallDiagnoseReport {
    let mut report = InstallDiagnoseReport {
        app_pid: None,
        app_exit_code: None,
        app_was_running: false,
        diagnostic_count: 0,
        diagnostics: Vec::new(),
    };
    let mut current: Option<(usize, String, Option<i32>, Vec<String>)> = None;

    for line in output.lines() {
        if line == "NONKERNEL_DIAG_REPORT_END" {
            break;
        }
        if let Some(value) = line.strip_prefix("app_pid=") {
            report.app_pid = value.trim().parse().ok();
        } else if let Some(value) = line.strip_prefix("app_exit=") {
            report.app_exit_code = value.trim().parse().ok();
        } else if let Some(value) = line.strip_prefix("app_was_running=") {
            report.app_was_running = value.trim() == "1";
        } else if line.starts_with("--- diagnostic ") {
            if let Some((index, name, code, logs)) = current.take() {
                report.diagnostics.push(DiagnosticResult {
                    index,
                    name,
                    exit_code: code,
                    output: logs.join("\n"),
                });
            }
            let body = line
                .trim_start_matches("--- diagnostic ")
                .trim_end_matches(" ---");
            let (index_text, rest) = body.split_once(": ").unwrap_or((body, ""));
            let index = index_text.parse().unwrap_or(0);
            let name = rest
                .split_once(" (exit=")
                .map(|(name, _)| name.to_string())
                .unwrap_or_else(|| rest.to_string());
            let exit_code = rest
                .split_once("(exit=")
                .and_then(|(_, value)| value.split_once(')'))
                .and_then(|(code, _)| code.parse().ok());
            current = Some((index, name, exit_code, Vec::new()));
        } else if line.starts_with("--- app log") {
            if let Some((index, name, code, logs)) = current.take() {
                report.diagnostics.push(DiagnosticResult {
                    index,
                    name,
                    exit_code: code,
                    output: logs.join("\n"),
                });
            }
        } else if let Some((_, _, _, logs)) = current.as_mut() {
            logs.push(line.to_string());
        }
    }

    if let Some((index, name, code, logs)) = current.take() {
        report.diagnostics.push(DiagnosticResult {
            index,
            name,
            exit_code: code,
            output: logs.join("\n"),
        });
    }
    report.diagnostic_count = report.diagnostics.len();
    report
}

#[allow(clippy::too_many_arguments)]
fn build_install_diagnose_script(
    app: &str,
    diagnoses: &[String],
    ready_cmd: Option<&str>,
    startup_delay_ms: u64,
    ready_timeout_ms: u64,
    diagnose_timeout_ms: u64,
    stop_timeout_ms: u64,
    no_builtin_diagnostics: bool,
    require_app_running: bool,
) -> String {
    let mut calls = String::new();
    let mut index = 0usize;

    if !no_builtin_diagnostics {
        for (name, command) in builtin_diagnostic_commands() {
            calls.push_str(&format!(
                "run_diagnostic {} {} {index} & DIAG_PIDS=\"$DIAG_PIDS $!\"\n",
                shell_quote(name),
                shell_quote(command),
            ));
            index += 1;
        }
    }

    for command in diagnoses {
        calls.push_str(&format!(
            "run_diagnostic {} {} {index} & DIAG_PIDS=\"$DIAG_PIDS $!\"\n",
            shell_quote(&format!("user-{index}")),
            shell_quote(command),
        ));
        index += 1;
    }

    let template = r#"set -u
DIAG_DIR=/tmp/nonkernel-install-diagnose
rm -rf "$DIAG_DIR"
mkdir -p "$DIAG_DIR/status"
APP_LOG="$DIAG_DIR/app.log"
APP_PID_FILE="$DIAG_DIR/app.pid"
APP_EXIT_FILE="$DIAG_DIR/app.exit"
READY_FILE="$DIAG_DIR/ready.exit"
DIAG_COUNT=__DIAG_COUNT__

run_diagnostic() {
  diag_name="$1"
  diag_cmd="$2"
  diag_index="$3"
  echo "$diag_name" > "$DIAG_DIR/name-$diag_index"
  (
    if command -v timeout >/dev/null 2>&1; then
      timeout "__DIAG_TIMEOUT_SEC__" sh -c "$diag_cmd"
    else
      sh -c "$diag_cmd"
    fi
  ) >"$DIAG_DIR/diag-$diag_index.log" 2>&1
  echo "$?" > "$DIAG_DIR/status/$diag_index.exit"
}

APP_CMD=__APP_CMD__
READY_CMD=__READY_CMD__
STARTUP_DELAY_MS=__STARTUP_DELAY_MS__
READY_TIMEOUT_SEC=__READY_TIMEOUT_SEC__
STOP_TIMEOUT_SEC=__STOP_TIMEOUT_SEC__
REQUIRE_APP_RUNNING=__REQUIRE_APP_RUNNING__

sh -c "$APP_CMD" >"$APP_LOG" 2>&1 &
APP_PID=$!
echo "$APP_PID" > "$APP_PID_FILE"

ready=0
if [ -n "$READY_CMD" ]; then
  deadline=$(( $(date +%s) + READY_TIMEOUT_SEC ))
  while [ "$(date +%s)" -lt "$deadline" ]; do
    if sh -c "$READY_CMD" >/dev/null 2>&1; then
      ready=1
      break
    fi
    if ! kill -0 "$APP_PID" 2>/dev/null; then
      break
    fi
    sleep 0.2
  done
else
  sleep "$((STARTUP_DELAY_MS/1000)).$((STARTUP_DELAY_MS%1000))"
fi
echo "$ready" > "$READY_FILE"

DIAG_PIDS=""
__DIAG_CALLS__
for pid in $DIAG_PIDS; do
  wait "$pid" 2>/dev/null || true
done

APP_WAS_RUNNING=0
if kill -0 "$APP_PID" 2>/dev/null; then
  APP_WAS_RUNNING=1
  kill -TERM "$APP_PID" 2>/dev/null || true
  for _ in $(seq 1 "$STOP_TIMEOUT_SEC" 2>/dev/null || true); do
    kill -0 "$APP_PID" 2>/dev/null || break
    sleep 1
  done
  if kill -0 "$APP_PID" 2>/dev/null; then
    kill -KILL "$APP_PID" 2>/dev/null || true
  fi
fi
wait "$APP_PID" 2>/dev/null
APP_EXIT=$?
echo "$APP_EXIT" > "$APP_EXIT_FILE"

FINAL_EXIT=0
for i in $(seq 0 $((DIAG_COUNT-1)) 2>/dev/null || true); do
  code=$(cat "$DIAG_DIR/status/$i.exit" 2>/dev/null || echo 1)
  if [ "$code" != "0" ]; then
    FINAL_EXIT=1
  fi
done
if [ "$APP_WAS_RUNNING" = "0" ] && [ "$APP_EXIT" != "0" ] && [ "$FINAL_EXIT" = "0" ]; then
  FINAL_EXIT="$APP_EXIT"
fi
if [ "$REQUIRE_APP_RUNNING" = "1" ] && [ "$APP_WAS_RUNNING" = "0" ]; then
  FINAL_EXIT=1
fi

echo "NONKERNEL_DIAG_REPORT_BEGIN"
echo "app_pid=$APP_PID"
echo "app_was_running=$APP_WAS_RUNNING"
echo "app_exit=$APP_EXIT"
echo "diagnostic_count=$DIAG_COUNT"
for i in $(seq 0 $((DIAG_COUNT-1)) 2>/dev/null || true); do
  name=$(cat "$DIAG_DIR/name-$i" 2>/dev/null || echo "diag-$i")
  code=$(cat "$DIAG_DIR/status/$i.exit" 2>/dev/null || echo 1)
  echo "--- diagnostic $i: $name (exit=$code) ---"
  cat "$DIAG_DIR/diag-$i.log" 2>/dev/null || true
done
echo "--- app log (last 200 lines) ---"
tail -n 200 "$APP_LOG" 2>/dev/null || true
echo "NONKERNEL_DIAG_REPORT_END"
exit "$FINAL_EXIT"
"#;

    template
        .replace("__DIAG_COUNT__", &index.to_string())
        .replace(
            "__DIAG_TIMEOUT_SEC__",
            &diagnose_timeout_ms.div_ceil(1000).to_string(),
        )
        .replace("__APP_CMD__", &shell_quote(app))
        .replace(
            "__READY_CMD__",
            &ready_cmd
                .map(shell_quote)
                .unwrap_or_else(|| "''".to_string()),
        )
        .replace("__STARTUP_DELAY_MS__", &startup_delay_ms.to_string())
        .replace(
            "__READY_TIMEOUT_SEC__",
            &ready_timeout_ms.div_ceil(1000).to_string(),
        )
        .replace(
            "__STOP_TIMEOUT_SEC__",
            &stop_timeout_ms.div_ceil(1000).to_string(),
        )
        .replace(
            "__REQUIRE_APP_RUNNING__",
            if require_app_running { "1" } else { "0" },
        )
        .replace("__DIAG_CALLS__", &calls)
}

#[allow(clippy::too_many_arguments)]
fn cmd_install_diagnose(
    vm_args: CommonVmArgs,
    user: Option<String>,
    cwd: Option<String>,
    env_pairs: Vec<String>,
    packages: Vec<String>,
    app: String,
    diagnoses: Vec<String>,
    ready_cmd: Option<String>,
    startup_delay_ms: u64,
    ready_timeout_ms: u64,
    diagnose_timeout_ms: u64,
    stop_timeout_ms: u64,
    no_builtin_diagnostics: bool,
    require_app_running: bool,
    json: bool,
    timeout_ms: u64,
) -> Result<i32> {
    if app.trim().is_empty() {
        bail!("--app must not be empty");
    }
    if diagnoses.is_empty() && no_builtin_diagnostics {
        bail!("provide at least one --diagnose command or keep built-in diagnostics enabled");
    }
    if ready_timeout_ms == 0 || diagnose_timeout_ms == 0 || stop_timeout_ms == 0 {
        bail!("ready, diagnostic, and stop timeouts must be greater than 0");
    }

    let mut env = BTreeMap::new();
    for pair in env_pairs {
        let Some((key, value)) = pair.split_once('=') else {
            bail!("invalid --env {pair:?} (expected KEY=VAL)");
        };
        env.insert(key.to_string(), value.to_string());
    }

    let mut cfg = vm_args.to_vm_config()?;
    let package_install = prepare_package_install(&vm_args, &mut cfg, &packages)?;
    let vm = Vm::boot(cfg)?;

    if let Some(install) = &package_install {
        run_package_install(&vm, install, &packages)?;
    }

    let script = build_install_diagnose_script(
        &app,
        &diagnoses,
        ready_cmd.as_deref(),
        startup_delay_ms,
        ready_timeout_ms,
        diagnose_timeout_ms,
        stop_timeout_ms,
        no_builtin_diagnostics,
        require_app_running,
    );
    let mut exec_opts = ExecOptions::shell(script);
    exec_opts.user = user;
    exec_opts.cwd = cwd;
    exec_opts.env = env;
    exec_opts.timeout_ms = exec_timeout_ms(timeout_ms);
    exec_opts.max_buffer_bytes = Some(64 * 1024 * 1024);

    let exec_outcome = vm.exec(&exec_opts);
    let sandbox = vm.sandbox_status().clone();
    vm.shutdown();

    let result = match exec_outcome {
        Ok(result) => result,
        Err(error) => bail!("install-diagnose workflow failed: {error:#}"),
    };
    let report = parse_install_diagnose_report(&result.stdout_lossy());
    let code = result
        .exit_code
        .or_else(|| result.signal.map(|signal| 128 + signal))
        .unwrap_or(1);

    if json {
        let payload = serde_json::json!({
            "stdout": result.stdout_lossy(),
            "stderr": result.stderr_lossy(),
            "exit_code": result.exit_code,
            "signal": result.signal,
            "pid": result.pid,
            "app_pid": report.app_pid,
            "app_exit_code": report.app_exit_code,
            "app_was_running": report.app_was_running,
            "diagnostic_count": report.diagnostic_count,
            "diagnostics": report.diagnostics,
            "sandbox": {
                "enabled": sandbox.enabled,
                "landlock_abi": sandbox.landlock_abi,
                "net_blocked": sandbox.net_blocked,
                "reason": sandbox.reason,
            },
        });
        println!("{}", serde_json::to_string_pretty(&payload)?);
    } else {
        let mut stdout = io::stdout().lock();
        stdout.write_all(&result.stdout)?;
        stdout.flush()?;
        let mut stderr = io::stderr().lock();
        stderr.write_all(&result.stderr)?;
        stderr.flush()?;
    }

    Ok(code)
}

#[derive(Debug, Clone, Serialize)]
struct ArtifactCompatibility {
    path: String,
    kind: &'static str,
    architecture: Option<&'static str>,
    runnable_in_guest: Option<bool>,
    reason: String,
    recommendation: String,
}

fn machine_name(machine: u16) -> Option<&'static str> {
    match machine {
        // PE machine types.
        0x014c => Some("x86_32"),
        0x8664 => Some("x86_64"),
        0xaa64 => Some("aarch64"),
        0xa641 => Some("arm64ec"),
        0x01c4 => Some("arm32"),
        // ELF machine types.
        0x03 => Some("x86_32"),
        0x3e => Some("x86_64"),
        0x28 => Some("arm32"),
        0xb7 => Some("aarch64"),
        _ => None,
    }
}

fn classify_artifact(path: &std::path::Path, head: &[u8]) -> ArtifactCompatibility {
    let extension = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    let is_zip = head.starts_with(b"PK\x03\x04");
    let is_elf = head.starts_with(b"\x7fELF");
    let pe_offset = if head.len() >= 0x40 {
        u32::from_le_bytes(head[0x3c..0x40].try_into().unwrap_or([0; 4])) as usize
    } else {
        0
    };
    let is_pe = head.starts_with(b"MZ")
        && pe_offset + 6 <= head.len()
        && head
            .get(pe_offset..pe_offset + 4)
            .is_some_and(|sig| sig == b"PE\0\0");

    if is_zip && extension == "apk" {
        return ArtifactCompatibility {
            path: path.to_string_lossy().into_owned(),
            kind: "android-apk",
            architecture: None,
            runnable_in_guest: Some(false),
            reason: "APK adalah paket Android dan memerlukan PackageManager, Bionic, JNI, dan framework Android; guest nonkernel adalah Linux AArch64 tanpa runtime Android.".into(),
            recommendation: "Jalankan di perangkat/emulator Android, atau buat build Linux native dari sumbernya. APK tidak bisa diinstall dengan --pkg.".into(),
        };
    }

    if is_elf {
        let class = head.get(4).copied();
        let machine = if head.len() >= 20 {
            u16::from_le_bytes([head[18], head[19]])
        } else {
            0
        };
        let architecture = machine_name(machine);
        let is_android = head.windows(18).any(|window| {
            window.starts_with(b"/system/bin/linker") || window.starts_with(b"/system/bin/linker64")
        });

        if is_android {
            return ArtifactCompatibility {
                path: path.to_string_lossy().into_owned(),
                kind: "android-elf",
                architecture,
                runnable_in_guest: Some(false),
                reason: "ELF ini memakai interpreter Bionic Android (/system/bin/linker64) dan bergantung pada library Android; guest nonkernel memakai runtime Linux biasa.".into(),
                recommendation: "Jalankan di Android, atau build ulang untuk target Linux glibc/musl. Wine/Box64 Android juga tidak bisa dipakai langsung di guest.".into(),
            };
        }

        let class_name = match class {
            Some(1) => "ELF32",
            Some(2) => "ELF64",
            _ => "ELF dengan kelas tidak dikenal",
        };
        let runnable = architecture == Some("aarch64") && class == Some(2);
        let reason = if runnable {
            "ELF AArch64 Linux dengan interpreter non-Android; secara arsitektur cocok dengan guest."
                .to_string()
        } else if let Some(arch) = architecture {
            format!(
                "{class_name} {arch} Linux tidak cocok dengan guest AArch64; guest tidak menjalankan binary x86_64/x86/ARM32 secara native."
            )
        } else {
            format!(
                "{class_name} Linux dengan arsitektur tidak dikenal; tidak dapat dipastikan kompatibilitasnya."
            )
        };
        let recommendation = if runnable {
            "Coba `nonkernel-rs exec --offline -- <binary>` atau `install-diagnose` bila perlu paket."
                .to_string()
        } else if architecture == Some("x86_64") || architecture == Some("x86_32") {
            "Jalankan pada host Linux x86_64/x86 yang sesuai, atau build ulang untuk AArch64. Box64 pada guest AArch64 tidak tersedia sebagai runtime Windows/PE.".to_string()
        } else {
            "Gunakan binary AArch64 Linux, atau jalankan pada sistem yang sesuai.".to_string()
        };
        return ArtifactCompatibility {
            path: path.to_string_lossy().into_owned(),
            kind: "linux-elf",
            architecture,
            runnable_in_guest: Some(runnable),
            reason,
            recommendation,
        };
    }

    if is_pe {
        let pe_offset = u32::from_le_bytes(head[0x3c..0x40].try_into().unwrap_or([0; 4])) as usize;
        let machine = if head.len() >= pe_offset + 6 {
            u16::from_le_bytes([head[pe_offset + 4], head[pe_offset + 5]])
        } else {
            0
        };
        return ArtifactCompatibility {
            path: path.to_string_lossy().into_owned(),
            kind: "windows-pe",
            architecture: machine_name(machine),
            runnable_in_guest: Some(false),
            reason: "PE adalah executable Windows. Guest nonkernel tidak menyediakan Windows API, Wine, atau Box64 Linux yang sesuai; Box64 yang dibundel ExeStart adalah build Android.".into(),
            recommendation: "Gunakan Wine/Box64 pada runtime Linux yang sesuai, atau jalankan di Windows/Android dengan stack Wine yang lengkap.".into(),
        };
    }

    ArtifactCompatibility {
        path: path.to_string_lossy().into_owned(),
        kind: if is_zip { "zip" } else { "unknown" },
        architecture: None,
        runnable_in_guest: None,
        reason: "Format artifact tidak dapat diidentifikasi dari header awal.".into(),
        recommendation: "Periksa file secara manual atau berikan artifact ELF/PE/APK yang valid."
            .into(),
    }
}

fn cmd_compat_check(path: &str, json: bool) -> Result<i32> {
    let artifact_path = std::path::Path::new(path);
    let mut file = std::fs::File::open(artifact_path)?;
    let mut head = vec![0u8; 64 * 1024];
    let read = std::io::Read::read(&mut file, &mut head)?;
    head.truncate(read);
    let report = classify_artifact(artifact_path, &head);

    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!("path: {}", report.path);
        println!("kind: {}", report.kind);
        if let Some(arch) = report.architecture {
            println!("architecture: {arch}");
        }
        println!(
            "runnable_in_guest: {}",
            match report.runnable_in_guest {
                Some(true) => "yes",
                Some(false) => "no",
                None => "unknown",
            }
        );
        println!("reason: {}", report.reason);
        println!("recommendation: {}", report.recommendation);
    }
    Ok(0)
}

#[derive(Debug, Clone, Serialize)]
struct NativeLibraryAudit {
    path: String,
    architecture: Option<String>,
    android_bionic: bool,
    interpreter: Option<String>,
    size_bytes: u64,
}

#[derive(Debug, Clone, Serialize)]
struct WineAssetAudit {
    entries: usize,
    tier: Option<String>,
    has_wine_loader: bool,
    has_wineserver: bool,
    has_box64: bool,
    has_jni: bool,
}

#[derive(Debug, Clone, Serialize)]
struct ArtifactAuditReport {
    path: String,
    sha256: String,
    size_bytes: u64,
    kind: &'static str,
    architecture: Option<&'static str>,
    runnable_in_guest: Option<bool>,
    zip_entries: Option<usize>,
    crc_verified: Option<bool>,
    required_files: Vec<String>,
    missing_files: Vec<String>,
    native_libraries: Vec<NativeLibraryAudit>,
    wine_assets: Option<WineAssetAudit>,
    warnings: Vec<String>,
    errors: Vec<String>,
    recommendation: String,
}

fn elf_interpreter(head: &[u8]) -> Option<String> {
    let needle = b"/system/bin/linker";
    let pos = head
        .windows(needle.len())
        .position(|window| window == needle)?;
    let end = head[pos..]
        .iter()
        .position(|&byte| byte == 0)
        .unwrap_or(head.len() - pos);
    String::from_utf8(head[pos..pos + end].to_vec()).ok()
}

fn audit_artifact(path: &std::path::Path, verify_crc: bool) -> Result<ArtifactAuditReport> {
    let mut file = std::fs::File::open(path)?;
    let metadata = file.metadata()?;
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 64 * 1024];
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    let sha256 = format!("{:x}", hasher.finalize());

    let mut head = vec![0u8; 64 * 1024];
    let mut head_file = std::fs::File::open(path)?;
    let read = head_file.read(&mut head)?;
    head.truncate(read);
    let compatibility = classify_artifact(path, &head);

    let mut report = ArtifactAuditReport {
        path: path.to_string_lossy().into_owned(),
        sha256,
        size_bytes: metadata.len(),
        kind: compatibility.kind,
        architecture: compatibility.architecture,
        runnable_in_guest: compatibility.runnable_in_guest,
        zip_entries: None,
        crc_verified: None,
        required_files: Vec::new(),
        missing_files: Vec::new(),
        native_libraries: Vec::new(),
        wine_assets: None,
        warnings: Vec::new(),
        errors: Vec::new(),
        recommendation: compatibility.recommendation,
    };

    if compatibility.kind == "android-apk" {
        report.required_files = vec![
            "AndroidManifest.xml".to_string(),
            "classes.dex".to_string(),
            "resources.arsc".to_string(),
        ];
    }

    if !head.starts_with(b"PK\x03\x04") {
        if path
            .extension()
            .and_then(|ext| ext.to_str())
            .is_some_and(|ext| ext.eq_ignore_ascii_case("apk"))
        {
            report
                .errors
                .push("File ber ekstensi .apk tetapi bukan ZIP/APK yang valid.".into());
        }
        return Ok(report);
    }

    let zip_file = std::fs::File::open(path)?;
    let mut archive = ZipArchive::new(zip_file)?;
    report.zip_entries = Some(archive.len());

    let mut present_files = std::collections::HashSet::new();
    let mut wine_entries = 0usize;
    let mut wine_tier = None;
    let mut has_wine_loader = false;
    let mut has_wineserver = false;
    let mut has_box64 = false;
    let mut has_jni = false;

    for index in 0..archive.len() {
        let mut entry = archive.by_index(index)?;
        let name = entry.name()?.to_string();
        let size_bytes = entry.size();
        present_files.insert(name.clone());

        if name.starts_with("assets/wine/") {
            wine_entries += 1;
        }
        if name == "assets/wine/TIER.txt" {
            let mut tier = String::new();
            entry.read_to_string(&mut tier)?;
            wine_tier = Some(tier.trim().to_string());
        }

        let is_native = name.starts_with("lib/") && name.ends_with(".so") && !name.ends_with('/');
        if is_native {
            let mut elf_head = Vec::with_capacity(64 * 1024);
            entry.by_ref().take(64 * 1024).read_to_end(&mut elf_head)?;
            let elf = classify_artifact(std::path::Path::new(&name), &elf_head);
            let interpreter = elf_interpreter(&elf_head);
            let android_bionic = interpreter
                .as_deref()
                .is_some_and(|value| value.starts_with("/system/bin/linker"));

            if name.ends_with("/libwine64.so") || name.ends_with("/libwine.so") {
                has_wine_loader = true;
            }
            if name.ends_with("/libwineserver.so") {
                has_wineserver = true;
            }
            if name.ends_with("/libbox64.so") {
                has_box64 = true;
            }
            if name.ends_with("/libexestart_jni.so") {
                has_jni = true;
            }

            report.native_libraries.push(NativeLibraryAudit {
                path: name.clone(),
                architecture: elf.architecture.map(str::to_string),
                android_bionic,
                interpreter,
                size_bytes,
            });
        }

        if verify_crc && let Err(error) = io::copy(&mut entry, &mut io::sink()) {
            report.crc_verified = Some(false);
            report
                .errors
                .push(format!("CRC/decompress gagal pada {name}: {error}"));
        }
    }

    if verify_crc && report.crc_verified.is_none() {
        report.crc_verified = Some(true);
    }

    report.missing_files = report
        .required_files
        .iter()
        .filter(|name| !present_files.contains(*name))
        .cloned()
        .collect();
    if !report.missing_files.is_empty() {
        report.errors.push(format!(
            "Marker APK hilang: {}",
            report.missing_files.join(", ")
        ));
    }

    if compatibility.kind == "android-apk" {
        if report.native_libraries.is_empty() {
            report
                .warnings
                .push("APK tidak berisi library native; ini mungkin build no-wine atau aplikasi murni Java/Kotlin.".into());
        }
        if wine_entries > 0 {
            report.wine_assets = Some(WineAssetAudit {
                entries: wine_entries,
                tier: wine_tier,
                has_wine_loader,
                has_wineserver,
                has_box64,
                has_jni,
            });
            if !has_wine_loader {
                report.warnings.push(
                    "Aset Wine ada tetapi loader libwine64.so/libwine.so tidak ditemukan.".into(),
                );
            }
            if !has_wineserver {
                report
                    .warnings
                    .push("libwineserver.so tidak ditemukan; Wine mungkin tidak bisa menjalankan proses server.".into());
            }
            if !has_box64 {
                report.warnings.push(
                    "libbox64.so tidak ditemukan; fallback x86/x86_64 ke Box64 tidak tersedia."
                        .into(),
                );
            }
            if !has_jni {
                report.warnings.push(
                    "libexestart_jni.so tidak ditemukan; bridge JNI native tidak tersedia.".into(),
                );
            }
        }
    }

    Ok(report)
}

fn print_artifact_audit_report(report: &ArtifactAuditReport) {
    println!("path: {}", report.path);
    println!("sha256: {}", report.sha256);
    println!("size_bytes: {}", report.size_bytes);
    println!("kind: {}", report.kind);
    if let Some(architecture) = report.architecture {
        println!("architecture: {architecture}");
    }
    println!(
        "runnable_in_guest: {}",
        match report.runnable_in_guest {
            Some(true) => "yes",
            Some(false) => "no",
            None => "unknown",
        }
    );
    if let Some(entries) = report.zip_entries {
        println!("zip_entries: {entries}");
    }
    if let Some(crc) = report.crc_verified {
        println!("crc_verified: {}", if crc { "yes" } else { "no" });
    }
    if !report.required_files.is_empty() {
        println!("required_files: {}", report.required_files.join(", "));
    }
    if !report.missing_files.is_empty() {
        println!("missing_files: {}", report.missing_files.join(", "));
    }
    if report.native_libraries.is_empty() {
        println!("native_libraries: none");
    } else {
        println!("native_libraries:");
        for library in &report.native_libraries {
            println!(
                "  - {} [{}] bionic={} interpreter={} size={}",
                library.path,
                library.architecture.as_deref().unwrap_or("unknown"),
                library.android_bionic,
                library.interpreter.as_deref().unwrap_or("-"),
                library.size_bytes
            );
        }
    }
    if let Some(wine) = &report.wine_assets {
        println!(
            "wine_assets: entries={} tier={} loader={} wineserver={} box64={} jni={}",
            wine.entries,
            wine.tier.as_deref().unwrap_or("unknown"),
            wine.has_wine_loader,
            wine.has_wineserver,
            wine.has_box64,
            wine.has_jni
        );
    }
    for warning in &report.warnings {
        println!("warning: {warning}");
    }
    for error in &report.errors {
        println!("error: {error}");
    }
    println!("recommendation: {}", report.recommendation);
}

fn cmd_artifact_audit(path: &str, json: bool, verify_crc: bool) -> Result<i32> {
    let report = audit_artifact(std::path::Path::new(path), verify_crc)?;

    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        print_artifact_audit_report(&report);
    }

    Ok(if report.errors.is_empty() { 0 } else { 1 })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct GitHubArtifact {
    id: u64,
    name: String,
    size_in_bytes: u64,
    archive_download_url: String,
    expired: bool,
}

#[derive(Debug, Clone, Deserialize)]
struct GitHubArtifactList {
    artifacts: Vec<GitHubArtifact>,
}

fn github_token(token_env: Option<&str>) -> Option<String> {
    if let Some(name) = token_env {
        return std::env::var(name).ok();
    }
    ["GITHUB_TOKEN", "GH_TOKEN"]
        .iter()
        .find_map(|name| std::env::var(name).ok())
}

fn validate_github_repo(repo: &str) -> Result<()> {
    let mut parts = repo.split('/');
    match (parts.next(), parts.next(), parts.next()) {
        (Some(owner), Some(name), None)
            if !owner.is_empty() && !name.is_empty() && !name.contains('/') =>
        {
            Ok(())
        }
        _ => bail!("GitHub repo must be in owner/repo form, got {repo:?}"),
    }
}

fn github_get(url: &str, token: Option<&str>) -> Result<ureq::Response> {
    let mut agent_builder = ureq::AgentBuilder::new().user_agent("nonkernel-rs");
    if tls_insecure_enabled()
        && let Some(tls_config) = insecure_tls_config()?
    {
        agent_builder = agent_builder.tls_config(tls_config);
    }
    let agent = agent_builder.build();

    let mut request = agent
        .get(url)
        .set("Accept", "application/vnd.github+json")
        .set("User-Agent", "nonkernel-rs");
    if let Some(token) = token {
        request = request.set("Authorization", &format!("Bearer {token}"));
    }
    request.call().map_err(|error| {
        wasmtime::Error::msg(format!(
            "GitHub API request failed: {error}. For a private repository, set GITHUB_TOKEN or GH_TOKEN."
        ))
    })
}

fn list_github_artifacts(
    repo: &str,
    run_id: u64,
    token: Option<&str>,
) -> Result<Vec<GitHubArtifact>> {
    validate_github_repo(repo)?;
    let url =
        format!("https://api.github.com/repos/{repo}/actions/runs/{run_id}/artifacts?per_page=100");
    let response = github_get(&url, token)?;
    let body = response.into_string()?;
    let parsed: GitHubArtifactList = serde_json::from_str(&body)?;
    Ok(parsed.artifacts)
}

fn select_github_artifact<'a>(
    artifacts: &'a [GitHubArtifact],
    selector: &str,
) -> Result<&'a GitHubArtifact> {
    if let Ok(id) = selector.parse::<u64>()
        && let Some(artifact) = artifacts.iter().find(|item| item.id == id)
    {
        if artifact.expired {
            bail!("artifact {id} is expired");
        }
        return Ok(artifact);
    }

    let matching: Vec<&GitHubArtifact> = artifacts
        .iter()
        .filter(|item| item.name == selector && !item.expired)
        .collect();
    if let Some(artifact) = matching.first().copied() {
        return Ok(artifact);
    }

    if let Some(expired) = artifacts.iter().find(|item| item.name == selector) {
        bail!("artifact {:?} is expired", expired.name);
    }

    let available = artifacts
        .iter()
        .map(|item| item.name.as_str())
        .collect::<Vec<_>>()
        .join(", ");
    bail!("artifact {selector:?} not found. Available: {available}")
}

fn cmd_github_artifact_list(repo: &str, run_id: u64, json: bool) -> Result<i32> {
    let token = github_token(None);
    let artifacts = list_github_artifacts(repo, run_id, token.as_deref())?;

    if json {
        println!("{}", serde_json::to_string_pretty(&artifacts)?);
    } else if artifacts.is_empty() {
        println!("no artifacts for {repo} run {run_id}");
    } else {
        for artifact in artifacts {
            println!(
                "{}\t{}\t{} bytes\t{}",
                artifact.id,
                artifact.name,
                artifact.size_in_bytes,
                if artifact.expired {
                    "expired"
                } else {
                    "available"
                }
            );
        }
    }
    Ok(0)
}

struct Sha256Writer<W> {
    inner: W,
    hasher: Sha256,
}

impl<W: Write> Write for Sha256Writer<W> {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        let written = self.inner.write(buffer)?;
        self.hasher.update(&buffer[..written]);
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

impl<W: Write> Sha256Writer<W> {
    fn finalize(mut self) -> String {
        let _ = self.inner.flush();
        format!("{:x}", self.hasher.finalize())
    }
}

fn normalize_sha256(expected: &str) -> Result<String> {
    let value = expected.trim().to_ascii_lowercase();
    if value.len() != 64 || !value.chars().all(|c| c.is_ascii_hexdigit()) {
        bail!("expected SHA-256 must be 64 hexadecimal characters");
    }
    Ok(value)
}

fn extract_first_apk_from_zip(zip_path: &std::path::Path) -> Result<(tempfile::TempDir, PathBuf)> {
    let file = std::fs::File::open(zip_path)?;
    let mut archive = ZipArchive::new(file)?;

    for index in 0..archive.len() {
        let mut entry = archive.by_index(index)?;
        let name = entry.name()?.to_string();
        if !entry.is_file() || !name.to_ascii_lowercase().ends_with(".apk") {
            continue;
        }

        let temp_dir = tempfile::tempdir()?;
        let file_name = std::path::Path::new(&name)
            .file_name()
            .and_then(|value| value.to_str())
            .unwrap_or("app.apk");
        let apk_path = temp_dir.path().join(file_name);
        let mut output = std::fs::File::create(&apk_path)?;
        io::copy(&mut entry, &mut output)?;
        return Ok((temp_dir, apk_path));
    }

    bail!("downloaded ZIP does not contain an APK entry");
}

fn cmd_github_artifact_download(action: GithubArtifactAction) -> Result<i32> {
    let GithubArtifactAction::Download {
        repo,
        run_id,
        artifact: selector,
        output,
        token_env,
        sha256: expected_sha256,
        audit,
        json,
    } = action
    else {
        bail!("internal error: expected github-artifact download action");
    };

    let token = github_token(token_env.as_deref());
    let artifacts = list_github_artifacts(&repo, run_id, token.as_deref())?;
    let artifact = select_github_artifact(&artifacts, &selector)?;

    let output_path = if output.is_dir() {
        output.join(format!("{}.zip", artifact.name))
    } else {
        output.to_path_buf()
    };
    if let Some(parent) = output_path.parent() {
        std::fs::create_dir_all(parent)?;
    }

    let expected_sha256 = expected_sha256
        .as_deref()
        .map(normalize_sha256)
        .transpose()?;

    let response = github_get(&artifact.archive_download_url, token.as_deref())?;
    let mut reader = response.into_reader();
    let file = std::fs::File::create(&output_path)?;
    let mut writer = Sha256Writer {
        inner: file,
        hasher: Sha256::new(),
    };
    let bytes = io::copy(&mut reader, &mut writer)?;
    let actual_sha256 = writer.finalize();

    if let Some(expected) = &expected_sha256
        && &actual_sha256 != expected
    {
        let _ = std::fs::remove_file(&output_path);
        bail!(
            "SHA-256 mismatch for {}: expected {expected}, got {actual_sha256}",
            artifact.name
        );
    }

    let audit_report = if audit {
        let (temp_dir, apk_path) = if output_path
            .extension()
            .is_some_and(|extension| extension.eq_ignore_ascii_case("apk"))
        {
            (None, output_path.clone())
        } else {
            let (temp_dir, apk_path) = extract_first_apk_from_zip(&output_path)?;
            (Some(temp_dir), apk_path)
        };
        let report = audit_artifact(&apk_path, true)?;
        Some((temp_dir, report))
    } else {
        None
    };
    let audit_failed = audit_report
        .as_ref()
        .is_some_and(|(_, report)| !report.errors.is_empty());

    if json {
        let mut payload = serde_json::json!({
            "repo": repo,
            "run_id": run_id,
            "artifact_id": artifact.id,
            "name": artifact.name,
            "size_bytes": artifact.size_in_bytes,
            "downloaded_bytes": bytes,
            "sha256": actual_sha256,
            "path": output_path.to_string_lossy(),
        });
        if let Some((_, report)) = &audit_report {
            payload["audit"] = serde_json::to_value(report)?;
        }
        println!("{}", serde_json::to_string_pretty(&payload)?);
    } else {
        println!(
            "downloaded {} ({} bytes) to {}",
            artifact.name,
            bytes,
            output_path.display()
        );
        println!("sha256: {actual_sha256}");
        if let Some((_, report)) = &audit_report {
            print_artifact_audit_report(report);
        }
    }

    Ok(if audit_failed { 1 } else { 0 })
}

struct RawModeGuard {
    fd: i32,
    orig: libc::termios,
    active: bool,
}

impl RawModeGuard {
    fn enter() -> Self {
        let fd = libc::STDIN_FILENO;
        unsafe {
            let mut orig: libc::termios = std::mem::zeroed();
            if libc::isatty(fd) == 1 && libc::tcgetattr(fd, &mut orig) == 0 {
                let mut raw = orig;
                libc::cfmakeraw(&mut raw);
                let active = libc::tcsetattr(fd, libc::TCSANOW, &raw) == 0;
                return Self { fd, orig, active };
            }
            Self {
                fd,
                orig,
                active: false,
            }
        }
    }
}

impl Drop for RawModeGuard {
    fn drop(&mut self) {
        if self.active {
            unsafe {
                let _ = libc::tcsetattr(self.fd, libc::TCSANOW, &self.orig);
            }
        }
    }
}

fn terminal_size() -> (u16, u16) {
    unsafe {
        let mut ws: libc::winsize = std::mem::zeroed();
        if libc::ioctl(libc::STDOUT_FILENO, libc::TIOCGWINSZ, &mut ws) == 0
            && ws.ws_col > 0
            && ws.ws_row > 0
        {
            return (ws.ws_col, ws.ws_row);
        }
    }
    (80, 24)
}

fn cmd_wrap_mcp(
    vm_args: CommonVmArgs,
    setup: Option<String>,
    user: Option<String>,
    cwd: Option<String>,
    env: Vec<String>,
    cmd: Vec<String>,
) -> Result<i32> {
    let cfg = vm_args.to_vm_config()?;
    let vm = Vm::boot(cfg)?;

    if let Some(setup_cmd) = setup {
        let mut s_opts = ExecOptions::shell(setup_cmd);
        s_opts.user = Some("root".to_string());
        s_opts.timeout_ms = Some(180_000);
        let res = vm.exec(&s_opts)?;
        // Never pollute stdout (reserved strictly for JSON-RPC 2.0 MCP frames)
        if !res.stdout.is_empty() {
            let _ = io::stderr().write_all(&res.stdout);
        }
        if !res.stderr.is_empty() {
            let _ = io::stderr().write_all(&res.stderr);
        }
        if res.exit_code != Some(0) {
            vm.shutdown();
            wasmtime::bail!(
                "wrap-mcp --setup command failed with exit={:?}",
                res.exit_code
            );
        }
    }

    let mut opts = ExecOptions::new(&cmd[0], &cmd[1..]);
    opts.user = user;
    opts.cwd = cwd;
    opts.timeout_ms = None;
    for pair in env {
        if let Some((k, v)) = pair.split_once('=') {
            opts.env.insert(k.to_string(), v.to_string());
        }
    }

    let code = vm.run_stdio_pipes(&opts)?;
    vm.shutdown();
    Ok(code)
}

fn cmd_shell(vm_args: CommonVmArgs, user: Option<String>, cwd: Option<String>) -> Result<i32> {
    let cfg = vm_args.to_vm_config()?;
    let vm = Vm::boot(cfg)?;

    if std::io::stdin().is_terminal() {
        let (cols, rows) = terminal_size();
        let _raw = RawModeGuard::enter();
        let code = vm.interactive_pty(cols, rows, user.as_deref(), cwd.as_deref(), None, &[])?;
        vm.shutdown();
        Ok(code)
    } else {
        // Piped/redirected stdin in a headless agent/CI sandbox: bridge a guest
        // `sh -s` over the stdio pipe protocol so stdin EOF terminates the session
        // instead of leaving the PTY REPL blocked waiting for a real terminal.
        let mut opts = ExecOptions::new("sh", ["-s"]);
        opts.user = user;
        opts.cwd = cwd;
        let code = vm.run_stdio_pipes(&opts)?;
        vm.shutdown();
        Ok(code)
    }
}

fn write_json_line(out: &Arc<Mutex<io::Stdout>>, value: &impl Serialize) -> Result<()> {
    let line = serde_json::to_string(value)?;
    let mut guard = out.lock().unwrap();
    writeln!(guard, "{line}")?;
    guard.flush()?;
    Ok(())
}

fn cmd_serve(vm_args: CommonVmArgs) -> Result<i32> {
    let out = Arc::new(Mutex::new(io::stdout()));
    let ready_gate = Arc::new(AtomicBool::new(false));
    let cfg = vm_args.to_vm_config_with_serve_out(Some(out.clone()), Some(ready_gate.clone()))?;
    let mut vm = Arc::new(Vm::boot(cfg)?);
    let vm_gen = Arc::new(AtomicU64::new(0));
    let mut snapshots: HashMap<String, VmSnapshot> = HashMap::new();
    let timeline = if let Some(ref tl_dir) = vm_args.timeline {
        let mut tl_cfg = TimelineConfig::new(tl_dir);
        tl_cfg.max_steps = vm_args.timeline_max_steps;
        tl_cfg.max_bytes = vm_args.timeline_max_mb.saturating_mul(1024 * 1024);
        let mut rec = TimelineRecorder::open(tl_cfg)?;
        if rec.steps().is_empty() {
            let _ = rec.record_step(
                &vm,
                StepMeta {
                    kind: "boot".into(),
                    label: "clean boot".into(),
                    capture_ram: true,
                    ..StepMeta::default()
                },
            );
        }
        Some(Arc::new(Mutex::new(rec)))
    } else {
        None
    };
    let timings = vm.timings();
    let sb = vm.sandbox_status().clone();

    let mut ready = serde_json::json!({
        "ready": true,
        "timings": timings,
        "vmi_calibrated": vm.vmi_offsets().is_some(),
        "sandbox": {
            "enabled": sb.enabled,
            "landlock_abi": sb.landlock_abi,
            "net_blocked": sb.net_blocked,
            "reason": sb.reason,
        },
        "monitor": {
            "audit": vm_args.audit,
            "ask_net": vm_args.ask_net,
            "ask_fs_write": vm_args.ask_fs_write,
            "ask_sensitive": vm_args.ask_sensitive,
            "freeze_on_ask": vm_args.freeze_on_ask,
        }
    });
    if let Some(ref tl) = timeline {
        ready["timeline"] = serde_json::to_value(tl.lock().unwrap().stats())?;
    }
    write_json_line(&out, &ready)?;
    ready_gate.store(true, Ordering::Release);

    let mut workers: Vec<std::thread::JoinHandle<()>> = Vec::new();
    let stdin = io::stdin();
    let mut reader = stdin.lock();
    loop {
        let line = match read_bounded_line(&mut reader, MAX_STDIN_LINE_BYTES)? {
            BoundedLine::Eof => break,
            BoundedLine::TooLong => {
                let resp = ServeResponse {
                    id: None,
                    stdout: None,
                    stderr: None,
                    exit_code: None,
                    signal: None,
                    error: Some(format!(
                        "request line exceeds {} MiB limit",
                        MAX_STDIN_LINE_BYTES / (1024 * 1024)
                    )),
                    checkpoint_step: None,
                    ram_bytes: None,
                };
                write_json_line(&out, &resp)?;
                continue;
            }
            BoundedLine::Line(l) => l,
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        workers.retain(|h| !h.is_finished());

        let req: ServeRequest = match serde_json::from_str(trimmed) {
            Ok(r) => r,
            Err(e) => {
                let resp = ServeResponse {
                    id: None,
                    stdout: None,
                    stderr: None,
                    exit_code: None,
                    signal: None,
                    error: Some(format!("invalid JSON: {e}")),
                    checkpoint_step: None,
                    ram_bytes: None,
                };
                write_json_line(&out, &resp)?;
                continue;
            }
        };
        if req.shutdown {
            break;
        }
        if req.pause {
            let changed = vm.pause();
            let resp = serde_json::json!({
                "id": req.id,
                "ok": true,
                "paused": vm.is_paused(),
                "changed": changed,
            });
            write_json_line(&out, &resp)?;
            continue;
        }
        if req.resume {
            let paused_ms = vm.resume();
            let resp = serde_json::json!({
                "id": req.id,
                "ok": true,
                "paused": vm.is_paused(),
                "paused_ms": paused_ms,
            });
            write_json_line(&out, &resp)?;
            continue;
        }
        if req.pending {
            let pending = vm.pending_approvals();
            let resp = serde_json::json!({
                "id": req.id,
                "ok": true,
                "pending": pending,
            });
            write_json_line(&out, &resp)?;
            continue;
        }
        if req.procs {
            let procs = vm.active_processes();
            let resp = serde_json::json!({
                "id": req.id,
                "ok": true,
                "paused": vm.is_paused(),
                "vmi_calibrated": vm.vmi_offsets().is_some(),
                "procs": procs,
            });
            write_json_line(&out, &resp)?;
            continue;
        }
        if let Some(guest_path) = req.diff {
            let resp = if guest_path == "*" || guest_path.is_empty() {
                let diffs = vm.diff_all_workspaces();
                let text_diffs = vm.workspace_text_hunks(&diffs);
                serde_json::json!({
                    "id": req.id,
                    "ok": true,
                    "diffs": diffs,
                    "text_diffs": text_diffs,
                })
            } else {
                match vm.workspace_diff(&guest_path) {
                    Ok(diff) => {
                        let text_diffs = vm.workspace_text_hunks(std::slice::from_ref(&diff));
                        serde_json::json!({
                            "id": req.id,
                            "ok": true,
                            "diff": diff,
                            "text_diffs": text_diffs,
                        })
                    }
                    Err(e) => serde_json::json!({
                        "id": req.id,
                        "ok": false,
                        "error": format!("{e:#}"),
                    }),
                }
            };
            write_json_line(&out, &resp)?;
            continue;
        }
        if let Some(guest_path) = req.discard {
            let resp = match vm.discard_workspace(&guest_path) {
                Ok(()) => serde_json::json!({
                    "id": req.id,
                    "ok": true,
                    "guest_path": guest_path,
                }),
                Err(e) => serde_json::json!({
                    "id": req.id,
                    "ok": false,
                    "error": format!("{e:#}"),
                }),
            };
            write_json_line(&out, &resp)?;
            continue;
        }
        if let Some(guest_path) = req.commit {
            let resp = match vm.commit_workspace(&guest_path) {
                Ok(diff) => serde_json::json!({
                    "id": req.id,
                    "ok": true,
                    "diff": diff,
                }),
                Err(e) => serde_json::json!({
                    "id": req.id,
                    "ok": false,
                    "error": format!("{e:#}"),
                }),
            };
            write_json_line(&out, &resp)?;
            continue;
        }
        if let Some(name) = req.snapshot {
            let resp = if !snapshots.contains_key(&name) && snapshots.len() >= MAX_SERVE_SNAPSHOTS {
                serde_json::json!({
                    "id": req.id,
                    "ok": false,
                    "error": format!("snapshot limit reached (max {MAX_SERVE_SNAPSHOTS})"),
                })
            } else {
                match vm.snapshot() {
                    Ok(snap) => {
                        let dirty_bytes = snap.disk.as_ref().map(|d| d.dirty_bytes()).unwrap_or(0);
                        let workspaces = snap.workspaces.len();
                        snapshots.insert(name.clone(), snap);
                        serde_json::json!({
                            "id": req.id,
                            "ok": true,
                            "snapshot": name,
                            "dirty_disk_bytes": dirty_bytes,
                            "cow_workspaces": workspaces,
                        })
                    }
                    Err(e) => serde_json::json!({
                        "id": req.id,
                        "ok": false,
                        "error": format!("{e:#}"),
                    }),
                }
            };
            write_json_line(&out, &resp)?;
            continue;
        }
        if let Some(name) = req.restore {
            let resp = match snapshots.get(&name).cloned() {
                Some(snap) => match vm_args
                    .to_vm_config_with_serve_out(Some(out.clone()), Some(ready_gate.clone()))
                {
                    Ok(mon_base) => match snap.boot_branch(None, Some(mon_base.monitor)) {
                        Ok(branch_vm) => {
                            let timings = branch_vm.timings();
                            let vmi_calibrated = branch_vm.vmi_offsets().is_some();
                            vm_gen.fetch_add(1, Ordering::AcqRel);
                            let old_vm = std::mem::replace(&mut vm, Arc::new(branch_vm));
                            if old_vm.is_paused() || !old_vm.pending_approvals().is_empty() {
                                old_vm.monitor().shutdown();
                            }
                            old_vm.shutdown();
                            serde_json::json!({
                                "id": req.id,
                                "ok": true,
                                "restored": name,
                                "vmi_calibrated": vmi_calibrated,
                                "timings": timings,
                            })
                        }
                        Err(e) => serde_json::json!({
                            "id": req.id,
                            "ok": false,
                            "error": format!("branch boot failed: {e:#}"),
                        }),
                    },
                    Err(e) => serde_json::json!({
                        "id": req.id,
                        "ok": false,
                        "error": format!("{e:#}"),
                    }),
                },
                None => serde_json::json!({
                    "id": req.id,
                    "ok": false,
                    "error": format!("unknown snapshot {name:?}"),
                }),
            };
            write_json_line(&out, &resp)?;
            continue;
        }
        if req.timeline {
            let resp = match &timeline {
                Some(tl) => {
                    let rec = tl.lock().unwrap();
                    serde_json::json!({
                        "id": req.id,
                        "ok": true,
                        "steps": rec.steps(),
                        "stats": rec.stats(),
                    })
                }
                None => serde_json::json!({
                    "id": req.id,
                    "ok": false,
                    "error": "timeline recording is not enabled (start serve with --timeline DIR)",
                }),
            };
            write_json_line(&out, &resp)?;
            continue;
        }
        if req.timeline_prune {
            let keep = req.timeline_keep.unwrap_or(0);
            let resp = match &timeline {
                Some(tl) => {
                    let mut rec = tl.lock().unwrap();
                    match rec.prune_all_blobs(keep) {
                        Ok((pruned, freed_bytes)) => serde_json::json!({
                            "id": req.id,
                            "ok": true,
                            "pruned": pruned,
                            "freed_bytes": freed_bytes,
                            "stats": rec.stats(),
                        }),
                        Err(e) => serde_json::json!({
                            "id": req.id,
                            "ok": false,
                            "error": format!("{e:#}"),
                        }),
                    }
                }
                None => serde_json::json!({
                    "id": req.id,
                    "ok": false,
                    "error": "timeline recording is not enabled",
                }),
            };
            write_json_line(&out, &resp)?;
            continue;
        }
        if let Some([step_a, step_b]) = req.diff_ram {
            let resp = match &timeline {
                Some(tl) => {
                    let paths = {
                        let rec = tl.lock().unwrap();
                        rec.ram_snapshot_path(step_a)
                            .and_then(|pa| rec.ram_snapshot_path(step_b).map(|pb| (pa, pb)))
                    };
                    match paths {
                        Ok((path_a, path_b)) => {
                            match nonkernel_rs::diff_ram_files(&path_a, &path_b) {
                                Ok(report) => serde_json::json!({
                                    "id": req.id,
                                    "ok": true,
                                    "step_a": step_a,
                                    "step_b": step_b,
                                    "report": report,
                                }),
                                Err(e) => serde_json::json!({
                                    "id": req.id,
                                    "ok": false,
                                    "error": format!("{e:#}"),
                                }),
                            }
                        }
                        Err(e) => serde_json::json!({
                            "id": req.id,
                            "ok": false,
                            "error": format!("{e:#}"),
                        }),
                    }
                }
                None => serde_json::json!({
                    "id": req.id,
                    "ok": false,
                    "error": "timeline recording is not enabled (start serve with --timeline DIR)",
                }),
            };
            write_json_line(&out, &resp)?;
            continue;
        }
        if let Some(label) = req.checkpoint {
            let resp = match &timeline {
                Some(tl) => {
                    let mut rec = tl.lock().unwrap();
                    let lbl = if label.trim().is_empty() {
                        "manual checkpoint".to_string()
                    } else {
                        label
                    };
                    match rec.record_step(
                        &vm,
                        StepMeta {
                            kind: "manual".into(),
                            label: lbl,
                            capture_ram: true,
                            ..StepMeta::default()
                        },
                    ) {
                        Ok(step) => serde_json::json!({
                            "id": req.id,
                            "ok": true,
                            "step": step,
                            "stats": rec.stats(),
                        }),
                        Err(e) => serde_json::json!({
                            "id": req.id,
                            "ok": false,
                            "error": format!("{e:#}"),
                        }),
                    }
                }
                None => serde_json::json!({
                    "id": req.id,
                    "ok": false,
                    "error": "timeline recording is not enabled (start serve with --timeline DIR)",
                }),
            };
            write_json_line(&out, &resp)?;
            continue;
        }
        if let Some(target_step) = req.rewind {
            workers.retain(|h| !h.is_finished());
            let resp = if !workers.is_empty() {
                serde_json::json!({
                    "id": req.id,
                    "ok": false,
                    "error": "cannot rewind while commands are running",
                })
            } else if let Some(ref tl) = timeline {
                let path_res = tl.lock().unwrap().ram_snapshot_path(target_step);
                match path_res {
                    Ok(path) => match vm_args
                        .to_vm_config_with_serve_out(Some(out.clone()), Some(ready_gate.clone()))
                    {
                        Ok(fresh_cfg) => {
                            let t_restore = Instant::now();
                            match RamSnapshot::load_with_config(&path, &fresh_cfg) {
                                Ok(snap) => {
                                    let mut restore_opts = RestoreOptions::new()
                                        .net(fresh_cfg.net.clone())
                                        .monitor(fresh_cfg.monitor.clone())
                                        .mounts(fresh_cfg.mounts.clone())
                                        .offline(fresh_cfg.offline);
                                    if let Some(t) = fresh_cfg.vm_timeout {
                                        restore_opts = restore_opts.vm_timeout(t);
                                    }
                                    let branch_res = snap.restore_with_options(restore_opts);
                                    drop(snap); // Immediately free loaded snapshot buffers.
                                    match branch_res {
                                        Ok(branch_vm) => {
                                            let restore_ms = t_restore.elapsed().as_millis() as u64;
                                            let vmi_calibrated = branch_vm.vmi_offsets().is_some();
                                            vm_gen.fetch_add(1, Ordering::AcqRel);
                                            let old_vm =
                                                std::mem::replace(&mut vm, Arc::new(branch_vm));
                                            if old_vm.is_paused()
                                                || !old_vm.pending_approvals().is_empty()
                                            {
                                                old_vm.monitor().shutdown();
                                            }
                                            old_vm.shutdown();
                                            let mut rec = tl.lock().unwrap();
                                            let new_step = rec
                                                .record_rewind(target_step, restore_ms)
                                                .ok()
                                                .map(|s| s.step);
                                            serde_json::json!({
                                                "id": req.id,
                                                "ok": true,
                                                "restored_step": target_step,
                                                "new_step": new_step,
                                                "restore_ms": restore_ms,
                                                "vmi_calibrated": vmi_calibrated,
                                                "stats": rec.stats(),
                                            })
                                        }
                                        Err(e) => serde_json::json!({
                                            "id": req.id,
                                            "ok": false,
                                            "error": format!("rewind restore failed: {e:#}"),
                                        }),
                                    }
                                }
                                Err(e) => serde_json::json!({
                                    "id": req.id,
                                    "ok": false,
                                    "error": format!("load RAM snapshot failed: {e:#}"),
                                }),
                            }
                        }
                        Err(e) => serde_json::json!({
                            "id": req.id,
                            "ok": false,
                            "error": format!("{e:#}"),
                        }),
                    },
                    Err(e) => serde_json::json!({
                        "id": req.id,
                        "ok": false,
                        "error": format!("{e:#}"),
                    }),
                }
            } else {
                serde_json::json!({
                    "id": req.id,
                    "ok": false,
                    "error": "timeline recording is not enabled (start serve with --timeline DIR)",
                })
            };
            write_json_line(&out, &resp)?;
            continue;
        }
        if let Some(approval_id) = req.approve {
            let Some(decision) = req.decision else {
                let resp = serde_json::json!({
                    "id": req.id,
                    "ok": false,
                    "error": "missing 'decision' (allow_once|allow_always|deny_once|deny_always)",
                });
                write_json_line(&out, &resp)?;
                continue;
            };
            let ok = vm.resolve_approval(approval_id, decision);
            let resp = serde_json::json!({
                "id": req.id,
                "ok": ok,
                "approval_id": approval_id,
                "decision": decision,
                "error": if ok { None } else { Some(format!("no pending approval #{approval_id}")) },
            });
            write_json_line(&out, &resp)?;
            continue;
        }

        let cmd_desc = req.cmd.clone().or_else(|| {
            req.program
                .as_ref()
                .map(|p| format!("{p} {}", req.args.join(" ")).trim().to_string())
        });
        let mut opts = if let Some(prog) = req.program {
            ExecOptions::new(prog, req.args)
        } else if let Some(cmd) = req.cmd {
            ExecOptions::shell(cmd)
        } else {
            let resp = ServeResponse {
                id: req.id,
                stdout: None,
                stderr: None,
                exit_code: None,
                signal: None,
                error: Some(
                    "request must include 'cmd', 'program', 'procs', 'diff', 'discard', 'commit', 'snapshot', 'restore', 'checkpoint', 'rewind', 'timeline', 'timeline_prune', 'diff_ram', 'approve', 'pause', 'resume', 'pending', or 'shutdown'"
                        .into(),
                ),
                checkpoint_step: None,
                ram_bytes: None,
            };
            write_json_line(&out, &resp)?;
            continue;
        };
        opts.cwd = req.cwd;
        opts.user = req.user;
        opts.env = req.env;
        opts.stdin = req.input.map(|s| s.into_bytes());
        opts.timeout_ms = req.timeout_ms.or(Some(30_000));
        if let Some(limit) = req.max_output_bytes {
            match validate_output_limit(limit) {
                Ok(limit) => opts.max_buffer_bytes = Some(limit),
                Err(error) => {
                    write_json_line(&out, &serve_error(req.id.clone(), format!("{error:#}")))?;
                    continue;
                }
            }
        }

        workers.retain(|h| !h.is_finished());
        if workers.len() >= MAX_SERVE_WORKERS {
            let resp = ServeResponse {
                id: req.id,
                stdout: None,
                stderr: None,
                exit_code: None,
                signal: None,
                error: Some(format!(
                    "too many concurrent exec requests (limit {MAX_SERVE_WORKERS})"
                )),
                checkpoint_step: None,
                ram_bytes: None,
            };
            write_json_line(&out, &resp)?;
            continue;
        }

        let vm_w = vm.clone();
        let out_w = out.clone();
        let tl_w = timeline.clone();
        let gen_w = vm_gen.clone();
        let my_gen = vm_gen.load(Ordering::Acquire);
        let req_id = req.id;
        let handle = std::thread::Builder::new()
            .name("serve-exec".into())
            .spawn(move || {
                let t0 = Instant::now();
                let resp = match vm_w.exec(&opts) {
                    Ok(r) => {
                        let duration_ms = t0.elapsed().as_millis() as u64;
                        let stdout = r.stdout_lossy();
                        let stderr = r.stderr_lossy();
                        let mut checkpoint_step = None;
                        let mut ram_bytes = None;
                        if let Some(ref tl) = tl_w
                            && gen_w.load(Ordering::Acquire) == my_gen
                        {
                            let mut rec = tl.lock().unwrap();
                            let label = cmd_desc.as_deref().unwrap_or("exec").to_string();
                            let meta = StepMeta {
                                kind: "exec".into(),
                                label,
                                cmd: cmd_desc.clone(),
                                exit_code: r.exit_code,
                                signal: r.signal,
                                duration_ms,
                                stdout: stdout.clone(),
                                stderr: stderr.clone(),
                                capture_ram: true,
                            };
                            match rec.record_step(&vm_w, meta.clone()) {
                                Ok(st) => {
                                    checkpoint_step = Some(st.step);
                                    ram_bytes = Some(st.ram_bytes);
                                }
                                Err(_) => {
                                    let mut fallback = meta;
                                    fallback.capture_ram = false;
                                    if let Ok(st) = rec.record_step(&vm_w, fallback) {
                                        checkpoint_step = Some(st.step);
                                        ram_bytes = Some(0);
                                    }
                                }
                            }
                        }
                        ServeResponse {
                            id: req_id,
                            stdout: Some(stdout),
                            stderr: Some(stderr),
                            exit_code: r.exit_code,
                            signal: r.signal,
                            error: None,
                            checkpoint_step,
                            ram_bytes,
                        }
                    }
                    Err(e) => ServeResponse {
                        id: req_id,
                        stdout: None,
                        stderr: None,
                        exit_code: None,
                        signal: None,
                        error: Some(format!("{e:#}")),
                        checkpoint_step: None,
                        ram_bytes: None,
                    },
                };
                let _ = write_json_line(&out_w, &resp);
            })?;
        workers.push(handle);
    }

    if vm.is_paused() || !vm.pending_approvals().is_empty() {
        vm.monitor().shutdown();
    }
    for h in workers {
        let _ = h.join();
    }
    vm.shutdown();
    Ok(0)
}

fn cmd_bench(vm_args: CommonVmArgs, json: bool) -> Result<i32> {
    // 1. JIT ON benchmark
    let mut cfg_jit = vm_args.to_vm_config()?;
    cfg_jit.jit = true;
    let vm_jit = Vm::boot(cfg_jit)?;
    let timings_jit = vm_jit.timings();

    let mut exec_latencies_ms = Vec::new();
    for _ in 0..5 {
        let t = Instant::now();
        let r = vm_jit.exec(&ExecOptions::new("true", Vec::<String>::new()))?;
        if r.exit_code != Some(0) {
            bail!("exec('true') failed");
        }
        exec_latencies_ms.push(t.elapsed().as_secs_f64() * 1000.0);
    }
    let avg_exec_ms = exec_latencies_ms.iter().sum::<f64>() / exec_latencies_ms.len() as f64;

    let t_cpu_jit = Instant::now();
    let r_cpu_jit = vm_jit.exec(&ExecOptions::shell("seq 50000 | sort -r | head -n 1"))?;
    let cpu_jit_ms = t_cpu_jit.elapsed().as_millis() as u64;
    if r_cpu_jit.exit_code != Some(0) || r_cpu_jit.stdout_lossy().trim() != "9999" {
        bail!("JIT benchmark command returned unexpected output");
    }
    let jit_stats = vm_jit.jit_stats();
    let peak_rss = peak_rss_mib();
    vm_jit.shutdown();

    // 2. JIT OFF (interpreter-only) benchmark for apples-to-apples comparison
    let mut cfg_nojit = vm_args.to_vm_config()?;
    cfg_nojit.jit = false;
    cfg_nojit.rebuild_cache = false;
    let vm_nojit = Vm::boot(cfg_nojit)?;
    let t_cpu_nojit = Instant::now();
    let r_cpu_nojit = vm_nojit.exec(&ExecOptions::shell("seq 50000 | sort -r | head -n 1"))?;
    let cpu_nojit_ms = t_cpu_nojit.elapsed().as_millis() as u64;
    if r_cpu_nojit.exit_code != Some(0) {
        bail!("interpreter benchmark failed");
    }
    vm_nojit.shutdown();

    // 3. Native host baseline (when not Landlock-sandboxed)
    let native_ms = if !vm_args.sandbox && !vm_args.require_sandbox {
        let t_nat = Instant::now();
        let ok = std::process::Command::new("sh")
            .args(["-c", "seq 50000 | sort -r | head -n 1 >/dev/null"])
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if ok {
            Some(t_nat.elapsed().as_millis() as u64)
        } else {
            None
        }
    } else {
        None
    };

    if json {
        let report = serde_json::json!({
            "timings": timings_jit,
            "exec_true_avg_ms": avg_exec_ms,
            "cpu_sort_50k_jit_ms": cpu_jit_ms,
            "cpu_sort_50k_interpreter_ms": cpu_nojit_ms,
            "cpu_sort_50k_native_ms": native_ms,
            "jit_speedup": (cpu_nojit_ms as f64) / (cpu_jit_ms.max(1) as f64),
            "jit_stats": jit_stats,
            "peak_rss_mib": peak_rss,
        });
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!(
            "=== nonkernel-rs Benchmark (Alpine / Linux 7.3.4+ aarch64, {} MiB) ===",
            vm_args.mem
        );
        println!(
            "Module load ({}):  {} ms",
            if timings_jit.from_cwasm_cache {
                "reused compiled kernel"
            } else {
                "Cranelift AOT"
            },
            timings_jit.module_load_ms
        );
        println!(
            "Boot -> first exec('true'):   {} ms (total {} ms)",
            timings_jit.ready_ms, timings_jit.total_boot_ms
        );
        println!("exec('true') avg latency:     {avg_exec_ms:.2} ms (5 runs)");
        println!(
            "seq 50000 | sort -r (JIT ON): {} ms ({} blocks, {:.1} ms compile, {} KiB wasm)",
            cpu_jit_ms,
            jit_stats.compiled,
            jit_stats.compile_ms,
            jit_stats.bytes / 1024
        );
        println!("seq 50000 | sort -r (JIT OFF): {} ms", cpu_nojit_ms);
        println!(
            "Cranelift JIT speedup:        {:.2}x",
            (cpu_nojit_ms as f64) / (cpu_jit_ms.max(1) as f64)
        );
        if let Some(n) = native_ms {
            println!("Native host baseline:         {n} ms");
        }
        println!("Peak host RSS (VmHWM):        {peak_rss:.1} MiB");
    }
    Ok(0)
}

#[derive(Deserialize)]
struct LabJsonCmd {
    op: String,
    #[serde(default)]
    node: Option<String>,
    #[serde(default)]
    cmd: Option<String>,
    #[serde(default)]
    pct: Option<u8>,
    #[serde(default)]
    ms: Option<u64>,
    #[serde(default)]
    user: Option<String>,
    #[serde(default)]
    timeout_ms: Option<u64>,
}

fn cmd_lab(
    vm_args: CommonVmArgs,
    nodes_count: usize,
    node_names: Vec<String>,
    pcap_path: Option<PathBuf>,
    run_steps: Vec<String>,
    json_mode: bool,
) -> Result<i32> {
    let names: Vec<String> = if !node_names.is_empty() {
        node_names
    } else {
        let n = nodes_count.clamp(1, 32);
        (1..=n).map(|i| format!("node{i}")).collect()
    };
    if names.len() > 32 {
        bail!(
            "lab supports at most 32 nodes per switch (requested {})",
            names.len()
        );
    }

    // Deduplicate & validate node names
    let mut seen = std::collections::HashSet::new();
    for name in &names {
        if name.trim().is_empty()
            || !name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        {
            bail!("invalid lab node name {name:?} (allowed: a-z, A-Z, 0-9, -, _)");
        }
        if !seen.insert(name.clone()) {
            bail!("duplicate lab node name {name:?}");
        }
    }

    let switch = VirtualSwitch::new("switch0");
    if let Some(p) = &pcap_path {
        if let Some(parent) = p.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        let file = std::fs::File::create(p)?;
        switch.attach_pcap(file)?;
    }

    // Compile once so the parallel node boots can use the process-local cache.
    let base_cfg = vm_args.to_vm_config()?;
    Vm::preload(&base_cfg)?;

    // Build shared /etc/hosts block for all lab nodes
    let mut identities: Vec<(String, [u8; 6], [u8; 4])> = Vec::with_capacity(names.len());
    let mut hosts_entries = String::from("127.0.0.1 localhost\n10.0.2.2 gateway\n");
    for (idx, name) in names.iter().enumerate() {
        let (mac, ip) = VirtualSwitch::allocate_identity(idx);
        identities.push((name.clone(), mac, ip));
        hosts_entries.push_str(&format!(
            "{}.{}.{}.{} {}\n",
            ip[0], ip[1], ip[2], ip[3], name
        ));
    }

    // Boot all VMs in parallel on switch0
    let t_lab = Instant::now();
    let mut handles = Vec::with_capacity(identities.len());
    for (name, mac, ip) in &identities {
        let mut cfg = base_cfg.clone();
        cfg.rebuild_cache = false;
        cfg.offline = true; // artifacts already resolved above
        cfg.switch = Some(SwitchAttachment {
            switch: switch.clone(),
            node_name: name.clone(),
            mac: *mac,
            ip: *ip,
        });
        let node_name = name.clone();
        let node_ip = *ip;
        let hosts = hosts_entries.clone();
        let has_uplink = cfg.net.enabled;
        handles.push(std::thread::spawn(move || -> Result<(String, Vm)> {
            let vm = Vm::boot(cfg)?;
            let ip_str = format!(
                "{}.{}.{}.{}",
                node_ip[0], node_ip[1], node_ip[2], node_ip[3]
            );
            let route_cmd = if has_uplink {
                "ip route replace default via 10.0.2.2 dev eth0 2>/dev/null || true; printf 'nameserver 10.0.2.3\\n' > /etc/resolv.conf"
            } else {
                "true"
            };
            let setup_script = format!(
                "hostname {node_name} 2>/dev/null || true; \
                 ip link set lo up 2>/dev/null || true; \
                 ip link set eth0 up 2>/dev/null || true; \
                 ip addr flush dev eth0 2>/dev/null || true; \
                 ip addr add {ip_str}/24 dev eth0 2>/dev/null || true; \
                 {route_cmd}; \
                 cat > /etc/hosts"
            );
            let mut opts = ExecOptions::shell(setup_script);
            opts.user = Some("root".to_string());
            opts.stdin = Some(hosts.into_bytes());
            opts.timeout_ms = Some(10_000);
            let _ = vm.exec(&opts)?;
            Ok((node_name, vm))
        }));
    }

    let mut vms: BTreeMap<String, Vm> = BTreeMap::new();
    for h in handles {
        let (name, vm) = h
            .join()
            .map_err(|_| wasmtime::format_err!("lab boot thread panicked"))??;
        vms.insert(name, vm);
    }
    let boot_ms = t_lab.elapsed().as_millis() as u64;

    if json_mode {
        println!(
            "{}",
            serde_json::to_string(&serde_json::json!({
                "event": "lab_ready",
                "switch": switch.name(),
                "boot_ms": boot_ms,
                "pcap": pcap_path.as_ref().map(|p| p.display().to_string()),
                "ports": switch.port_stats(),
            }))?
        );
    } else {
        eprintln!(
            "[nonkernel-rs lab] switch0 ready ({} nodes booted in {} ms{})",
            vms.len(),
            boot_ms,
            pcap_path
                .as_ref()
                .map(|p| format!(", pcap={}", p.display()))
                .unwrap_or_default()
        );
        for st in switch.port_stats() {
            eprintln!(
                "  port {}: {:<12} {:<12} mac={} link={} uplink={}",
                st.port_id,
                st.node,
                st.ip,
                st.mac,
                if st.link_up { "up" } else { "cut" },
                if st.has_uplink { "nat" } else { "airgap" }
            );
        }
    }

    let mut final_exit = 0i32;

    if !run_steps.is_empty() {
        for step in &run_steps {
            let code = execute_lab_step(&vms, &switch, step, json_mode)?;
            if code != 0 {
                final_exit = code;
            }
        }
    } else {
        if !json_mode {
            eprintln!(
                "[nonkernel-rs lab] commands: exec <node> <cmd> | cut <node> | reconnect <node> | drop <node> <pct> | delay <node> <ms> | stats | macs | quit (or JSON lines)"
            );
        }
        let stdin = io::stdin();
        let mut reader = stdin.lock();
        loop {
            let line = match read_bounded_line(&mut reader, MAX_STDIN_LINE_BYTES)? {
                BoundedLine::Eof => break,
                BoundedLine::TooLong => {
                    if json_mode {
                        println!(
                            "{}",
                            serde_json::to_string(&serde_json::json!({
                                "error": format!("input line exceeds {} MiB limit", MAX_STDIN_LINE_BYTES / (1024 * 1024))
                            }))?
                        );
                    } else {
                        eprintln!("input line exceeds limit");
                    }
                    continue;
                }
                BoundedLine::Line(l) => l,
            };
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            if trimmed == "quit" || trimmed == "exit" {
                break;
            }
            if trimmed.starts_with('{') {
                let req: LabJsonCmd = match serde_json::from_str(trimmed) {
                    Ok(r) => r,
                    Err(e) => {
                        println!(
                            "{}",
                            serde_json::to_string(&serde_json::json!({"error": e.to_string()}))?
                        );
                        continue;
                    }
                };
                if req.op == "quit" || req.op == "shutdown" {
                    println!(
                        "{}",
                        serde_json::to_string(&serde_json::json!({"ok": true, "op": "shutdown"}))?
                    );
                    break;
                }
                handle_lab_json_cmd(&vms, &switch, req)?;
            } else {
                let _ = execute_lab_repl_line(&vms, &switch, trimmed, json_mode)?;
            }
        }
    }

    switch.flush_pcap();
    for (_, vm) in vms {
        vm.shutdown();
    }
    Ok(final_exit)
}

fn execute_lab_step(
    vms: &BTreeMap<String, Vm>,
    switch: &Arc<VirtualSwitch>,
    step: &str,
    json_mode: bool,
) -> Result<i32> {
    if step == "stats" || step == "topology" {
        print_lab_stats(switch, json_mode)?;
        return Ok(0);
    }
    if step == "macs" {
        print_lab_macs(switch, json_mode)?;
        return Ok(0);
    }
    if let Some(node) = step.strip_prefix("cut:") {
        let ok = switch.cut_link(node.trim());
        print_lab_action("cut", node.trim(), ok, json_mode)?;
        return Ok(if ok { 0 } else { 1 });
    }
    if let Some(node) = step.strip_prefix("reconnect:") {
        let ok = switch.reconnect_link(node.trim());
        print_lab_action("reconnect", node.trim(), ok, json_mode)?;
        return Ok(if ok { 0 } else { 1 });
    }
    if let Some(rest) = step.strip_prefix("drop:")
        && let Some((node, pct_s)) = rest.split_once(':')
    {
        let pct: u8 = pct_s.trim().parse().unwrap_or(0);
        let ok = switch.set_drop_rate(node.trim(), pct);
        print_lab_action("drop", node.trim(), ok, json_mode)?;
        return Ok(if ok { 0 } else { 1 });
    }
    if let Some(rest) = step.strip_prefix("delay:")
        && let Some((node, ms_s)) = rest.split_once(':')
    {
        let ms: u64 = ms_s.trim().parse().unwrap_or(0);
        let ok = switch.set_delay_ms(node.trim(), ms);
        print_lab_action("delay", node.trim(), ok, json_mode)?;
        return Ok(if ok { 0 } else { 1 });
    }
    let Some((node, cmd)) = step.split_once(':') else {
        bail!(
            "invalid --run step {step:?} (expected `node:cmd`, `cut:node`, `reconnect:node`, `drop:node:pct`, `delay:node:ms`, `stats`, or `macs`)"
        );
    };
    run_lab_exec(vms, node.trim(), cmd.trim(), None, None, json_mode)
}

fn execute_lab_repl_line(
    vms: &BTreeMap<String, Vm>,
    switch: &Arc<VirtualSwitch>,
    line: &str,
    json_mode: bool,
) -> Result<i32> {
    let mut parts = line.splitn(3, char::is_whitespace);
    let op = parts.next().unwrap_or("");
    let arg1 = parts.next().unwrap_or("").trim();
    let arg2 = parts.next().unwrap_or("").trim();
    match op {
        "exec" => {
            if arg1.is_empty() || arg2.is_empty() {
                eprintln!("usage: exec <node> <shell command>");
                return Ok(1);
            }
            run_lab_exec(vms, arg1, arg2, None, None, json_mode)
        }
        "cut" => {
            let ok = switch.cut_link(arg1);
            print_lab_action("cut", arg1, ok, json_mode)?;
            Ok(if ok { 0 } else { 1 })
        }
        "reconnect" => {
            let ok = switch.reconnect_link(arg1);
            print_lab_action("reconnect", arg1, ok, json_mode)?;
            Ok(if ok { 0 } else { 1 })
        }
        "drop" => {
            let pct: u8 = arg2.parse().unwrap_or(0);
            let ok = switch.set_drop_rate(arg1, pct);
            print_lab_action("drop", arg1, ok, json_mode)?;
            Ok(if ok { 0 } else { 1 })
        }
        "delay" => {
            let ms: u64 = arg2.parse().unwrap_or(0);
            let ok = switch.set_delay_ms(arg1, ms);
            print_lab_action("delay", arg1, ok, json_mode)?;
            Ok(if ok { 0 } else { 1 })
        }
        "stats" | "topology" | "ls" => {
            print_lab_stats(switch, json_mode)?;
            Ok(0)
        }
        "macs" => {
            print_lab_macs(switch, json_mode)?;
            Ok(0)
        }
        _ => {
            eprintln!(
                "unknown lab command {op:?} (try: exec, cut, reconnect, drop, delay, stats, macs, quit)"
            );
            Ok(1)
        }
    }
}

fn handle_lab_json_cmd(
    vms: &BTreeMap<String, Vm>,
    switch: &Arc<VirtualSwitch>,
    req: LabJsonCmd,
) -> Result<()> {
    match req.op.as_str() {
        "exec" => {
            let node = req.node.as_deref().unwrap_or("");
            let cmd = req.cmd.as_deref().unwrap_or("");
            let _ = run_lab_exec(vms, node, cmd, req.user, req.timeout_ms, true)?;
        }
        "cut" => {
            let node = req.node.as_deref().unwrap_or("");
            let ok = switch.cut_link(node);
            print_lab_action("cut", node, ok, true)?;
        }
        "reconnect" => {
            let node = req.node.as_deref().unwrap_or("");
            let ok = switch.reconnect_link(node);
            print_lab_action("reconnect", node, ok, true)?;
        }
        "drop" => {
            let node = req.node.as_deref().unwrap_or("");
            let ok = switch.set_drop_rate(node, req.pct.unwrap_or(0));
            print_lab_action("drop", node, ok, true)?;
        }
        "delay" => {
            let node = req.node.as_deref().unwrap_or("");
            let ok = switch.set_delay_ms(node, req.ms.unwrap_or(0));
            print_lab_action("delay", node, ok, true)?;
        }
        "stats" | "topology" => print_lab_stats(switch, true)?,
        "macs" => print_lab_macs(switch, true)?,
        other => {
            println!(
                "{}",
                serde_json::to_string(
                    &serde_json::json!({"error": format!("unknown op {other:?}")})
                )?
            );
        }
    }
    Ok(())
}

fn run_lab_exec(
    vms: &BTreeMap<String, Vm>,
    node: &str,
    cmd: &str,
    user: Option<String>,
    timeout_ms: Option<u64>,
    json_mode: bool,
) -> Result<i32> {
    let Some(vm) = vms.get(node) else {
        if json_mode {
            println!(
                "{}",
                serde_json::to_string(
                    &serde_json::json!({"error": format!("unknown node {node:?}")})
                )?
            );
        } else {
            eprintln!("unknown node {node:?}");
        }
        return Ok(1);
    };
    let mut opts = ExecOptions::shell(cmd);
    opts.user = user.or_else(|| Some("root".to_string()));
    opts.timeout_ms = timeout_ms.or(Some(30_000));
    let res = vm.exec(&opts)?;
    let stdout = String::from_utf8_lossy(&res.stdout).to_string();
    let stderr = String::from_utf8_lossy(&res.stderr).to_string();
    if json_mode {
        println!(
            "{}",
            serde_json::to_string(&serde_json::json!({
                "op": "exec",
                "node": node,
                "exit_code": res.exit_code,
                "stdout": stdout,
                "stderr": stderr,
            }))?
        );
    } else {
        if !stdout.is_empty() {
            print!("[{node}] {stdout}");
            if !stdout.ends_with('\n') {
                println!();
            }
        }
        if !stderr.is_empty() {
            eprint!("[{node} stderr] {stderr}");
            if !stderr.ends_with('\n') {
                eprintln!();
            }
        }
    }
    Ok(res.exit_code.unwrap_or(1))
}

fn print_lab_action(op: &str, node: &str, ok: bool, json_mode: bool) -> Result<()> {
    if json_mode {
        println!(
            "{}",
            serde_json::to_string(&serde_json::json!({"op": op, "node": node, "ok": ok}))?
        );
    } else if ok {
        println!("[switch0] {op} {node}: ok");
    } else {
        eprintln!("[switch0] {op} {node}: unknown node");
    }
    Ok(())
}

fn print_lab_stats(switch: &Arc<VirtualSwitch>, json_mode: bool) -> Result<()> {
    let stats = switch.port_stats();
    if json_mode {
        println!(
            "{}",
            serde_json::to_string(&serde_json::json!({
                "op": "stats",
                "switch": switch.name(),
                "total_frames": switch.total_frames(),
                "ports": stats,
            }))?
        );
    } else {
        println!(
            "=== {} ({} frames switched) ===",
            switch.name(),
            switch.total_frames()
        );
        for s in stats {
            println!(
                "  port {}: {:<10} {:<11} mac={} link={} drop={}% delay={}ms tx={} rx={} dropped={}",
                s.port_id,
                s.node,
                s.ip,
                s.mac,
                if s.link_up { "up" } else { "cut" },
                s.drop_pct,
                s.delay_ms,
                s.tx_frames,
                s.rx_frames,
                s.dropped_frames
            );
        }
    }
    Ok(())
}

fn print_lab_macs(switch: &Arc<VirtualSwitch>, json_mode: bool) -> Result<()> {
    let macs = switch.mac_table();
    if json_mode {
        println!(
            "{}",
            serde_json::to_string(&serde_json::json!({
                "op": "macs",
                "switch": switch.name(),
                "entries": macs,
            }))?
        );
    } else {
        println!(
            "=== {} MAC table ({} entries) ===",
            switch.name(),
            macs.len()
        );
        for m in macs {
            println!("  {} -> port {} ({})", m.mac, m.port_id, m.node);
        }
    }
    Ok(())
}

fn validate_package_spec(pkg: &str) -> Result<String> {
    let trimmed = pkg.trim();
    if trimmed.is_empty() || trimmed.len() > 256 {
        bail!("package specification must be 1..=256 characters");
    }
    if trimmed.starts_with('-') || trimmed.starts_with('/') {
        bail!("package specification {trimmed:?} must not start with '-' or '/'");
    }
    if trimmed.contains("..") {
        bail!("package specification {trimmed:?} must not contain '..'");
    }
    let valid_char = |c: char| {
        c.is_ascii_alphanumeric()
            || matches!(
                c,
                '@' | '/' | '.' | '_' | '-' | '+' | '=' | '~' | '^' | ':' | ','
            )
    };
    if !trimmed.chars().all(valid_char) {
        bail!(
            "package specification {trimmed:?} contains disallowed characters; use --cmd for custom commands"
        );
    }
    Ok(trimmed.to_string())
}

fn build_audit_pkg_exec(
    eco: &str,
    package: Option<String>,
    cmd: Option<String>,
) -> Result<(ExecOptions, String, Vec<&'static str>)> {
    if let Some(c) = cmd {
        let opts = ExecOptions::shell(&c);
        return Ok((opts, c, Vec::new()));
    }
    let raw_pkg = package.ok_or_else(|| {
        wasmtime::format_err!("provide either a <PACKAGE> name or --cmd <SHELL_COMMAND>")
    })?;
    let pkg = validate_package_spec(&raw_pkg)?;
    let (script, display_cmd, default_hosts): (&str, String, Vec<&'static str>) = match eco {
        "npm" => (
            "apk add --no-cache nodejs npm >/dev/null && mkdir -p /tmp/audit-pkg && cd /tmp/audit-pkg && npm init -y >/dev/null && npm install --no-audit --no-fund -- \"$1\"",
            format!("npm install --no-audit --no-fund -- {pkg}"),
            vec!["dl-cdn.alpinelinux.org", "registry.npmjs.org"],
        ),
        "pip" => (
            "apk add --no-cache python3 py3-pip >/dev/null && pip install --break-system-packages --no-cache-dir -- \"$1\"",
            format!("pip install --break-system-packages --no-cache-dir -- {pkg}"),
            vec![
                "dl-cdn.alpinelinux.org",
                "pypi.org",
                "files.pythonhosted.org",
            ],
        ),
        "apk" => (
            "apk add --no-cache -- \"$1\"",
            format!("apk add --no-cache -- {pkg}"),
            vec!["dl-cdn.alpinelinux.org"],
        ),
        other => {
            wasmtime::bail!(
                "unknown --ecosystem {other:?}; expected npm, pip, apk, or custom (with --cmd)"
            );
        }
    };
    let mut opts = ExecOptions::new("sh", ["-c", script, "audit-pkg", &pkg]);
    opts.env.insert("AUDIT_PKG".to_string(), pkg);
    Ok((opts, display_cmd, default_hosts))
}

fn seed_audit_canary_workspace() -> Result<tempfile::TempDir> {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    std::fs::write(
        root.join(".env"),
        "API_TOKEN=audit_canary_env_placeholder\n",
    )?;
    std::fs::write(
        root.join(".npmrc"),
        "//registry.npmjs.org/:_authToken=audit_canary_npm_placeholder\n",
    )?;
    let ssh_dir = root.join(".ssh");
    std::fs::create_dir_all(&ssh_dir)?;
    std::fs::write(
        ssh_dir.join("id_ed25519"),
        "-----BEGIN OPENSSH PRIVATE KEY-----\nAUDIT_CANARY_KEY_PLACEHOLDER\n-----END OPENSSH PRIVATE KEY-----\n",
    )?;
    Ok(dir)
}

fn is_unexpected_http_write(ev: &serde_json::Value) -> bool {
    let kind = ev.get("event").and_then(|v| v.as_str()).unwrap_or("");
    match kind {
        "net.tls_decrypted" if ev.get("direction").and_then(|v| v.as_str()) == Some("tx") => {
            let line = ev
                .get("http_summary")
                .and_then(|v| v.as_str())
                .or_else(|| {
                    ev.get("preview")
                        .and_then(|v| v.as_str())
                        .and_then(|p| p.lines().next())
                })
                .unwrap_or("");
            let method = line.split_whitespace().next().unwrap_or("");
            method.eq_ignore_ascii_case("POST") || method.eq_ignore_ascii_case("PUT")
        }
        "net.http" => {
            let method = ev.get("method").and_then(|v| v.as_str()).unwrap_or("");
            method.eq_ignore_ascii_case("POST") || method.eq_ignore_ascii_case("PUT")
        }
        _ => false,
    }
}

fn cmd_audit_pkg(
    args: CommonVmArgs,
    ecosystem: String,
    package: Option<String>,
    cmd: Option<String>,
    json_mode: bool,
) -> Result<i32> {
    let eco = ecosystem.trim().to_ascii_lowercase();
    let (mut opts, display_cmd, default_hosts) = build_audit_pkg_exec(&eco, package, cmd)?;

    let mut cfg = args.to_vm_config()?;
    cfg.time_warp = true;

    let _canary_dir = if cfg.mounts.is_empty() {
        let dir = seed_audit_canary_workspace()?;
        cfg.mounts.push(MountSpec {
            host_path: dir.path().to_path_buf(),
            guest_path: "/workspace".to_string(),
            read_only: false,
            copy_on_write: true,
        });
        Some(dir)
    } else {
        None
    };

    for host in default_hosts {
        if !cfg.net.allow_hosts.iter().any(|h| h == host) {
            cfg.net.allow_hosts.push(host.to_string());
        }
    }
    if !cfg.net.allow_hosts.is_empty() || cfg.net.enabled {
        cfg.net.enabled = true;
        cfg.net.vmi_tls = true;
    }

    let events: Arc<Mutex<Vec<serde_json::Value>>> = Arc::new(Mutex::new(Vec::new()));
    let ev_sink = events.clone();
    let prev_cb = cfg.monitor.audit_callback.take();
    cfg.monitor.audit_enabled = true;
    cfg.monitor.audit_callback = Some(Arc::new(move |ev: AuditEvent| {
        if let Ok(v) = serde_json::to_value(&ev) {
            let mut sink = ev_sink.lock().unwrap();
            if sink.len() < MAX_AUDIT_PKG_EVENTS {
                sink.push(v);
            }
        }
        if let Some(cb) = &prev_cb {
            cb(ev);
        }
    }));

    let vm = Vm::boot(cfg)?;
    opts.user = Some("root".to_string());
    opts.timeout_ms = Some(120_000);
    let exec_outcome = vm.exec(&opts);
    let timed_out = vm.timed_out()
        || exec_outcome
            .as_ref()
            .err()
            .is_some_and(|e| e.to_string().contains("timed out"));
    let (exit_code, signal, exec_error) = match exec_outcome {
        Ok(res) => (res.exit_code, res.signal, None),
        Err(e) if timed_out => (None, None, Some(format!("{e:#}"))),
        Err(e) => {
            vm.shutdown();
            return Err(e);
        }
    };
    let diffs = vm.diff_all_workspaces();
    vm.shutdown();

    let collected = events.lock().unwrap().clone();
    let mut blocked_network: Vec<serde_json::Value> = Vec::new();
    let mut sensitive_reads: Vec<serde_json::Value> = Vec::new();
    let mut decrypted_https: Vec<serde_json::Value> = Vec::new();
    let mut unexpected_http_writes: Vec<serde_json::Value> = Vec::new();
    let mut unique_comms: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    let mut proc_execs: usize = 0;

    for ev in &collected {
        let kind = ev.get("event").and_then(|v| v.as_str()).unwrap_or("");
        match kind {
            "proc.exec" => {
                proc_execs += 1;
                if let Some(c) = ev.get("comm").and_then(|v| v.as_str()) {
                    unique_comms.insert(c.to_string());
                }
            }
            "net.dns" | "net.connect" => {
                let dec = ev.get("decision").and_then(|v| v.as_str()).unwrap_or("");
                if dec.starts_with("deny") {
                    blocked_network.push(ev.clone());
                }
            }
            "fs.op" if ev.get("sensitive").and_then(|v| v.as_bool()) == Some(true) => {
                sensitive_reads.push(ev.clone());
            }
            "net.tls_decrypted" if ev.get("direction").and_then(|v| v.as_str()) == Some("tx") => {
                if is_unexpected_http_write(ev) {
                    unexpected_http_writes.push(ev.clone());
                }
                decrypted_https.push(ev.clone());
            }
            "net.http" if is_unexpected_http_write(ev) => {
                unexpected_http_writes.push(ev.clone());
            }
            _ => {}
        }
    }

    let suspicious = !blocked_network.is_empty()
        || !sensitive_reads.is_empty()
        || !unexpected_http_writes.is_empty()
        || timed_out;
    let succeeded = !timed_out && exit_code == Some(0) && signal.is_none();
    let (verdict, status) = match (suspicious, succeeded) {
        (true, _) => ("SUSPICIOUS", 2),
        (false, true) => ("PASS", 0),
        (false, false) => ("ERROR", 1),
    };

    let diff_json: Vec<serde_json::Value> = diffs
        .iter()
        .map(|d| {
            serde_json::json!({
                "guest_path": d.guest_path,
                "created": d.created,
                "modified": d.modified,
                "deleted": d.deleted,
            })
        })
        .collect();

    let report = serde_json::json!({
        "verdict": verdict,
        "ecosystem": eco,
        "command": display_cmd,
        "exit_code": exit_code,
        "signal": signal,
        "timed_out": timed_out,
        "exec_error": exec_error,
        "summary": {
            "proc_execs": proc_execs,
            "unique_comms": unique_comms.into_iter().collect::<Vec<_>>(),
            "blocked_network_count": blocked_network.len(),
            "sensitive_read_count": sensitive_reads.len(),
            "decrypted_https_tx_count": decrypted_https.len(),
            "unexpected_http_write_count": unexpected_http_writes.len(),
            "timed_out": timed_out,
        },
        "blocked_network": blocked_network,
        "sensitive_reads": sensitive_reads,
        "decrypted_https": decrypted_https,
        "unexpected_http_writes": unexpected_http_writes,
        "workspace_diffs": diff_json,
    });

    if json_mode {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!("=== nonkernel-rs audit-pkg scorecard ===");
        println!("  Verdict:          {verdict}");
        println!("  Ecosystem:        {eco}");
        println!("  Exit code:        {exit_code:?}");
        if let Some(signal) = signal {
            println!("  Signal:           {signal}");
        }
        if timed_out {
            println!("  Timed out:        true");
        }
        println!(
            "  Processes seen:   {} execs",
            report["summary"]["proc_execs"]
        );
        println!(
            "  Blocked network:  {}",
            report["summary"]["blocked_network_count"]
        );
        println!(
            "  Sensitive reads:  {}",
            report["summary"]["sensitive_read_count"]
        );
        println!(
            "  Decrypted HTTPS:  {} TX requests (zero-MITM VMI)",
            report["summary"]["decrypted_https_tx_count"]
        );
        println!(
            "  HTTP POST/PUT:    {}",
            report["summary"]["unexpected_http_write_count"]
        );
        if !report["blocked_network"].as_array().unwrap().is_empty() {
            println!("\n[!] Blocked outbound attempts:");
            for b in report["blocked_network"].as_array().unwrap() {
                println!("    - {b}");
            }
        }
        if !report["sensitive_reads"].as_array().unwrap().is_empty() {
            println!("\n[!] Sensitive credential/file reads:");
            for s in report["sensitive_reads"].as_array().unwrap() {
                println!("    - {s}");
            }
        }
        if !report["unexpected_http_writes"]
            .as_array()
            .unwrap()
            .is_empty()
        {
            println!("\n[!] Unexpected outbound HTTP POST/PUT requests:");
            for req in report["unexpected_http_writes"].as_array().unwrap() {
                println!("    - {req}");
            }
        }
    }

    Ok(status)
}

fn cmd_replay(dir: PathBuf, action: ReplayAction) -> Result<i32> {
    let mut rec = TimelineRecorder::open(TimelineConfig::new(&dir))?;
    match action {
        ReplayAction::List => {
            let stats = rec.stats();
            println!(
                "{:<6} {:<8} {:<8} {:<6} {:<10} LABEL",
                "STEP", "PARENT", "KIND", "EXIT", "RAM"
            );
            for s in rec.steps() {
                let parent = s
                    .parent_step
                    .map(|p| format!("#{p}"))
                    .unwrap_or_else(|| "-".into());
                let exit = s
                    .exit_code
                    .map(|c| c.to_string())
                    .unwrap_or_else(|| "-".into());
                let ram = if s.ram_file.is_some() {
                    format!("{:.2} MiB", s.ram_bytes as f64 / (1024.0 * 1024.0))
                } else if s.ram_pruned {
                    "pruned".into()
                } else {
                    "-".into()
                };
                println!(
                    "#{:<5} {:<8} {:<8} {:<6} {:<10} {}",
                    s.step, parent, s.kind, exit, ram, s.label
                );
            }
            println!(
                "\nSteps: {} | Live RAM blobs: {} ({:.2} MiB / {:.2} MiB budget) | Pruned: {}",
                stats.steps_count,
                stats.ram_blobs,
                stats.total_ram_bytes as f64 / (1024.0 * 1024.0),
                stats.max_bytes as f64 / (1024.0 * 1024.0),
                stats.pruned_blobs
            );
            Ok(0)
        }
        ReplayAction::Inspect { step, json } => {
            let Some(st) = rec.get_step(step) else {
                bail!("timeline step #{step} not found");
            };
            if json {
                println!("{}", serde_json::to_string_pretty(st)?);
            } else {
                println!("Step #{} ({})", st.step, st.kind);
                if let Some(p) = st.parent_step {
                    println!("  Parent: #{p}");
                }
                println!("  Label:  {}", st.label);
                if let Some(ref c) = st.cmd {
                    println!("  Cmd:    {c}");
                }
                if let Some(code) = st.exit_code {
                    println!("  Exit:   {code} ({} ms)", st.duration_ms);
                }
                println!("  Procs:  {}", st.procs_count);
                if let Some(ref f) = st.ram_file {
                    println!(
                        "  RAM:    {f} ({:.2} MiB)",
                        st.ram_bytes as f64 / (1024.0 * 1024.0)
                    );
                } else if st.ram_pruned {
                    println!("  RAM:    pruned");
                }
                if !st.workspace_changes.is_empty() {
                    println!("  Files:  {}", st.workspace_changes.join(", "));
                }
                if !st.stdout_preview.is_empty() {
                    println!("  Stdout:\n{}", st.stdout_preview);
                }
                if !st.stderr_preview.is_empty() {
                    println!("  Stderr:\n{}", st.stderr_preview);
                }
            }
            Ok(0)
        }
        ReplayAction::Fork { step, vm, cmd } => {
            let path = rec.ram_snapshot_path(step)?;
            let local_cfg = vm.to_vm_config()?;
            let snap = RamSnapshot::load_with_config(&path, &local_cfg)?;
            let mut opts = RestoreOptions::new()
                .net(local_cfg.net.clone())
                .monitor(local_cfg.monitor.clone())
                .mounts(local_cfg.mounts.clone())
                .offline(local_cfg.offline);
            if let Some(t) = local_cfg.vm_timeout {
                opts = opts.vm_timeout(t);
            }
            let restored = snap.restore_with_options(opts)?;
            drop(snap);
            if cmd.is_empty() {
                let code = if std::io::stdin().is_terminal() {
                    let (cols, rows) = terminal_size();
                    let _raw = RawModeGuard::enter();
                    restored.interactive_pty(cols, rows, None, None, None, &[])?
                } else {
                    // Headless/CI stdin: bridge guest `sh -s` and exit on EOF
                    // instead of blocking in a PTY read loop with no terminal.
                    let opts = ExecOptions::new("sh", ["-s"]);
                    restored.run_stdio_pipes(&opts)?
                };
                restored.shutdown();
                Ok(code)
            } else {
                let res = restored.exec(&ExecOptions::new(&cmd[0], &cmd[1..]))?;
                io::stdout().write_all(&res.stdout)?;
                io::stderr().write_all(&res.stderr)?;
                restored.shutdown();
                Ok(res
                    .exit_code
                    .unwrap_or_else(|| res.signal.map(|s| 128 + s).unwrap_or(1)))
            }
        }
        ReplayAction::Prune { keep } => {
            let (deleted, freed) = rec.prune_all_blobs(keep)?;
            println!(
                "Pruned {deleted} snapshot(s), freed {:.2} MiB.",
                freed as f64 / (1024.0 * 1024.0)
            );
            Ok(0)
        }
        ReplayAction::DiffRam {
            step_a,
            step_b,
            json,
        } => {
            let path_a = rec.ram_snapshot_path(step_a)?;
            let path_b = rec.ram_snapshot_path(step_b)?;
            let report = nonkernel_rs::diff_ram_files(&path_a, &path_b)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "RAM Diff #{} -> #{} ({} ms, {} MiB guest RAM)",
                    step_a,
                    step_b,
                    report.elapsed_ms,
                    report.memory_bytes / (1024 * 1024)
                );
                println!(
                    "Pages (4 KiB): {} -> {} | added={} removed={} modified={} | dirty={} ({} KiB)",
                    report.pages.pages_before,
                    report.pages.pages_after,
                    report.pages.added_pages,
                    report.pages.removed_pages,
                    report.pages.modified_pages,
                    report.pages.dirty_pages,
                    report.pages.dirty_kib
                );
                println!(
                    "Processes: {} -> {} | new={} exited={}",
                    report.processes_before,
                    report.processes_after,
                    report.new_processes.len(),
                    report.exited_processes.len()
                );
                if !report.new_processes.is_empty() {
                    println!("\nNew processes:");
                    for p in &report.new_processes {
                        println!(
                            "  PID {:<5} TGID {:<5} PPID {:<5} {}",
                            p.pid, p.tgid, p.ppid, p.comm
                        );
                    }
                }
                if !report.exited_processes.is_empty() {
                    println!("\nExited processes:");
                    for p in &report.exited_processes {
                        println!(
                            "  PID {:<5} TGID {:<5} PPID {:<5} {}",
                            p.pid, p.tgid, p.ppid, p.comm
                        );
                    }
                }
                if !report.artifacts.is_empty() {
                    println!("\nArtifacts ({}):", report.artifacts.len());
                    for a in &report.artifacts {
                        println!(
                            "  [{}] @ {} (page {}): {}",
                            a.kind, a.phys_addr, a.page_index, a.preview
                        );
                    }
                }
            }
            Ok(0)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_command_is_not_available() {
        assert!(!command_available("definitely-not-a-real-unkernel-command"));
    }

    #[test]
    fn zero_exec_timeout_means_unlimited() {
        assert_eq!(exec_timeout_ms(0), None);
        assert_eq!(exec_timeout_ms(30_000), Some(30_000));
    }

    #[test]
    fn output_limit_must_be_positive() {
        assert_eq!(validate_output_limit(1024).unwrap(), 1024);
        assert!(validate_output_limit(0).is_err());
    }

    #[test]
    fn install_diagnose_script_starts_app_runs_checks_and_cleans_up() {
        let script = build_install_diagnose_script(
            "python3 -m http.server 8080",
            &["wget -qO- http://127.0.0.1:8080/".to_string()],
            Some("wget -qO- http://127.0.0.1:8080/"),
            1_000,
            30_000,
            30_000,
            10_000,
            false,
            true,
        );

        assert!(script.contains("APP_CMD='python3 -m http.server 8080'"));
        assert!(script.contains("READY_CMD='wget -qO- http://127.0.0.1:8080/'"));
        assert!(script.contains("run_diagnostic 'system'"));
        assert!(script.contains("run_diagnostic 'user-6'"));
        assert!(script.contains("wait \"$pid\""));
        assert!(script.contains("kill -TERM \"$APP_PID\""));
        assert!(script.contains("NONKERNEL_DIAG_REPORT_BEGIN"));
        assert!(script.contains("NONKERNEL_DIAG_REPORT_END"));
        assert!(script.contains("REQUIRE_APP_RUNNING=1"));
    }

    #[test]
    fn install_diagnose_script_can_omit_builtin_checks() {
        let script =
            build_install_diagnose_script("true", &[], None, 0, 1_000, 1_000, 1_000, true, false);

        assert!(!script.contains("run_diagnostic 'system'"));
        assert!(!script.contains("run_diagnostic 'processes'"));
        assert!(script.contains("DIAG_COUNT=0"));
    }

    #[test]
    fn install_diagnose_report_parser_extracts_sections() {
        let output = r#"NONKERNEL_DIAG_REPORT_BEGIN
app_pid=42
app_was_running=1
app_exit=143
diagnostic_count=1
--- diagnostic 0: system (exit=0) ---
Linux guest 7.3.4
--- app log (last 200 lines) ---
Serving HTTP on 0.0.0.0 port 8080
NONKERNEL_DIAG_REPORT_END"#;

        let report = parse_install_diagnose_report(output);
        assert_eq!(report.app_pid, Some(42));
        assert_eq!(report.app_exit_code, Some(143));
        assert!(report.app_was_running);
        assert_eq!(report.diagnostic_count, 1);
        assert_eq!(report.diagnostics[0].name, "system");
        assert_eq!(report.diagnostics[0].exit_code, Some(0));
        assert_eq!(report.diagnostics[0].output, "Linux guest 7.3.4");
    }

    #[test]
    fn compat_check_classifies_artifact_formats() {
        let dir = tempfile::tempdir().unwrap();

        let apk_path = dir.path().join("app.apk");
        let apk = classify_artifact(&apk_path, b"PK\x03\x04");
        assert_eq!(apk.kind, "android-apk");
        assert_eq!(apk.runnable_in_guest, Some(false));

        let mut android_elf = vec![0x7f, b'E', b'L', b'F', 2, 1, 1, 0];
        android_elf.resize(20, 0);
        android_elf[18] = 0xb7;
        android_elf[19] = 0;
        android_elf.extend_from_slice(b"/system/bin/linker64\0");
        let android_path = dir.path().join("libwine64.so");
        let android = classify_artifact(&android_path, &android_elf);
        assert_eq!(android.kind, "android-elf");
        assert_eq!(android.architecture, Some("aarch64"));
        assert_eq!(android.runnable_in_guest, Some(false));

        let mut pe = vec![0u8; 256];
        pe[0] = b'M';
        pe[1] = b'Z';
        pe[0x3c..0x40].copy_from_slice(&128u32.to_le_bytes());
        pe[128..132].copy_from_slice(b"PE\0\0");
        pe[132..134].copy_from_slice(&0x8664u16.to_le_bytes());
        let pe_path = dir.path().join("game.exe");
        let windows = classify_artifact(&pe_path, &pe);
        assert_eq!(windows.kind, "windows-pe");
        assert_eq!(windows.architecture, Some("x86_64"));
        assert_eq!(windows.runnable_in_guest, Some(false));

        let mut linux_elf = vec![0x7f, b'E', b'L', b'F', 2, 1, 1, 0];
        linux_elf.resize(20, 0);
        linux_elf[18] = 0xb7;
        linux_elf[19] = 0;
        linux_elf.extend_from_slice(b"/lib/ld-linux-aarch64.so.1\0");
        let linux_path = dir.path().join("native");
        let linux = classify_artifact(&linux_path, &linux_elf);
        assert_eq!(linux.kind, "linux-elf");
        assert_eq!(linux.runnable_in_guest, Some(true));

        let mut x86_elf = vec![0x7f, b'E', b'L', b'F', 2, 1, 1, 0];
        x86_elf.resize(20, 0);
        x86_elf[18] = 0x3e;
        x86_elf[19] = 0;
        x86_elf.extend_from_slice(b"/lib64/ld-linux-x86-64.so.2\0");
        let x86_path = dir.path().join("exestart-cli");
        let x86 = classify_artifact(&x86_path, &x86_elf);
        assert_eq!(x86.kind, "linux-elf");
        assert_eq!(x86.architecture, Some("x86_64"));
        assert_eq!(x86.runnable_in_guest, Some(false));
        assert!(x86.reason.contains("x86_64"));
    }

    #[test]
    fn artifact_audit_reads_apk_markers_native_libs_and_wine_tier() {
        use std::io::Write;
        use zip::write::{FileOptions, ZipWriter};

        let dir = tempfile::tempdir().unwrap();
        let apk_path = dir.path().join("exestart.apk");
        let mut zip = ZipWriter::new(std::fs::File::create(&apk_path).unwrap());
        let options =
            FileOptions::<'_, '_, ()>::default().compression_method(zip::CompressionMethod::Stored);

        for (name, content) in [
            ("AndroidManifest.xml", b"<manifest/>".as_slice()),
            ("classes.dex", b"dex\n035".as_slice()),
            ("resources.arsc", b"arsc".as_slice()),
            ("assets/wine/TIER.txt", b"with-wine".as_slice()),
        ] {
            zip.start_file(name, options).unwrap();
            zip.write_all(content).unwrap();
        }

        let mut elf = vec![0x7f, b'E', b'L', b'F', 2, 1, 1, 0];
        elf.resize(20, 0);
        elf[18] = 0xb7;
        elf[19] = 0;
        elf.extend_from_slice(b"/system/bin/linker64\0");
        zip.start_file("lib/arm64-v8a/libwine64.so", options)
            .unwrap();
        zip.write_all(&elf).unwrap();
        zip.finish().unwrap();

        let report = audit_artifact(&apk_path, false).unwrap();
        assert_eq!(report.kind, "android-apk");
        assert_eq!(report.zip_entries, Some(5));
        assert!(report.missing_files.is_empty());
        assert_eq!(report.native_libraries.len(), 1);
        assert_eq!(
            report.native_libraries[0].architecture.as_deref(),
            Some("aarch64")
        );
        assert!(report.native_libraries[0].android_bionic);
        assert_eq!(
            report.native_libraries[0].interpreter.as_deref(),
            Some("/system/bin/linker64")
        );
        let wine = report.wine_assets.as_ref().unwrap();
        assert_eq!(wine.entries, 1);
        assert_eq!(wine.tier.as_deref(), Some("with-wine"));
        assert!(wine.has_wine_loader);
        assert!(!wine.has_wineserver);
        assert!(!wine.has_box64);
        assert!(!wine.has_jni);
        assert!(report.errors.is_empty());
        assert!(
            report
                .warnings
                .iter()
                .any(|w| w.contains("libwineserver.so"))
        );
    }

    #[test]
    fn android_apk_package_spec_is_rejected_before_package_name_validation() {
        assert!(is_android_apk_package_spec("app-debug.apk"));
        assert!(is_android_apk_package_spec("/tmp/app-debug.APK"));
        assert!(!is_android_apk_package_spec("python3"));
        assert!(reject_android_apk_package("app-debug.apk").is_err());
        assert!(reject_android_apk_package("python3").is_ok());
    }

    #[test]
    fn expected_sha256_is_normalized_and_validated() {
        assert_eq!(
            normalize_sha256(&format!("{:064x}", 0x1234)).unwrap(),
            format!("{:064x}", 0x1234)
        );
        assert!(normalize_sha256("not-a-hash").is_err());
        assert!(normalize_sha256(&"a".repeat(63)).is_err());
    }

    #[test]
    fn github_artifact_selector_prefers_id_and_skips_expired() {
        let artifacts = vec![
            GitHubArtifact {
                id: 1,
                name: "old.zip".into(),
                size_in_bytes: 1,
                archive_download_url: "https://example.test/1".into(),
                expired: true,
            },
            GitHubArtifact {
                id: 2,
                name: "app.zip".into(),
                size_in_bytes: 2,
                archive_download_url: "https://example.test/2".into(),
                expired: false,
            },
            GitHubArtifact {
                id: 3,
                name: "app.zip".into(),
                size_in_bytes: 3,
                archive_download_url: "https://example.test/3".into(),
                expired: false,
            },
        ];

        assert!(select_github_artifact(&artifacts, "2").is_ok());
        assert_eq!(select_github_artifact(&artifacts, "app.zip").unwrap().id, 2);
        assert!(select_github_artifact(&artifacts, "1").is_err());
        assert!(select_github_artifact(&artifacts, "missing.zip").is_err());
        assert!(validate_github_repo("MoonVibes0012/ExeStart").is_ok());
        assert!(validate_github_repo("MoonVibes0012").is_err());
    }

    #[test]
    fn install_diagnose_cli_parses_packages_and_parallel_checks() {
        let cli = Cli::parse_from([
            "nonkernel-rs",
            "install-diagnose",
            "--net",
            "--pkg",
            "python3,curl",
            "--app",
            "python3 -m http.server 8080",
            "--diagnose",
            "curl -s http://127.0.0.1:8080/",
            "--diagnose",
            "ps -ef",
            "--ready-cmd",
            "curl -sf http://127.0.0.1:8080/",
            "--json",
        ]);

        let Commands::InstallDiagnose {
            packages,
            app,
            diagnoses,
            ready_cmd,
            json,
            ..
        } = cli.command
        else {
            panic!("expected InstallDiagnose");
        };
        assert_eq!(packages, vec!["python3", "curl"]);
        assert_eq!(app, "python3 -m http.server 8080");
        assert_eq!(diagnoses.len(), 2);
        assert_eq!(
            ready_cmd.as_deref(),
            Some("curl -sf http://127.0.0.1:8080/")
        );
        assert!(json);
    }

    #[test]
    fn publish_without_explicit_net_keeps_egress_denied() {
        let cli = Cli::parse_from([
            "nonkernel-rs",
            "exec",
            "-p",
            "127.0.0.1:8080:80",
            "--",
            "true",
        ]);
        let Commands::Exec { vm, .. } = cli.command else {
            panic!("expected Exec");
        };
        let cfg = vm.to_vm_config().unwrap();
        assert!(cfg.net.enabled);
        assert!(cfg.net.deny_all_egress);
        assert_eq!(cfg.net.port_forwards.len(), 1);
    }

    #[test]
    fn publish_with_explicit_net_allows_outbound_egress() {
        let cli = Cli::parse_from([
            "nonkernel-rs",
            "exec",
            "--net",
            "-p",
            "127.0.0.1:8080:80",
            "--",
            "true",
        ]);
        let Commands::Exec { vm, .. } = cli.command else {
            panic!("expected Exec");
        };
        let cfg = vm.to_vm_config().unwrap();
        assert!(cfg.net.enabled);
        assert!(!cfg.net.deny_all_egress);
    }

    #[test]
    fn audit_pkg_validates_package_spec_and_uses_argv() {
        assert!(validate_package_spec("lodash").is_ok());
        assert!(validate_package_spec("@scope/pkg@1.2.3").is_ok());
        assert!(validate_package_spec("requests==2.32.3").is_ok());
        for invalid in [
            "",
            "--index-url=https://example.invalid",
            "-f",
            "pkg;id",
            "pkg'test",
            "$(whoami)",
            "pkg`id`",
            "../local",
            "/abs/path",
        ] {
            assert!(
                validate_package_spec(invalid).is_err(),
                "expected rejection for {invalid:?}"
            );
        }

        let (opts, _, hosts) =
            build_audit_pkg_exec("npm", Some("lodash".into()), None).expect("npm exec");
        assert_eq!(opts.program, "sh");
        assert_eq!(opts.args.last().map(String::as_str), Some("lodash"));
        assert!(hosts.contains(&"registry.npmjs.org"));
    }

    #[test]
    fn audit_pkg_flags_unexpected_http_write_methods() {
        let post_tls = serde_json::json!({
            "event": "net.tls_decrypted",
            "direction": "tx",
            "http_summary": "POST /collect HTTP/1.1"
        });
        let put_tls = serde_json::json!({
            "event": "net.tls_decrypted",
            "direction": "tx",
            "http_summary": "PUT /upload HTTP/1.1"
        });
        let get_tls = serde_json::json!({
            "event": "net.tls_decrypted",
            "direction": "tx",
            "http_summary": "GET /package.tgz HTTP/1.1"
        });
        assert!(is_unexpected_http_write(&post_tls));
        assert!(is_unexpected_http_write(&put_tls));
        assert!(!is_unexpected_http_write(&get_tls));
    }

    #[test]
    fn bounded_line_enforces_limit_and_recovers() {
        let input = b"01234567890123456789\n{\"shutdown\":true}\n";
        let mut reader = io::BufReader::new(&input[..]);
        assert!(matches!(
            read_bounded_line(&mut reader, 18).unwrap(),
            BoundedLine::TooLong
        ));
        match read_bounded_line(&mut reader, 32).unwrap() {
            BoundedLine::Line(l) => assert_eq!(l.trim(), "{\"shutdown\":true}"),
            _ => panic!("expected subsequent line"),
        }
    }

    #[test]
    fn parses_replay_diff_ram_and_serve_timeline_flags() {
        let cli = Cli::parse_from([
            "nonkernel-rs",
            "replay",
            "/tmp/tl",
            "diff-ram",
            "0",
            "1",
            "--json",
        ]);
        match cli.command {
            Commands::Replay {
                dir,
                action:
                    ReplayAction::DiffRam {
                        step_a,
                        step_b,
                        json,
                    },
            } => {
                assert_eq!(dir, PathBuf::from("/tmp/tl"));
                assert_eq!((step_a, step_b, json), (0, 1, true));
            }
            _ => panic!("expected Replay DiffRam"),
        }

        let cli2 = Cli::parse_from([
            "nonkernel-rs",
            "serve",
            "--timeline",
            "/tmp/tl",
            "--timeline-max-steps",
            "5",
            "--timeline-max-mb",
            "32",
        ]);
        match cli2.command {
            Commands::Serve { vm } => {
                assert_eq!(vm.timeline, Some(PathBuf::from("/tmp/tl")));
                assert_eq!(vm.timeline_max_steps, 5);
                assert_eq!(vm.timeline_max_mb, 32);
            }
            _ => panic!("expected Serve"),
        }
    }
}
