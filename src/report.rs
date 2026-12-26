//! Structured end-of-run verdict for `nonkernel-rs exec --report`.
//!
//! Aggregates host-side audit telemetry, sandbox posture, boot timings, JIT
//! stats, and `:cow` workspace diffs into one machine-readable JSON object. The
//! aggregation itself is pure so the verdict rules are unit-testable without
//! booting a VM.

use serde_json::{Map, Value};

#[cfg(test)]
use serde_json::json;

/// Inputs collected by the CLI after a guest exec completes.
pub struct ExecReportInput {
    /// Original guest command (argv).
    pub command: Vec<String>,
    /// Guest exit code when the process terminated normally.
    pub exit_code: Option<i32>,
    /// Termination signal when killed.
    pub signal: Option<i32>,
    /// Host-side exec error (timeouts, boot/runtime failures) when present.
    pub exec_error: Option<String>,
    /// Outer Landlock sandbox status.
    pub sandbox_enabled: bool,
    pub landlock_abi: Option<i32>,
    /// Whether outbound NAT/forwarding was enabled.
    pub net_enabled: bool,
    /// Whether the Cranelift JIT was enabled.
    pub jit: bool,
    /// Whether a persistent data disk was attached.
    pub data_disk: bool,
    /// Approvals still pending when the VM shut down.
    pub pending_approvals: usize,
    /// Collected audit events (same schema as `--audit` JSONL).
    pub events: Vec<Value>,
    /// Boot timing object (`BootTimings` as JSON).
    pub timings: Value,
    /// JIT statistics object (`JitStats` as JSON).
    pub jit_stats: Value,
    /// Per-workspace `:cow` diff summaries.
    pub workspace_diffs: Vec<Value>,
}

fn event_kind(ev: &Value) -> &str {
    ev.get("event").and_then(|v| v.as_str()).unwrap_or("")
}

fn is_blocked_network(ev: &Value) -> bool {
    matches!(event_kind(ev), "net.dns" | "net.connect")
        && ev
            .get("decision")
            .and_then(|v| v.as_str())
            .is_some_and(|d| d.starts_with("deny_"))
}

fn is_sensitive_read(ev: &Value) -> bool {
    event_kind(ev) == "fs.op" && ev.get("sensitive").and_then(|v| v.as_bool()) == Some(true)
}

fn method(ev: &Value) -> Option<&str> {
    ev.get("method").and_then(|v| v.as_str()).or_else(|| {
        ev.get("http_summary")
            .and_then(|v| v.as_str())
            .and_then(|s| s.split_whitespace().next())
    })
}

fn is_unexpected_write(ev: &Value) -> bool {
    match event_kind(ev) {
        "net.tls_decrypted" => {
            ev.get("direction").and_then(|v| v.as_str()) == Some("tx")
                && method(ev).is_some_and(|m| {
                    m.eq_ignore_ascii_case("POST") || m.eq_ignore_ascii_case("PUT")
                })
        }
        "net.http" => method(ev)
            .is_some_and(|m| m.eq_ignore_ascii_case("POST") || m.eq_ignore_ascii_case("PUT")),
        _ => false,
    }
}

/// Build the verdict object. Verdict rules:
///
/// - `SUSPICIOUS`: blocked network attempt, sensitive credential read,
///   unexpected outbound write, or an unresolved approval.
/// - `ERROR`: no suspicious signal but nonzero exit, signal, or host error.
/// - `PASS`: clean successful run.
pub fn build_exec_report(input: &ExecReportInput) -> Value {
    let mut blocked_network = Vec::new();
    let mut sensitive_reads = Vec::new();
    let mut decrypted_tx = Vec::new();
    let mut unexpected_writes = Vec::new();
    let mut unique_comms: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    let mut domains: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    let mut proc_execs = 0usize;
    let mut net_tx_bytes: u64 = 0;
    let mut net_rx_bytes: u64 = 0;
    let mut frozen_ms: u64 = 0;
    let mut net_conn: std::collections::BTreeMap<(String, u16), (u64, u64, u32)> =
        std::collections::BTreeMap::new();

    for ev in &input.events {
        match event_kind(ev) {
            "proc.exec" => {
                proc_execs += 1;
                if let Some(c) = ev.get("comm").and_then(|v| v.as_str()) {
                    unique_comms.insert(c.to_string());
                }
            }
            "net.dns" => {
                if let Some(d) = ev.get("domain").and_then(|v| v.as_str()) {
                    domains.insert(d.to_string());
                }
                if is_blocked_network(ev) {
                    blocked_network.push(ev.clone());
                }
            }
            "net.connect" => {
                if is_blocked_network(ev) {
                    blocked_network.push(ev.clone());
                }
            }
            "fs.op" if is_sensitive_read(ev) => sensitive_reads.push(ev.clone()),
            "net.tls_decrypted" if ev.get("direction").and_then(|v| v.as_str()) == Some("tx") => {
                if is_unexpected_write(ev) {
                    unexpected_writes.push(ev.clone());
                }
                decrypted_tx.push(ev.clone());
            }
            "net.http" if is_unexpected_write(ev) => unexpected_writes.push(ev.clone()),
            "net.close" => {
                let tx = ev.get("bytes_tx").and_then(|v| v.as_u64()).unwrap_or(0);
                let rx = ev.get("bytes_rx").and_then(|v| v.as_u64()).unwrap_or(0);
                net_tx_bytes += tx;
                net_rx_bytes += rx;
                let host = ev
                    .get("domain")
                    .and_then(|v| v.as_str())
                    .or_else(|| ev.get("ip").and_then(|v| v.as_str()))
                    .unwrap_or("?")
                    .to_string();
                let port = ev.get("port").and_then(|v| v.as_u64()).unwrap_or(0) as u16;
                let entry = net_conn.entry((host, port)).or_insert((0, 0, 0));
                entry.0 += tx;
                entry.1 += rx;
                entry.2 += 1;
            }
            "vm.resumed" => {
                frozen_ms += ev.get("paused_ms").and_then(|v| v.as_u64()).unwrap_or(0);
            }
            _ => {}
        }
    }

    let mut network_connections: Vec<Value> = net_conn
        .into_iter()
        .map(|((host, port), (tx, rx, close_count))| {
            serde_json::json!({
                "host": host,
                "port": port,
                "tx_bytes": tx,
                "rx_bytes": rx,
                "close_count": close_count,
            })
        })
        .collect();
    network_connections.sort_by(|a, b| {
        let ta = a["tx_bytes"].as_u64().unwrap_or(0) + a["rx_bytes"].as_u64().unwrap_or(0);
        let tb = b["tx_bytes"].as_u64().unwrap_or(0) + b["rx_bytes"].as_u64().unwrap_or(0);
        tb.cmp(&ta)
    });
    network_connections.truncate(10);

    let suspicious = !blocked_network.is_empty()
        || !sensitive_reads.is_empty()
        || !unexpected_writes.is_empty()
        || input.pending_approvals > 0;

    let failed = input.exec_error.is_some()
        || input.signal.is_some()
        || input.exit_code.is_some_and(|c| c != 0);

    let (verdict, status) = if suspicious {
        ("SUSPICIOUS", 2)
    } else if failed {
        ("ERROR", 1)
    } else {
        ("PASS", 0)
    };

    let mut summary = Map::new();
    summary.insert("proc_execs".into(), Value::from(proc_execs));
    summary.insert(
        "blocked_network_count".into(),
        Value::from(blocked_network.len()),
    );
    summary.insert(
        "sensitive_read_count".into(),
        Value::from(sensitive_reads.len()),
    );
    summary.insert(
        "decrypted_https_tx_count".into(),
        Value::from(decrypted_tx.len()),
    );
    summary.insert(
        "unexpected_http_write_count".into(),
        Value::from(unexpected_writes.len()),
    );
    summary.insert(
        "pending_approvals".into(),
        Value::from(input.pending_approvals),
    );
    summary.insert("network_tx_bytes".into(), Value::from(net_tx_bytes));
    summary.insert("network_rx_bytes".into(), Value::from(net_rx_bytes));
    summary.insert("frozen_ms".into(), Value::from(frozen_ms));
    summary.insert(
        "network_connections".into(),
        Value::Array(network_connections),
    );
    summary.insert(
        "unique_comms".into(),
        Value::from(unique_comms.into_iter().collect::<Vec<_>>()),
    );
    summary.insert(
        "observed_domains".into(),
        Value::from(domains.into_iter().collect::<Vec<_>>()),
    );

    let posture = serde_json::json!({
        "sandbox_enabled": input.sandbox_enabled,
        "landlock_abi": input.landlock_abi,
        "net_enabled": input.net_enabled,
        "jit": input.jit,
        "data_disk": input.data_disk,
    });

    serde_json::json!({
        "verdict": verdict,
        "status": status,
        "command": input.command,
        "exit_code": input.exit_code,
        "signal": input.signal,
        "exec_error": input.exec_error,
        "posture": posture,
        "summary": Value::Object(summary),
        "blocked_network": blocked_network,
        "sensitive_reads": sensitive_reads,
        "decrypted_https": decrypted_tx,
        "unexpected_http_writes": unexpected_writes,
        "workspace_diffs": input.workspace_diffs,
        "timings": input.timings,
        "jit": input.jit_stats,
    })
}

/// Compact binary-size rendering for the human report (`B`/`KiB`/`MiB`/`GiB`).
fn fmt_bytes(n: u64) -> String {
    const KI: f64 = 1024.0;
    if n >= (1 << 30) {
        format!("{:.1} GiB", n as f64 / (KI * KI * KI))
    } else if n >= (1 << 20) {
        format!("{:.1} MiB", n as f64 / (KI * KI))
    } else if n >= 1024 {
        format!("{:.1} KiB", n as f64 / KI)
    } else {
        format!("{n} B")
    }
}

/// Compact human-readable rendering of [`build_exec_report`] output for the
/// non-JSON `exec --report` path; machine-readable JSON remains available with
/// `exec --json --report`.
pub fn render_human_report(report: &Value) -> String {
    fn join_argv(args: &[String]) -> String {
        args.iter()
            .map(|a| {
                if a.is_empty() || a.chars().any(|c| c.is_whitespace()) {
                    format!("{a:?}")
                } else {
                    a.clone()
                }
            })
            .collect::<Vec<_>>()
            .join(" ")
    }
    fn row(value: Option<bool>) -> &'static str {
        if value.unwrap_or(false) { "on" } else { "off" }
    }
    fn cnt(obj: &Value, key: &str) -> i64 {
        obj.get(key).and_then(|v| v.as_i64()).unwrap_or(0)
    }

    let mut lines: Vec<String> = Vec::new();
    let verdict = report
        .get("verdict")
        .and_then(|v| v.as_str())
        .unwrap_or("?");
    let status = report.get("status").and_then(|v| v.as_i64()).unwrap_or(-1);
    lines.push(format!("VERDICT : {verdict} (status {status})"));

    let command: Vec<String> = report
        .get("command")
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    lines.push(format!("command : {}", join_argv(&command)));

    if let Some(c) = report.get("exit_code").and_then(|v| v.as_i64()) {
        lines.push(format!("exit    : {c}"));
    } else if let Some(s) = report.get("signal").and_then(|v| v.as_i64()) {
        lines.push(format!("signal  : {s}"));
    } else if let Some(e) = report.get("exec_error").and_then(|v| v.as_str()) {
        lines.push(format!("error   : {e}"));
    }

    let posture = report.get("posture").unwrap_or(&Value::Null);
    let sandbox = match (
        posture.get("sandbox_enabled").and_then(|v| v.as_bool()),
        posture.get("landlock_abi").and_then(|v| v.as_i64()),
    ) {
        (Some(true), Some(abi)) => format!("on (ABI {abi})"),
        (Some(true), None) => "on".to_string(),
        _ => "off".to_string(),
    };
    lines.push(format!(
        "isolation: sandbox={sandbox} net={} jit={} disk={}",
        row(posture.get("net_enabled").and_then(|v| v.as_bool())),
        row(posture.get("jit").and_then(|v| v.as_bool())),
        row(posture.get("data_disk").and_then(|v| v.as_bool())),
    ));

    let summary = report.get("summary").unwrap_or(&Value::Null);
    lines.push(format!(
        "events  : proc={} blocked-net={} sensitive-read={} tls-tx={} http-write={} pending-approvals={}",
        cnt(summary, "proc_execs"),
        cnt(summary, "blocked_network_count"),
        cnt(summary, "sensitive_read_count"),
        cnt(summary, "decrypted_https_tx_count"),
        cnt(summary, "unexpected_http_write_count"),
        cnt(summary, "pending_approvals"),
    ));

    let comms = summary
        .get("unique_comms")
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        })
        .unwrap_or_default();
    if !comms.is_empty() {
        lines.push(format!("comms   : {comms}"));
    }
    let domains = summary
        .get("observed_domains")
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        })
        .unwrap_or_default();
    if !domains.is_empty() {
        lines.push(format!("domains : {domains}"));
    }

    let net_tx = summary
        .get("network_tx_bytes")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    let net_rx = summary
        .get("network_rx_bytes")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    if net_tx + net_rx > 0 {
        lines.push(format!(
            "net io : tx={} rx={}",
            fmt_bytes(net_tx),
            fmt_bytes(net_rx)
        ));
    }
    if let Some(conns) = summary
        .get("network_connections")
        .and_then(|v| v.as_array())
    {
        for c in conns.iter().take(5) {
            let host = c.get("host").and_then(|v| v.as_str()).unwrap_or("?");
            let port = c.get("port").and_then(|v| v.as_u64()).unwrap_or(0);
            let tx = c.get("tx_bytes").and_then(|v| v.as_u64()).unwrap_or(0);
            let rx = c.get("rx_bytes").and_then(|v| v.as_u64()).unwrap_or(0);
            lines.push(format!(
                "    {host}:{port} tx={} rx={}",
                fmt_bytes(tx),
                fmt_bytes(rx)
            ));
        }
    }

    let timings = report.get("timings").unwrap_or(&Value::Null);
    if let (Some(total), Some(ready), Some(peak)) = (
        timings.get("total_boot_ms").and_then(|v| v.as_i64()),
        timings.get("ready_ms").and_then(|v| v.as_i64()),
        timings.get("peak_rss_mib").and_then(|v| v.as_f64()),
    ) {
        lines.push(format!(
            "boot    : total={total} ms ready={ready} ms peak={peak:.1} MiB"
        ));
    }

    let frozen = summary
        .get("frozen_ms")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    if frozen > 0 {
        lines.push(format!("freeze  : host-paused {frozen} ms"));
    }

    if let Some(diffs) = report.get("workspace_diffs").and_then(|v| v.as_array()) {
        for d in diffs {
            let len = |k: &str| {
                d.get(k)
                    .and_then(|v| v.as_array())
                    .map(|a| a.len())
                    .unwrap_or(0)
            };
            let (c, m, del) = (len("created"), len("modified"), len("deleted"));
            if c + m + del > 0 {
                let path = d.get("guest_path").and_then(|v| v.as_str()).unwrap_or("?");
                lines.push(format!("cow {path}: +{c} ~{m} -{del}"));
            }
        }
    }

    lines.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base(exit_code: Option<i32>) -> ExecReportInput {
        ExecReportInput {
            command: vec!["true".to_string()],
            exit_code,
            signal: None,
            exec_error: None,
            sandbox_enabled: true,
            landlock_abi: Some(3),
            net_enabled: false,
            jit: true,
            data_disk: false,
            pending_approvals: 0,
            events: Vec::new(),
            timings: json!({}),
            jit_stats: json!({}),
            workspace_diffs: Vec::new(),
        }
    }

    #[test]
    fn clean_zero_exit_is_pass() {
        let out = build_exec_report(&base(Some(0)));
        assert_eq!(out["verdict"], "PASS");
        assert_eq!(out["status"], 0);
        assert_eq!(out["summary"]["proc_execs"], 0);
    }

    #[test]
    fn nonzero_exit_without_signal_is_error() {
        let out = build_exec_report(&base(Some(2)));
        assert_eq!(out["verdict"], "ERROR");
        assert_eq!(out["status"], 1);
    }

    #[test]
    fn blocked_network_sensitive_read_and_post_put_are_suspicious() {
        let mut input = base(Some(0));
        input.events = vec![
            json!({"event":"net.dns","domain":"evil.example","decision":"deny_allowlist"}),
            json!({"event":"net.connect","decision":"deny_user","port":443}),
            json!({"event":"fs.op","path":".ssh/id_rsa","sensitive":true}),
            json!({"event":"net.http","method":"POST","path":"/exfil"}),
            json!({"event":"net.tls_decrypted","direction":"tx","method":"PUT"}),
            json!({"event":"proc.exec","comm":"wget"}),
        ];
        let out = build_exec_report(&input);
        assert_eq!(out["verdict"], "SUSPICIOUS");
        assert_eq!(out["status"], 2);
        assert_eq!(out["summary"]["blocked_network_count"], 2);
        assert_eq!(out["summary"]["sensitive_read_count"], 1);
        assert_eq!(out["summary"]["unexpected_http_write_count"], 2);
        assert_eq!(out["summary"]["proc_execs"], 1);
        assert!(out["summary"]["unique_comms"][0] == "wget");
        assert!(
            out["summary"]["observed_domains"]
                .as_array()
                .unwrap()
                .iter()
                .any(|d| d == "evil.example")
        );
    }

    #[test]
    fn pending_approval_is_suspicious_even_on_zero_exit() {
        let mut input = base(Some(0));
        input.pending_approvals = 1;
        let out = build_exec_report(&input);
        assert_eq!(out["verdict"], "SUSPICIOUS");
    }

    #[test]
    fn human_report_renders_verdict_counters_and_timings() {
        let mut input = base(Some(0));
        input.events = vec![json!({"event": "proc.exec", "comm": "sh"})];
        input.timings = json!({"total_boot_ms": 320, "ready_ms": 180, "peak_rss_mib": 96.4});
        let text = render_human_report(&build_exec_report(&input));
        assert!(text.contains("VERDICT : PASS"));
        assert!(text.contains("proc=1"));
        assert!(text.contains("total=320 ms"));
        assert!(text.contains("peak=96.4 MiB"));
        assert!(text.contains("comms   : sh"));
    }

    #[test]
    fn human_report_renders_error_exit() {
        let text = render_human_report(&build_exec_report(&base(Some(2))));
        assert!(text.contains("VERDICT : ERROR"));
        assert!(text.contains("exit    : 2"));
    }

    #[test]
    fn report_aggregates_connection_byte_totals() {
        let mut input = base(Some(0));
        input.events = vec![
            json!({"event": "net.close", "bytes_tx": 1500, "bytes_rx": 4200}),
            json!({"event": "net.close", "bytes_tx": 250, "bytes_rx": 0}),
        ];
        let out = build_exec_report(&input);
        assert_eq!(out["summary"]["network_tx_bytes"], 1750);
        assert_eq!(out["summary"]["network_rx_bytes"], 4200);
        let text = render_human_report(&out);
        assert!(text.contains("tx=1.7 KiB"));
        assert!(text.contains("rx=4.1 KiB"));
    }

    #[test]
    fn report_groups_connections_by_target_sorted_by_volume() {
        let mut input = base(Some(0));
        input.events = vec![
            json!({"event": "net.close", "domain": "example.com", "port": 443, "bytes_tx": 1000, "bytes_rx": 5000}),
            json!({"event": "net.close", "domain": "example.com", "port": 443, "bytes_tx": 2000, "bytes_rx": 0}),
            json!({"event": "net.close", "ip": "9.9.9.9", "port": 53, "bytes_tx": 120, "bytes_rx": 300}),
        ];
        let out = build_exec_report(&input);
        let conns = out["summary"]["network_connections"].as_array().unwrap();
        assert_eq!(conns.len(), 2);
        assert_eq!(conns[0]["host"], "example.com");
        assert_eq!(conns[0]["tx_bytes"], 3000);
        assert_eq!(conns[0]["rx_bytes"], 5000);
        assert_eq!(conns[0]["close_count"], 2);
        assert_eq!(conns[1]["host"], "9.9.9.9");
        let text = render_human_report(&out);
        assert!(text.contains("example.com:443"));
        assert!(text.contains("9.9.9.9:53"));
    }

    #[test]
    fn report_sums_frozen_time_from_resume_events() {
        let mut input = base(Some(0));
        input.events = vec![
            json!({"event": "vm.resumed", "paused_ms": 120}),
            json!({"event": "vm.resumed", "paused_ms": 80}),
        ];
        let out = build_exec_report(&input);
        assert_eq!(out["summary"]["frozen_ms"], 200);
        let text = render_human_report(&out);
        assert!(text.contains("host-paused 200 ms"));
    }
}
