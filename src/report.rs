//! Structured end-of-run verdict for `unkernel-rs exec --report`.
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
            _ => {}
        }
    }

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
}
