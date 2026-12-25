//! Minimal unified line diff for text artifacts staged inside `:cow` workspaces.
//!
//! The diff is intentionally dependency-free: it compares line slices with a
//! bounded longest-common-subsequence, drops binary/oversized files silently,
//! and renders a conventional unified hunk (`--- a/`, `+++ b/`, `@@ ... @@`)
//! with up to a few lines of context. It exists so `exec --show-diff` can show
//! *what changed inside a text file*, not only which paths were touched.

use std::fmt::Write as _;

/// Hard ceiling on lines on either side; larger files are skipped (caller
/// falls back to the plain created/modified/deleted path listing).
const MAX_LINES: usize = 4_000;
/// Never render more context lines than this even if asked for more.
const MAX_CONTEXT: usize = 6;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Op {
    Keep,
    Del,
    Add,
}

fn split_lines(data: &[u8]) -> Vec<&[u8]> {
    if data.is_empty() {
        return Vec::new();
    }
    let mut lines: Vec<&[u8]> = data.split(|b| *b == b'\n').collect();
    // A trailing newline terminates the last line; it must not become a blank
    // trailing diff entry.
    if data.last() == Some(&b'\n') {
        lines.pop();
    }
    lines
}

struct Entry {
    op: Op,
    old: Option<Vec<u8>>,
    new: Option<Vec<u8>>,
}

/// Render a unified text diff of `old` (committed/host baseline) versus `new`
/// (staged overlay content). Returns `None` when the inputs are identical,
/// binary, or too large for the bounded LCS pass.
pub fn unified_text_diff(old: &[u8], new: &[u8], path: &str, context: usize) -> Option<String> {
    if old.is_empty() && new.is_empty() {
        return None;
    }
    if old.contains(&0) || new.contains(&0) {
        return None;
    }
    let old_lines = split_lines(old);
    let new_lines = split_lines(new);
    if old_lines.len() > MAX_LINES || new_lines.len() > MAX_LINES {
        return None;
    }
    if old == new {
        return None;
    }

    let context = context.min(MAX_CONTEXT);
    let (n, m) = (old_lines.len(), new_lines.len());
    let mut dp = vec![vec![0u16; m + 1]; n + 1];
    for i in 1..=n {
        for j in 1..=m {
            dp[i][j] = if old_lines[i - 1] == new_lines[j - 1] {
                dp[i - 1][j - 1].saturating_add(1)
            } else {
                dp[i - 1][j].max(dp[i][j - 1])
            };
        }
    }

    let mut ops: Vec<Op> = Vec::with_capacity(n + m);
    let (mut i, mut j) = (n, m);
    while i > 0 || j > 0 {
        if i > 0
            && j > 0
            && old_lines[i - 1] == new_lines[j - 1]
            && dp[i][j] == dp[i - 1][j - 1].saturating_add(1)
        {
            ops.push(Op::Keep);
            i -= 1;
            j -= 1;
        } else if j > 0 && (i == 0 || dp[i][j - 1] >= dp[i - 1][j]) {
            ops.push(Op::Add);
            j -= 1;
        } else {
            ops.push(Op::Del);
            i -= 1;
        }
    }
    ops.reverse();

    let mut entries: Vec<Entry> = Vec::with_capacity(ops.len());
    let (mut oi, mut ni) = (0usize, 0usize);
    for op in ops {
        match op {
            Op::Keep => {
                entries.push(Entry {
                    op,
                    old: Some(old_lines[oi].to_vec()),
                    new: Some(new_lines[ni].to_vec()),
                });
                oi += 1;
                ni += 1;
            }
            Op::Del => {
                entries.push(Entry {
                    op,
                    old: Some(old_lines[oi].to_vec()),
                    new: None,
                });
                oi += 1;
            }
            Op::Add => {
                entries.push(Entry {
                    op,
                    old: None,
                    new: Some(new_lines[ni].to_vec()),
                });
                ni += 1;
            }
        }
    }

    render_hunks(&entries, path, context)
}

fn render_hunks(entries: &[Entry], path: &str, context: usize) -> Option<String> {
    let changed: Vec<usize> = entries
        .iter()
        .enumerate()
        .filter(|(_, e)| e.op != Op::Keep)
        .map(|(idx, _)| idx)
        .collect();
    if changed.is_empty() {
        return None;
    }

    // Merge changed indices into hunk ranges expanded by `context` keeps.
    let mut ranges: Vec<(usize, usize)> = Vec::new();
    for &idx in &changed {
        let start = idx.saturating_sub(context);
        let end = (idx + context + 1).min(entries.len());
        if let Some(last) = ranges.last_mut()
            && start <= last.1
        {
            last.1 = last.1.max(end);
            continue;
        }
        ranges.push((start, end));
    }

    let mut out = String::new();
    out.push_str("--- a/");
    out.push_str(path);
    out.push('\n');
    out.push_str("+++ b/");
    out.push_str(path);
    out.push('\n');

    let mut old_line = 1usize;
    let mut new_line = 1usize;
    // Position of the next entry in the global file-line accounting.
    let mut cursor = 0usize;
    for (start, end) in ranges {
        // Advance counters up to the hunk start without emitting.
        while cursor < start {
            if entries[cursor].op == Op::Keep {
                old_line += 1;
                new_line += 1;
            } else if entries[cursor].op == Op::Del {
                old_line += 1;
            } else {
                new_line += 1;
            }
            cursor += 1;
        }
        let hunk_old_start = old_line;
        let hunk_new_start = new_line;
        let mut hunk_old_count = 0usize;
        let mut hunk_new_count = 0usize;
        let mut body: Vec<(char, Vec<u8>)> = Vec::new();
        while cursor < end {
            match entries[cursor].op {
                Op::Keep => {
                    hunk_old_count += 1;
                    hunk_new_count += 1;
                    old_line += 1;
                    new_line += 1;
                    let line = entries[cursor].old.clone().unwrap_or_default();
                    body.push((' ', line));
                }
                Op::Del => {
                    hunk_old_count += 1;
                    old_line += 1;
                    let line = entries[cursor].old.clone().unwrap_or_default();
                    body.push(('-', line));
                }
                Op::Add => {
                    hunk_new_count += 1;
                    new_line += 1;
                    let line = entries[cursor].new.clone().unwrap_or_default();
                    body.push(('+', line));
                }
            }
            cursor += 1;
        }
        let os = if hunk_old_count == 0 {
            0
        } else {
            hunk_old_start
        };
        let ns = if hunk_new_count == 0 {
            0
        } else {
            hunk_new_start
        };
        let _ = writeln!(
            out,
            "@@ -{},{} +{},{} @@",
            os, hunk_old_count, ns, hunk_new_count
        );
        for (prefix, line) in body {
            out.push(prefix);
            out.push_str(&String::from_utf8_lossy(&line));
            out.push('\n');
        }
    }

    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identical_inputs_yield_nothing() {
        assert!(unified_text_diff(b"a\nb\n", b"a\nb\n", "f.txt", 3).is_none());
        assert!(unified_text_diff(b"", b"", "f.txt", 3).is_none());
    }

    #[test]
    fn binary_inputs_are_skipped() {
        assert!(unified_text_diff(b"a\0b\n", b"a\nb\n", "f.bin", 3).is_none());
        assert!(unified_text_diff(b"a\n", b"a\0b\n", "f.bin", 3).is_none());
    }

    #[test]
    fn modified_line_renders_minus_and_plus_with_context() {
        let old = b"alpha\nbeta\ngamma\n";
        let new = b"alpha\nBETA\ngamma\n";
        let diff = unified_text_diff(old, new, "edit.txt", 1).expect("diff");
        assert!(diff.contains("@@"));
        assert!(diff.contains("-beta"));
        assert!(diff.contains("+BETA"));
        assert!(diff.contains(" alpha"));
        assert!(diff.contains(" gamma"));
        assert!(diff.starts_with("--- a/edit.txt\n+++ b/edit.txt\n"));
    }

    #[test]
    fn new_file_renders_all_additions_from_zero() {
        let diff = unified_text_diff(&[], b"x\ny\n", "new.txt", 3).expect("diff");
        assert!(diff.contains("@@ -0,0 +1,2 @@"));
        assert!(diff.contains("+x"));
        assert!(diff.contains("+y"));
    }

    #[test]
    fn deleted_only_lines_render_minus_hunk() {
        let diff = unified_text_diff(b"keep\nbye\n", b"keep\n", "gone.txt", 1).expect("diff");
        assert!(diff.contains("-bye"));
        assert!(diff.contains(" keep"));
    }

    #[test]
    fn oversized_inputs_are_skipped() {
        let big: Vec<u8> = (0..MAX_LINES + 1)
            .flat_map(|_| b"line\n".to_vec())
            .collect();
        assert!(unified_text_diff(&big, b"one\n", "big.txt", 3).is_none());
        assert!(unified_text_diff(b"one\n", &big, "big.txt", 3).is_none());
    }
}
