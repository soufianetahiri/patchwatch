use crate::ghidra::{DiffIndex, DiffSummary};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

/// What an operator hint refers to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HintKind {
    /// A file name (`foo.dll`, `bar.sys`).
    Binary,
    /// A symbol (`System.IO.Path.LegacyNormalizePath`, `LRPC_CCALL::CleanupCall`).
    Symbol,
}

/// Result of checking one hint against the data the run actually produced.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum HintStatus {
    /// The hint matched a binary that was diffed, or a symbol in the diff.
    Found,
    /// The hint named a binary that exists in the KB but was not diffed, so the
    /// check is inconclusive rather than negative.
    NotDiffed,
    /// Nothing in the analysis data matches the hint.
    Absent,
}

/// One operator hint and the deterministic verdict for it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HintCheck {
    pub entity: String,
    pub kind: HintKind,
    pub status: HintStatus,
    pub evidence: String,
}

impl HintKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            HintKind::Binary => "binary",
            HintKind::Symbol => "symbol",
        }
    }
}

impl HintStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            HintStatus::Found => "found",
            HintStatus::NotDiffed => "not-diffed",
            HintStatus::Absent => "absent",
        }
    }
}

/// A binary as seen by the verifier: its diff, if one was produced.
pub struct DiffedBinary<'a> {
    pub name: &'a str,
    pub index: Option<&'a DiffIndex>,
    pub summary: Option<&'a DiffSummary>,
}

/// Extracts candidate entities from free-form operator notes.
///
/// Notes are prose, so this deliberately over-collects: file names, dotted
/// symbols and C++ scope names. Anything that does not resolve against the run's
/// data is reported as absent, which is the useful outcome for a bad hint.
/// Rules are generic — no per-engagement names.
pub fn extract_hints(notes: &str) -> Vec<(String, HintKind)> {
    let re_bin = regex::Regex::new(r"(?i)\b[\w-]+(?:\.[\w-]+)*\.(?:dll|exe|sys|ocx|cpl|drv)\b")
        .expect("static regex");
    let re_dotted =
        regex::Regex::new(r"\b[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*){2,}\b")
            .expect("static regex");
    let re_scope =
        regex::Regex::new(r"\b[A-Za-z_][A-Za-z0-9_]*(?:::[A-Za-z_][A-Za-z0-9_]*){1,}\b")
            .expect("static regex");

    let mut out: Vec<(String, HintKind)> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();

    let mut push = |entity: &str, kind: HintKind| {
        if out.len() >= 40 {
            return;
        }
        let key = entity.to_ascii_lowercase();
        if seen.insert(key) {
            out.push((entity.to_string(), kind));
        }
    };

    let mut binaries: HashSet<String> = HashSet::new();
    for m in re_bin.find_iter(notes) {
        binaries.insert(m.as_str().to_ascii_lowercase());
        push(m.as_str(), HintKind::Binary);
    }

    // A dotted symbol is only interesting if it looks like a name rather than a
    // version or a hostname: require an uppercase letter and at least one
    // non-numeric segment.
    for m in re_dotted.find_iter(notes) {
        let text = m.as_str();
        if binaries.contains(&text.to_ascii_lowercase()) {
            continue;
        }
        let has_upper = text.chars().any(|c| c.is_ascii_uppercase());
        let all_numeric = text
            .split('.')
            .all(|seg| seg.chars().all(|c| c.is_ascii_digit()));
        if has_upper && !all_numeric {
            push(text, HintKind::Symbol);
        }
    }

    for m in re_scope.find_iter(notes) {
        push(m.as_str(), HintKind::Symbol);
    }

    out
}

fn symbol_in_index(entity: &str, index: &DiffIndex) -> Option<String> {
    let lower = entity.to_ascii_lowercase();
    let last = lower
        .rsplit_once("::")
        .map(|(_, tail)| tail)
        .or_else(|| lower.rsplit_once('.').map(|(_, tail)| tail))
        .unwrap_or(lower.as_str());

    let names = index
        .modified
        .keys()
        .map(|n| n.as_str())
        .chain(index.added_code.keys().map(|n| n.as_str()))
        .chain(index.deleted_code.keys().map(|n| n.as_str()));

    for name in names {
        let n = name.to_ascii_lowercase();
        if n == lower
            || n == last
            || n.ends_with(&format!("::{}", last))
            || n.ends_with(&format!(".{}", last))
        {
            return Some(format!("function name `{}`", name));
        }
    }
    None
}

fn symbol_in_code(entity: &str, index: &DiffIndex) -> Option<String> {
    let lower = entity.to_ascii_lowercase();
    for (name, fd) in &index.modified {
        if fd.old_code.to_ascii_lowercase().contains(&lower)
            || fd.new_code.to_ascii_lowercase().contains(&lower)
        {
            return Some(format!("code of `{}`", name));
        }
    }
    for (name, code) in &index.added_code {
        if code.to_ascii_lowercase().contains(&lower) {
            return Some(format!("code of `{}`", name));
        }
    }
    for (name, code) in &index.deleted_code {
        if code.to_ascii_lowercase().contains(&lower) {
            return Some(format!("code of `{}`", name));
        }
    }
    None
}

fn symbol_in_strings(entity: &str, summary: &DiffSummary) -> Option<String> {
    let lower = entity.to_ascii_lowercase();
    for s in summary.added_strings.iter().chain(summary.deleted_strings.iter()) {
        if s.to_ascii_lowercase().contains(&lower) {
            return Some("changed string table".to_string());
        }
    }
    None
}

/// Checks every hint against the binaries that were diffed, the binaries that
/// were skipped (and why), and the KB file inventory.
///
/// The distinction that matters: a symbol missing from the diff is *absent*, but
/// a binary that is in the KB and was never diffed is *not-diffed* — the run
/// cannot claim anything about it. Keeping those apart stops a skipped download
/// from being reported as "not in the patch".
pub fn verify_hints(
    notes: &str,
    diffed: &[DiffedBinary<'_>],
    skipped: &[String],
    kb_filenames: &[String],
) -> Vec<HintCheck> {
    let hints = extract_hints(notes);
    if hints.is_empty() {
        return Vec::new();
    }

    let diffed_lower: Vec<String> = diffed.iter().map(|d| d.name.to_ascii_lowercase()).collect();
    let skipped_pairs: Vec<(String, String)> = skipped
        .iter()
        .map(|s| match s.split_once(" (") {
            Some((name, rest)) => {
                (name.trim().to_ascii_lowercase(), rest.trim_end_matches(')').to_string())
            }
            None => (s.trim().to_ascii_lowercase(), "skipped".to_string()),
        })
        .collect();

    let mut scanned_functions = 0usize;
    let mut scanned_strings = 0usize;
    for d in diffed {
        if let Some(idx) = d.index {
            scanned_functions += idx.modified.len() + idx.added_code.len() + idx.deleted_code.len();
        }
        if let Some(s) = d.summary {
            scanned_strings += s.added_strings.len() + s.deleted_strings.len();
        }
    }

    let mut out = Vec::with_capacity(hints.len());
    for (entity, kind) in hints {
        let check = match kind {
            HintKind::Binary => {
                let key = entity.to_ascii_lowercase();
                if let Some(pos) = diffed_lower.iter().position(|n| *n == key) {
                    let d = &diffed[pos];
                    let changed = d
                        .index
                        .map(|i| i.modified.len() + i.added_code.len() + i.deleted_code.len())
                        .or_else(|| d.summary.map(|s| s.changed_function_count()))
                        .unwrap_or(0);
                    HintCheck {
                        entity,
                        kind,
                        status: HintStatus::Found,
                        evidence: format!("diffed, {} changed function(s)", changed),
                    }
                } else if let Some((_, reason)) = skipped_pairs.iter().find(|(n, _)| *n == key) {
                    HintCheck {
                        entity,
                        kind,
                        status: HintStatus::NotDiffed,
                        evidence: format!("not diffed: {}", reason),
                    }
                } else if kb_filenames.iter().any(|n| n.eq_ignore_ascii_case(&key)) {
                    HintCheck {
                        entity,
                        kind,
                        status: HintStatus::NotDiffed,
                        evidence: "present in the KB file inventory but not selected for diffing"
                            .to_string(),
                    }
                } else {
                    HintCheck {
                        entity,
                        kind,
                        status: HintStatus::Absent,
                        evidence: "not in the KB file inventory, the diff set or the skip list"
                            .to_string(),
                    }
                }
            }
            HintKind::Symbol => {
                let mut hit: Option<(String, String)> = None;
                for d in diffed {
                    if let Some(idx) = d.index {
                        if let Some(ev) = symbol_in_index(&entity, idx) {
                            hit = Some((d.name.to_string(), ev));
                            break;
                        }
                    }
                }
                if hit.is_none() {
                    for d in diffed {
                        if let Some(idx) = d.index {
                            if let Some(ev) = symbol_in_code(&entity, idx) {
                                hit = Some((d.name.to_string(), ev));
                                break;
                            }
                        }
                    }
                }
                if hit.is_none() {
                    for d in diffed {
                        if let Some(s) = d.summary {
                            if let Some(ev) = symbol_in_strings(&entity, s) {
                                hit = Some((d.name.to_string(), ev));
                                break;
                            }
                        }
                    }
                }
                match hit {
                    Some((binary, ev)) => HintCheck {
                        entity,
                        kind,
                        status: HintStatus::Found,
                        evidence: format!("{} in {}", ev, binary),
                    },
                    None => {
                        let undiffed: Vec<&str> = skipped_pairs
                            .iter()
                            .map(|(n, _)| n.as_str())
                            .filter(|n| kb_filenames.iter().any(|k| k.eq_ignore_ascii_case(n)))
                            .collect();
                        let mut evidence = format!(
                            "no match in {} diffed binar{}, {} function(s), {} changed string(s)",
                            diffed.len(),
                            if diffed.len() == 1 { "y" } else { "ies" },
                            scanned_functions,
                            scanned_strings,
                        );
                        if !undiffed.is_empty() {
                            evidence.push_str(&format!(
                                "; not searched (not diffed): {}",
                                undiffed.join(", ")
                            ));
                        }
                        HintCheck {
                            entity,
                            kind,
                            status: HintStatus::Absent,
                            evidence,
                        }
                    }
                }
            }
        };
        out.push(check);
    }
    out
}

/// Renders the deterministic verdicts as a block for the model prompt.
pub fn render_verification_block(checks: &[HintCheck]) -> String {
    if checks.is_empty() {
        return String::new();
    }
    let mut s = String::from(
        "OPERATOR HINT VERIFICATION (deterministic check of the operator notes against the \
         data this run produced — hints are hypotheses, not facts):\n",
    );
    for c in checks {
        let status = match c.status {
            HintStatus::Found => "FOUND",
            HintStatus::NotDiffed => "NOT DIFFED",
            HintStatus::Absent => "ABSENT",
        };
        let kind = match c.kind {
            HintKind::Binary => "binary",
            HintKind::Symbol => "symbol",
        };
        s.push_str(&format!("- [{}] {} ({}): {}\n", status, c.entity, kind, c.evidence));
    }
    s.push_str(
        "State explicitly in your reasoning when a hint is ABSENT (do not endorse or invent it), \
         and do not treat NOT DIFFED as absent. Base conclusions on the diff data above.",
    );
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn index_with(name: &str, code: &str) -> DiffIndex {
        let mut modified = HashMap::new();
        modified.insert(
            name.to_string(),
            crate::ghidra::FunctionDiff {
                name: name.to_string(),
                old_code: code.to_string(),
                new_code: code.to_string(),
                ratio: 0.8,
                diff_types: vec!["code".into()],
            },
        );
        DiffIndex {
            modified,
            ..Default::default()
        }
    }

    #[test]
    fn extracts_binaries_and_symbols() {
        let notes = "Look at http.sys and System.IO.Path.LegacyNormalizePath, also LRPC_CCALL::CleanupCall. \
                     Build 10.0.26100.1882 is not a symbol.";
        let hints = extract_hints(notes);
        let names: Vec<&str> = hints.iter().map(|(n, _)| n.as_str()).collect();
        assert!(names.contains(&"http.sys"));
        assert!(names.contains(&"System.IO.Path.LegacyNormalizePath"));
        assert!(names.contains(&"LRPC_CCALL::CleanupCall"));
        assert!(!names.iter().any(|n| n.contains("10.0.26100")));
    }

    #[test]
    fn binary_present_in_kb_but_not_diffed_is_not_absent() {
        let checks = verify_hints(
            "the fix is in iiscore.dll",
            &[],
            &[],
            &["iiscore.dll".to_string()],
        );
        assert_eq!(checks.len(), 1);
        assert_eq!(checks[0].status, HintStatus::NotDiffed);
    }

    #[test]
    fn symbol_not_in_diff_is_absent_with_evidence() {
        let idx = index_with("UlCookUrl", "int UlCookUrl() { return 0; }");
        let db = [DiffedBinary {
            name: "http.sys",
            index: Some(&idx),
            summary: None,
        }];
        let checks = verify_hints(
            "check System.IO.Path.LegacyNormalizePath",
            &db,
            &[],
            &[],
        );
        assert_eq!(checks.len(), 1);
        assert_eq!(checks[0].status, HintStatus::Absent);
        assert!(checks[0].evidence.contains("no match"));
    }

    #[test]
    fn symbol_found_in_code_is_found() {
        let idx = index_with("LegacyNormalizePath", "string LegacyNormalizePath(string p);");
        let db = [DiffedBinary {
            name: "mscorlib.dll",
            index: Some(&idx),
            summary: None,
        }];
        let checks = verify_hints("System.IO.Path.LegacyNormalizePath", &db, &[], &[]);
        assert_eq!(checks[0].status, HintStatus::Found);
        assert!(checks[0].evidence.contains("mscorlib.dll"));
    }

    #[test]
    fn skipped_binary_reports_reason() {
        let checks = verify_hints(
            "Focus on iiscore.dll",
            &[],
            &["iiscore.dll (no winbindex pair found)".to_string()],
            &["iiscore.dll".to_string()],
        );
        assert_eq!(checks[0].status, HintStatus::NotDiffed);
        assert!(checks[0].evidence.contains("no winbindex pair"));
    }

    #[test]
    fn block_states_absent_hints() {
        let block = render_verification_block(&[HintCheck {
            entity: "a.dll".into(),
            kind: HintKind::Binary,
            status: HintStatus::Absent,
            evidence: "nothing".into(),
        }]);
        assert!(block.contains("[ABSENT] a.dll"));
    }
}
