use crate::config::Config;
use crate::kb::types::KbFile;
use crate::sug::types::Vulnerability;
use anyhow::Result;
use reqwest::Client;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tracing::info;

/// Timeout for individual LLM requests. Large prompts (synthesis with thousands of function
/// names, deep analysis with full decompiled code) can take significantly longer than the
/// shared 60-second HTTP client timeout.
const LLM_REQUEST_TIMEOUT: Duration = Duration::from_secs(300);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApiStyle {
    Anthropic,
    OpenAi,
}

impl ApiStyle {
    pub fn from_str(s: &str) -> Self {
        if s.eq_ignore_ascii_case("openai") || s.eq_ignore_ascii_case("openai-compatible") {
            Self::OpenAi
        } else {
            Self::Anthropic
        }
    }
}

#[derive(Debug, Clone)]
pub struct AnthropicClient {
    api_key: String,
    base_url: String,
    model: String,
    style: ApiStyle,
    http: Client,
    // Step log: one JSONL line per LLM call, for the "Steps" view in the UI.
    cve_id: String,
    log_path: Option<PathBuf>,
    stage: Arc<Mutex<String>>,
    target: Arc<Mutex<String>>,
    guidance: Arc<Mutex<String>>,
    // Unverified public context (web-search results) gathered before the run.
    public_context: Arc<Mutex<String>>,
}

#[derive(Debug, Serialize)]
struct MessageRequest<'a> {
    model: &'a str,
    max_tokens: u32,
    messages: Vec<RequestMessage<'a>>,
    system: &'a str,
}

#[derive(Debug, Serialize)]
struct RequestMessage<'a> {
    role: &'a str,
    content: &'a str,
}

#[derive(Debug, Deserialize)]
struct MessageResponse {
    content: Vec<ResponseBlock>,
    stop_reason: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ResponseBlock {
    #[serde(rename = "type")]
    block_type: String,
    text: Option<String>,
}

// OpenAI-compatible Chat Completions shapes (vLLM, SGLang, Ollama, OpenRouter, ...).
#[derive(Debug, Serialize)]
struct ChatRequest<'a> {
    model: &'a str,
    max_tokens: u32,
    messages: Vec<ChatMessage<'a>>,
}

#[derive(Debug, Serialize)]
struct ChatMessage<'a> {
    role: &'a str,
    content: &'a str,
}

#[derive(Debug, Deserialize)]
struct ChatResponse {
    choices: Vec<ChatChoice>,
}

#[derive(Debug, Deserialize)]
struct ChatChoice {
    message: ChatResponseMessage,
}

#[derive(Debug, Deserialize)]
struct ChatResponseMessage {
    content: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Ranking {
    pub filename: String,
    pub confidence: f64,
    pub reasoning: String,
}

#[derive(Debug, Deserialize)]
struct RankingEnvelope {
    rankings: Vec<Ranking>,
}

pub const TRIAGE_SYSTEM_PROMPT: &str = "You are a Windows security expert. Given a CVE description and a list of binaries changed in the corresponding patch, rank each binary by the probability it contains the fix for this specific CVE. Output strict JSON with no extra text.";

impl AnthropicClient {
    pub fn new(
        api_key: impl Into<String>,
        base_url: impl Into<String>,
        model: impl Into<String>,
        http: Client,
    ) -> Self {
        Self::with_style(api_key, base_url, model, ApiStyle::Anthropic, http)
    }

    pub fn with_style(
        api_key: impl Into<String>,
        base_url: impl Into<String>,
        model: impl Into<String>,
        style: ApiStyle,
        http: Client,
    ) -> Self {
        Self {
            api_key: api_key.into(),
            base_url: base_url.into(),
            model: model.into(),
            style,
            http,
            cve_id: String::new(),
            log_path: None,
            stage: Arc::new(Mutex::new(String::new())),
            target: Arc::new(Mutex::new(String::new())),
            guidance: Arc::new(Mutex::new(String::new())),
            public_context: Arc::new(Mutex::new(String::new())),
        }
    }

    /// Point the step log at `<data>/logs/llm-<cve>.jsonl`.
    pub fn set_context(&mut self, cve_id: &str, log_dir: &Path) {
        self.cve_id = cve_id.to_string();
        let _ = std::fs::create_dir_all(log_dir);
        self.log_path = Some(log_dir.join(format!("llm-{cve_id}.jsonl")));
    }

    /// Name the pipeline stage and its target (KB, binary, function) for the log.
    pub fn set_stage(&self, stage: &str, target: &str) {
        *self.stage.lock().unwrap() = stage.to_string();
        *self.target.lock().unwrap() = target.to_string();
    }

    /// Marks the start of an analyze run in the step log. The UI shows only the
    /// steps after the newest marker, so a re-run does not mix in old reasoning
    /// (for example a triage performed against a truncated file list).
    pub fn mark_run(&self, job_id: i64) {
        let Some(path) = self.log_path.as_ref() else {
            return;
        };
        let entry = serde_json::json!({
            "ts": chrono::Utc::now().to_rfc3339(),
            "event": "run-start",
            "job_id": job_id,
        });
        if let Ok(line) = serde_json::to_string(&entry) {
            use std::io::Write;
            if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(path) {
                let _ = writeln!(f, "{line}");
            }
        }
    }

    /// Operator guidance is appended to the system prompt of the next call(s).
    pub fn set_guidance(&self, guidance: &str) {
        *self.guidance.lock().unwrap() = guidance.to_string();
    }

    /// Public context (web-search results) is appended after the guidance and is
    /// explicitly marked unverified: it may suggest terminology or an exploit
    /// angle, but it is never evidence about the patch.
    pub fn set_public_context(&self, context: &str) {
        *self.public_context.lock().unwrap() = context.to_string();
    }

    fn record_step(&self, system: &str, user: &str, res: &Result<String>, elapsed_ms: u64) {
        let Some(path) = self.log_path.as_ref() else {
            return;
        };
        let (response, error) = match res {
            Ok(text) => (text.as_str(), ""),
            Err(e) => ("", &*e.to_string()),
        };
        let entry = serde_json::json!({
            "ts": chrono::Utc::now().to_rfc3339(),
            "stage": self.stage.lock().unwrap().clone(),
            "target": self.target.lock().unwrap().clone(),
            "model": self.model,
            "ms": elapsed_ms,
            "system": system,
            "prompt": user,
            "response": response,
            "error": error,
        });
        if let Ok(line) = serde_json::to_string(&entry) {
            use std::io::Write;
            if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(path) {
                let _ = writeln!(f, "{line}");
            }
        }
    }

    /// Build the client from the configured provider. Anthropic needs an API key;
    /// an OpenAI-compatible endpoint (a local qwen/vLLM server, Ollama, ...) may run
    /// without one, so a missing env var becomes an empty bearer token.
    pub fn from_config(cfg: &Config, http: Client) -> Result<Self> {
        let style = ApiStyle::from_str(&cfg.llm.api_style);
        // A direct key (passed by the integrating platform) wins over the named env;
        // an OpenAI-compatible endpoint may run without a key at all.
        let api_key = std::env::var("PATCHWATCH_LLM_API_KEY")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .or_else(|| std::env::var(&cfg.llm.api_key_env).ok())
            .unwrap_or_default();
        if api_key.is_empty() && style == ApiStyle::Anthropic {
            anyhow::bail!(
                "no LLM key: set PATCHWATCH_LLM_API_KEY or {}",
                cfg.llm.api_key_env
            );
        }
        Ok(Self::with_style(
            api_key,
            cfg.llm.base_url.as_str(),
            cfg.llm.model_primary.as_str(),
            style,
            http,
        ))
    }

    pub async fn complete(&self, system: &str, user: &str, max_tokens: u32) -> Result<String> {
        let started = Instant::now();
        let guidance = self.guidance.lock().unwrap().clone();
        let public = self.public_context.lock().unwrap().clone();
        let mut effective_system = system.to_string();
        if !guidance.trim().is_empty() {
            effective_system.push_str(&format!(
                "\n\nOPERATOR GUIDANCE (from the analyst watching this run; follow it, and say in your JSON reasoning when it changed your ranking): {guidance}"
            ));
        }
        if !public.trim().is_empty() {
            effective_system.push_str(&format!("\n\n{public}"));
        }
        let res = match self.style {
            ApiStyle::Anthropic => self.complete_anthropic(&effective_system, user, max_tokens).await,
            ApiStyle::OpenAi => self.complete_openai(&effective_system, user, max_tokens).await,
        };
        self.record_step(&effective_system, user, &res, started.elapsed().as_millis() as u64);
        res
    }

    async fn complete_anthropic(&self, system: &str, user: &str, max_tokens: u32) -> Result<String> {
        let url = format!("{}/v1/messages", self.base_url.trim_end_matches('/'));
        info!(%url, model = %self.model, "anthropic complete");
        let req = MessageRequest {
            model: &self.model,
            max_tokens,
            system,
            messages: vec![RequestMessage {
                role: "user",
                content: user,
            }],
        };
        let resp = self
            .http
            .post(&url)
            .header("x-api-key", &self.api_key)
            .header("anthropic-version", "2023-06-01")
            .header("content-type", "application/json")
            .timeout(LLM_REQUEST_TIMEOUT)
            .json(&req)
            .send()
            .await?;
        if !resp.status().is_success() {
            let s = resp.status();
            let t = resp.text().await.unwrap_or_default();
            anyhow::bail!("anthropic HTTP {}: {}", s, t);
        }
        let parsed: MessageResponse = resp.json().await?;
        if parsed.stop_reason.as_deref() == Some("max_tokens") {
            tracing::warn!("anthropic response truncated at max_tokens");
        }
        let text = parsed
            .content
            .into_iter()
            .find(|b| b.block_type == "text")
            .and_then(|b| b.text)
            .ok_or_else(|| anyhow::anyhow!("no text block"))?;
        Ok(text)
    }

    async fn complete_openai(&self, system: &str, user: &str, max_tokens: u32) -> Result<String> {
        let base = self.base_url.trim_end_matches('/');
        let url = if base.ends_with("/v1") {
            format!("{base}/chat/completions")
        } else {
            format!("{base}/v1/chat/completions")
        };
        info!(%url, model = %self.model, "openai-compatible complete");
        let req = ChatRequest {
            model: &self.model,
            max_tokens,
            messages: vec![
                ChatMessage { role: "system", content: system },
                ChatMessage { role: "user", content: user },
            ],
        };
        let mut rb = self
            .http
            .post(&url)
            .header("content-type", "application/json")
            .timeout(LLM_REQUEST_TIMEOUT);
        if !self.api_key.is_empty() {
            rb = rb.header("Authorization", format!("Bearer {}", self.api_key));
        }
        let resp = rb.json(&req).send().await?;
        if !resp.status().is_success() {
            let s = resp.status();
            let t = resp.text().await.unwrap_or_default();
            anyhow::bail!("llm HTTP {}: {}", s, t);
        }
        let parsed: ChatResponse = resp.json().await?;
        parsed
            .choices
            .into_iter()
            .next()
            .and_then(|c| c.message.content)
            .ok_or_else(|| anyhow::anyhow!("no message content"))
    }

    pub async fn triage(
        &self,
        cve: &Vulnerability,
        kb_id: &str,
        files: &[KbFile],
        source: &str,
    ) -> Result<Vec<Ranking>> {
        let entries = pe_entries(files);
        let unique: std::collections::BTreeSet<&str> =
            files.iter().map(|f| f.filename.as_str()).collect();
        let non_pe = unique.len().saturating_sub(entries.len());
        let pages = chunk_entries(&entries);

        // A small KB fits one prompt. A large one is streamed page by page so the
        // model always sees the whole executable list, never a truncated prefix.
        if pages.len() <= 1 {
            let prompt =
                build_triage_prompt_page(cve, kb_id, &entries, 1, 1, non_pe, source);
            let raw = self.complete(TRIAGE_SYSTEM_PROMPT, &prompt, 8192).await?;
            return parse_rankings(&raw);
        }

        tracing::info!(
            pages = pages.len(),
            executables = entries.len(),
            "triage streaming the full KB across pages"
        );
        let mut best: std::collections::HashMap<String, Ranking> =
            std::collections::HashMap::new();
        for (i, page) in pages.iter().enumerate() {
            self.set_stage("triage", &format!("{kb_id} page {}/{}", i + 1, pages.len()));
            let prompt = build_triage_prompt_page(
                cve,
                kb_id,
                page,
                i + 1,
                pages.len(),
                non_pe,
                source,
            );
            match self.complete(TRIAGE_SYSTEM_PROMPT, &prompt, 8192).await {
                Ok(raw) => match parse_rankings(&raw) {
                    Ok(rs) => {
                        for r in rs {
                            let key = r.filename.to_ascii_lowercase();
                            best.entry(key)
                                .and_modify(|e| {
                                    if r.confidence > e.confidence {
                                        *e = r.clone();
                                    }
                                })
                                .or_insert(r);
                        }
                    }
                    Err(e) => {
                        tracing::warn!(page = i + 1, %e, "triage page parse failed")
                    }
                },
                Err(e) => tracing::warn!(page = i + 1, %e, "triage page failed"),
            }
        }
        let mut out: Vec<Ranking> = best.into_values().collect();
        out.sort_by(|a, b| {
            b.confidence
                .partial_cmp(&a.confidence)
                .unwrap_or(std::cmp::Ordering::Equal)
        });
        out.truncate(20);
        if out.is_empty() {
            anyhow::bail!("triage produced no rankings across {} pages", pages.len());
        }
        Ok(out)
    }
}

/// Parses the model's rankings JSON, tolerating a fenced or chatty response.
fn parse_rankings(raw: &str) -> Result<Vec<Ranking>> {
    let json_start = raw.find('{').unwrap_or(0);
    let json_end = raw.rfind('}').map(|i| i + 1).unwrap_or(raw.len());
    let env: RankingEnvelope = serde_json::from_str(&raw[json_start..json_end]).map_err(|e| {
        anyhow::anyhow!(
            "triage JSON parse failed ({e}); raw snippet: {}",
            &raw[..raw.len().min(200)]
        )
    })?;
    Ok(env.rankings)
}

/// Character budget for one triage page. The full KB is streamed to the model in
/// pages of this size; no binary is dropped. ~150k chars is well inside a 131k-token
/// context together with the CVE text and guidance.
const TRIAGE_PAGE_CHARS: usize = 150_000;

fn is_pe(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    [".dll", ".exe", ".sys", ".ocx", ".cpl", ".drv", ".scr", ".winmd"]
        .iter()
        .any(|ext| lower.ends_with(ext))
}

/// Unique executable names in the KB, sorted, deduped by name (first row wins).
fn pe_entries(files: &[KbFile]) -> Vec<(&str, &str)> {
    let mut by_name: BTreeMap<&str, &KbFile> = BTreeMap::new();
    for f in files {
        by_name.entry(f.filename.as_str()).or_insert(f);
    }
    let mut out: Vec<(&str, &str)> = by_name
        .into_iter()
        .filter(|(name, _)| is_pe(name))
        .map(|(name, f)| (name, f.version.as_str()))
        .collect();
    out.sort_by_key(|(name, _)| name.to_ascii_lowercase());
    out
}

/// Splits the executable list into context-sized pages. Every entry appears in
/// exactly one page, so the union of all prompts is the whole KB.
fn chunk_entries<'a>(entries: &'a [(&'a str, &'a str)]) -> Vec<&'a [(&'a str, &'a str)]> {
    let mut pages = Vec::new();
    let mut start = 0usize;
    let mut chars = 0usize;
    for (i, (name, version)) in entries.iter().enumerate() {
        let line = name.len() + version.len() + 24;
        if chars + line > TRIAGE_PAGE_CHARS && i > start {
            pages.push(&entries[start..i]);
            start = i;
            chars = 0;
        }
        chars += line;
    }
    if start < entries.len() {
        pages.push(&entries[start..]);
    }
    pages
}

/// Single-page prompt (all executables). Tests and small KBs use this; the live
/// pipeline streams through [`build_triage_prompt_page`] when the list is larger.
pub fn build_triage_prompt(
    cve: &Vulnerability,
    kb_id: &str,
    files: &[KbFile],
    source: &str,
) -> String {
    let entries = pe_entries(files);
    let unique: std::collections::BTreeSet<&str> =
        files.iter().map(|f| f.filename.as_str()).collect();
    let non_pe = unique.len().saturating_sub(entries.len());
    build_triage_prompt_page(cve, kb_id, &entries, 1, 1, non_pe, source)
}

/// One page of the executable list. `page`/`pages` tell the model that other
/// pages exist, so it never treats a page boundary as "these files were dropped".
pub fn build_triage_prompt_page(
    cve: &Vulnerability,
    kb_id: &str,
    entries: &[(&str, &str)],
    page: usize,
    pages: usize,
    non_pe: usize,
    source: &str,
) -> String {
    let mut lines = String::new();
    for (name, version) in entries {
        lines.push_str(&format!("- {} (version: {})\n", name, version));
    }
    let note = if non_pe > 0 {
        format!(
            "\n({non_pe} non-executable files such as manifests, catalogs and links are omitted; \
             every executable name in the update is listed across the pages, untruncated.)\n"
        )
    } else {
        String::new()
    };
    let page_note = if pages > 1 {
        format!(
            "\nThis is page {page} of {pages}; the full executable list is streamed across all \
             pages and every page is analysed. Rank only the binaries listed on this page. Do not \
             assume a name that is missing from this page is absent from the update.\n"
        )
    } else {
        String::new()
    };
    format!(
        "CVE: {cve}\nTitle: {title}\nDescription: {desc}\nCWE: {cwe}\n\n\
         Binaries changed in {kb} ({n} unique executable filenames on this page, source: {source}):\n{lines}{note}{page_note}\n\
         Respond with JSON:\n{{\"rankings\":[{{\"filename\":\"...\",\"confidence\":0.0,\"reasoning\":\"...\"}}]}}\n\
         Return the top 20 most security-relevant candidates from this page, ordered by confidence descending. \
         Omit files that are clearly unrelated to this CVE.",
        cve = cve.cve_number,
        title = cve.cve_title.as_deref().unwrap_or("(no title)"),
        desc = cve.description.as_deref().unwrap_or("(no description)"),
        cwe = cve.cwe_id().as_deref().unwrap_or("(unknown)"),
        kb = kb_id,
        n = entries.len(),
        source = source,
        lines = lines.trim_end(),
        note = note,
        page_note = page_note,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kb::types::Arch;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    fn empty_cve(num: &str) -> Vulnerability {
        Vulnerability {
            cve_number: num.into(),
            cve_title: None,
            base_score: None,
            temporal_score: None,
            vector_string: None,
            severity: None,
            impact: None,
            issuing_cna: None,
            tag: None,
            exploited: None,
            publicly_disclosed: None,
            customer_action_required: None,
            is_mariner: None,
            release_number: None,
            release_date: None,
            revision_number: None,
            description: None,
            cwe_list: None,
        }
    }

    #[tokio::test]
    async fn complete_returns_first_text_block() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1/messages"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "content": [
                    { "type": "text", "text": "{\"rankings\":[]}" }
                ]
            })))
            .mount(&server)
            .await;

        let http = Client::builder().user_agent("test").build().unwrap();
        let c = AnthropicClient::new("key", server.uri(), "claude-sonnet-4-6", http);
        let s = c.complete("sys", "user", 1024).await.unwrap();
        assert!(s.contains("rankings"));
    }

    #[test]
    fn build_triage_prompt_includes_files_and_kb_source() {
        let cve = Vulnerability {
            cve_title: Some("Print Spooler EoP".into()),
            base_score: Some(8.8),
            description: Some("Bad thing".into()),
            cwe_list: Some(vec!["CWE-416".into()]),
            ..empty_cve("CVE-2026-12345")
        };
        let files = vec![
            KbFile {
                filename: "localspl.dll".into(),
                version: "10.0.22631.4000".into(),
                arch: Arch::X64,
                file_size: None,
                date_stamp: None,
            },
            KbFile {
                filename: "spoolsv.exe".into(),
                version: "10.0.22631.4000".into(),
                arch: Arch::X64,
                file_size: None,
                date_stamp: None,
            },
        ];
        let p = build_triage_prompt(&cve, "KB5034123", &files, "csv");
        assert!(p.contains("CVE-2026-12345"));
        assert!(p.contains("localspl.dll"));
        assert!(p.contains("spoolsv.exe"));
        assert!(p.contains("source: csv"));
    }

    #[test]
    fn triage_prompt_lists_every_pe_file_untruncated() {
        let cve = empty_cve("CVE-X");
        let mut files = Vec::new();
        for i in 0..900 {
            files.push(KbFile {
                filename: format!("resource{i}.mui"),
                version: "10.0.1.0".into(),
                arch: Arch::X64,
                file_size: None,
                date_stamp: None,
            });
        }
        for i in 0..900 {
            files.push(KbFile {
                filename: format!("module{i}.dll"),
                version: "10.0.1.0".into(),
                arch: Arch::X64,
                file_size: None,
                date_stamp: None,
            });
        }
        let p = build_triage_prompt(&cve, "KB1", &files, "csv");
        assert!(p.contains("module0.dll"));
        assert!(p.contains("module899.dll"), "no PE may be dropped");
        assert!(!p.contains("resource0.mui"), "non-executables are summarised");
        assert!(p.contains("untruncated"));
        assert!(p.contains("900 non-executable files"));
    }

    #[test]
    fn triage_streams_large_lists_across_pages_without_loss() {
        let cve = empty_cve("CVE-X");
        let mut files = Vec::new();
        for i in 0..12_000 {
            files.push(KbFile {
                filename: format!("component_with_a_long_name_{i:05}.dll"),
                version: "10.0.1.0".into(),
                arch: Arch::X64,
                file_size: None,
                date_stamp: None,
            });
        }
        let entries = pe_entries(&files);
        let pages = chunk_entries(&entries);
        assert!(pages.len() >= 2, "a large KB must be streamed in pages");

        let joined: Vec<&str> = pages
            .iter()
            .flat_map(|page| page.iter().map(|(name, _)| *name))
            .collect();
        assert_eq!(joined.len(), entries.len(), "no executable may be dropped");
        assert_eq!(joined.first(), entries.first().map(|(n, _)| n));
        assert_eq!(joined.last(), entries.last().map(|(n, _)| n));

        let second = build_triage_prompt_page(
            &cve,
            "KB1",
            pages[1],
            2,
            pages.len(),
            0,
            "csv",
        );
        assert!(second.contains("page 2 of"));
        assert!(second.contains("every page is analysed"));
    }

    #[tokio::test]
    async fn triage_parses_rankings_envelope() {
        let body = serde_json::json!({
            "content": [{"type": "text", "text": "{\"rankings\":[{\"filename\":\"localspl.dll\",\"confidence\":0.92,\"reasoning\":\"name match\"}]}"}]
        });
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1/messages"))
            .respond_with(ResponseTemplate::new(200).set_body_json(body))
            .mount(&server)
            .await;

        let http = Client::builder().user_agent("test").build().unwrap();
        let c = AnthropicClient::new("k", server.uri(), "claude-opus-4-7", http);
        let cve = empty_cve("CVE-X");
        let r = c.triage(&cve, "KB1", &[], "csv").await.unwrap();
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].filename, "localspl.dll");
        assert!((r[0].confidence - 0.92).abs() < 1e-6);
    }
}
