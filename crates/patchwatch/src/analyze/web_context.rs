use serde::Serialize;

/// One public source gathered before the analysis (web search).
#[derive(Debug, Clone, Serialize)]
pub struct WebSource {
    pub query: String,
    pub title: String,
    pub url: String,
    pub description: String,
}

/// Renders the sources as a system-prompt block.
///
/// The wording matters: search hits are unverified and often describe a
/// different CVE or a guessed root cause. They may suggest terminology and an
/// exploit angle, but they must never be cited as evidence of what the patch
/// changed — that comes from the diff alone.
pub fn render_web_context(sources: &[WebSource]) -> String {
    if sources.is_empty() {
        return String::new();
    }
    let mut s = String::from(
        "PUBLIC CONTEXT (unverified web-search results gathered before this run; possibly about a \
         different CVE or a guessed root cause). Use them only to form hypotheses, terminology and \
         an exploit angle, cite the URL when a hypothesis comes from one, and never treat them as \
         evidence of what this patch changed:\n",
    );
    for src in sources.iter().take(12) {
        let desc = truncate_chars(&src.description, 300);
        let title = if src.title.is_empty() { "(untitled)" } else { src.title.as_str() };
        s.push_str(&format!("- {} — {}\n", title, src.url));
        if !desc.is_empty() {
            s.push_str(&format!("  {}\n", desc.replace('\n', " ")));
        }
    }
    s
}

/// Truncates on a character boundary (search snippets can contain non-ASCII).
fn truncate_chars(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        return s.to_string();
    }
    let mut out: String = s.chars().take(max).collect();
    out.push('…');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_context_renders_nothing() {
        assert!(render_web_context(&[]).is_empty());
    }

    #[test]
    fn block_is_marked_unverified_and_lists_urls() {
        let src = WebSource {
            query: "CVE-2026-1".into(),
            title: "Advisory".into(),
            url: "https://example.test/a".into(),
            description: "notes".into(),
        };
        let block = render_web_context(&[src]);
        assert!(block.contains("unverified"));
        assert!(block.contains("https://example.test/a"));
        assert!(block.contains("not"));
    }

    #[test]
    fn long_descriptions_are_truncated_on_a_char_boundary() {
        let src = WebSource {
            query: "q".into(),
            title: "t".into(),
            url: "u".into(),
            description: "é".repeat(400),
        };
        let block = render_web_context(&[src]);
        assert!(block.contains('…'));
        assert!(block.is_char_boundary(block.len()));
    }
}
