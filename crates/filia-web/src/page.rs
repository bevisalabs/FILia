//! The embedded UI page and its Content-Security-Policy.

use base64::Engine as _;
use sha2::{Digest, Sha256};
use std::sync::OnceLock;

/// The built UI (`ui/dist/index.html`, committed so builds need no Node.js).
pub(crate) const INDEX_HTML: &str = include_str!("../../../ui/dist/index.html");

/// `'sha256-…'` sources for every inline script of the page, so the CSP can
/// forbid all other scripts (including injected ones) without `unsafe-inline`.
pub(crate) fn script_hashes() -> &'static str {
    static HASHES: OnceLock<String> = OnceLock::new();
    HASHES.get_or_init(|| {
        inline_scripts(INDEX_HTML)
            .map(|body| {
                let digest = Sha256::digest(body.as_bytes());
                format!(
                    "'sha256-{}'",
                    base64::engine::general_purpose::STANDARD.encode(digest)
                )
            })
            .collect::<Vec<_>>()
            .join(" ")
    })
}

/// Bodies of `<script>` elements without `src` (executable inline scripts).
fn inline_scripts(html: &str) -> impl Iterator<Item = &str> {
    let mut rest = html;
    std::iter::from_fn(move || {
        loop {
            let start = rest.find("<script")?;
            let after = &rest[start..];
            let tag_end = after.find('>')?;
            let tag = &after[..tag_end];
            let body_start = start + tag_end + 1;
            let close = rest[body_start..].find("</script>")?;
            let body = &rest[body_start..body_start + close];
            rest = &rest[body_start + close + 9..];
            if !tag.contains(" src=") && !tag.contains("application/json") {
                return Some(body);
            }
        }
    })
}

/// CSP for the page served by `filia serve`.
pub(crate) fn server_csp() -> String {
    format!(
        "default-src 'none'; script-src {}; style-src 'self' 'unsafe-inline'; img-src 'self' data:; \
         connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
        script_hashes()
    )
}

/// CSP for the offline export: no network access at all.
pub(crate) fn export_csp() -> String {
    format!(
        "default-src 'none'; script-src {}; style-src 'unsafe-inline'; img-src data:; \
         connect-src 'none'; base-uri 'none'; form-action 'none'",
        script_hashes()
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_inline_scripts_only() {
        let html = r#"<script>a()</script><script src="x.js"></script><script type="module" crossorigin>b()</script><script type="application/json">{}</script>"#;
        assert_eq!(inline_scripts(html).collect::<Vec<_>>(), vec!["a()", "b()"]);
    }

    #[test]
    fn embedded_page_has_hashed_scripts() {
        let h = script_hashes();
        assert!(h.starts_with("'sha256-"), "{h}");
        assert_eq!(
            h.matches("sha256-").count(),
            2,
            "theme bootstrap + app bundle"
        );
        assert!(!INDEX_HTML.contains("http://") || !INDEX_HTML.contains("<script src=\"http"));
    }
}
