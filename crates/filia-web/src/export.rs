//! Self-contained offline HTML: the UI page with the report data embedded.

use crate::page::{INDEX_HTML, export_csp};
use filia_store::view::Snapshot;

/// Returns one HTML document containing the UI and `snapshot`; opens from
/// `file://` without a server and never touches the network (CSP `connect-src 'none'`).
pub fn export_html(snapshot: &Snapshot) -> String {
    let json = serde_json::to_string(snapshot).expect("snapshot serializes");
    // `<` only occurs inside JSON strings, where `\u003c` is equivalent; this makes
    // `</script>` or `<!--` in file names harmless inside the script element.
    let json = json.replace('<', "\\u003c");
    // inserted right after the opening <head>, which precedes every script
    let head = format!(
        "<head>\n    <meta http-equiv=\"Content-Security-Policy\" content=\"{}\" />\n    \
         <script id=\"filia-data\" type=\"application/json\">{json}</script>",
        export_csp()
    );
    INDEX_HTML.replacen("<head>", &head, 1)
}
