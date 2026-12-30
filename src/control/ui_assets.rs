//! Embedded `SolidJS` + `TypeScript` Control Plane static web console assets
//! (`#![forbid(unsafe_code)]`, zero `Node.js` runtime in production). Fonts and artwork are embedded too,
//! so the console makes no request to any other site and works on closed networks.

const INDEX_HTML: &[u8] = include_bytes!("../../ui/dist/index.html");
const APP_JS: &[u8] = include_bytes!("../../ui/dist/assets/hallow-ui.js");
const APP_CSS: &[u8] = include_bytes!("../../ui/dist/assets/hallow-ui.css");
const LOGO_SVG: &[u8] = include_bytes!("../../docs/assets/hallow-mark.svg");
const RING_WEBP: &[u8] = include_bytes!("../../ui/dist/assets/ring.webp");
const SANS_WOFF2: &[u8] = include_bytes!("../../ui/dist/assets/mona-sans.woff2");
const MONO_WOFF2: &[u8] = include_bytes!("../../ui/dist/assets/martian-mono.woff2");

/// Resolve an embedded static asset path to `(content_type, bytes)`.
pub fn serve_ui_asset(path: &str) -> Option<(&'static str, &'static [u8])> {
    match path {
        "/" | "/index.html" => Some(("text/html; charset=utf-8", INDEX_HTML)),
        "/assets/hallow-ui.js" => Some(("text/javascript; charset=utf-8", APP_JS)),
        "/assets/hallow-ui.css" => Some(("text/css; charset=utf-8", APP_CSS)),
        "/assets/logo.svg" => Some(("image/svg+xml", LOGO_SVG)),
        "/assets/ring.webp" => Some(("image/webp", RING_WEBP)),
        "/assets/mona-sans.woff2" => Some(("font/woff2", SANS_WOFF2)),
        "/assets/martian-mono.woff2" => Some(("font/woff2", MONO_WOFF2)),
        _ => None,
    }
}

/// The scripts written inside the page, as sources for its content security policy.
pub fn inline_script_hashes() -> String {
    let page = String::from_utf8_lossy(INDEX_HTML);
    let mut out = String::new();
    for rest in page.split("<script>").skip(1) {
        if let Some((script, _)) = rest.split_once("</script>") {
            let hash = ring::digest::digest(&ring::digest::SHA256, script.as_bytes());
            out.push_str(" 'sha256-");
            out.push_str(&crate::kafka_auth::base64_encode(hash.as_ref()));
            out.push('\'');
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_page_may_run_only_its_own_scripts() {
        let page = std::str::from_utf8(INDEX_HTML).unwrap();
        let inline = page.matches("<script>").count();
        assert_eq!(inline_script_hashes().matches("'sha256-").count(), inline);
        assert_eq!(page.matches("<script").count(), inline + 1);
        assert!(!page.contains("onclick") && !page.contains("javascript:"));
    }

    #[test]
    fn ui_assets_serves_embedded_solidjs_bundle_and_rejects_unknown() {
        let (ct_html, html) = serve_ui_asset("/").unwrap();
        assert!(ct_html.contains("text/html"));
        assert!(
            std::str::from_utf8(html)
                .unwrap()
                .contains("/assets/hallow-ui.js")
        );

        let (ct_js, js) = serve_ui_asset("/assets/hallow-ui.js").unwrap();
        assert!(ct_js.contains("javascript"));
        assert!(js.len() > 1024);

        let (ct_css, css) = serve_ui_asset("/assets/hallow-ui.css").unwrap();
        assert!(ct_css.contains("text/css"));
        assert!(css.len() > 512);

        let (ct_svg, svg) = serve_ui_asset("/assets/logo.svg").unwrap();
        assert_eq!(ct_svg, "image/svg+xml");
        assert!(std::str::from_utf8(svg).unwrap().contains("<svg"));

        // Every file the page asks for is embedded, and nothing is loaded from another site.
        for text in [html, js, css] {
            let text = std::str::from_utf8(text).unwrap();
            assert!(!text.contains("fonts.googleapis.com"));
            for tail in text.split("/assets/").skip(1) {
                let end = tail
                    .find(|c: char| !(c.is_ascii_alphanumeric() || "-_.".contains(c)))
                    .unwrap_or(tail.len());
                let path = format!("/assets/{}", &tail[..end]);
                assert!(serve_ui_asset(&path).is_some(), "not embedded: {path}");
            }
        }
        for path in ["/assets/mona-sans.woff2", "/assets/martian-mono.woff2"] {
            assert!(serve_ui_asset(path).unwrap().1.starts_with(b"wOF2"));
        }

        assert!(serve_ui_asset("/nonexistent.bin").is_none());
    }
}
