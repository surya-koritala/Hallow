//! Embedded `SolidJS` + `TypeScript` Control Plane static web console assets
//! (`#![forbid(unsafe_code)]`, zero `Node.js` runtime in production, ~28.8 KB gzipped total).

const INDEX_HTML: &[u8] = include_bytes!("../../ui/dist/index.html");
const APP_JS: &[u8] = include_bytes!("../../ui/dist/assets/hallow-ui.js");
const APP_CSS: &[u8] = include_bytes!("../../ui/dist/assets/hallow-ui.css");
const LOGO_SVG: &[u8] = include_bytes!("../../docs/assets/hallow-mark.svg");

/// Resolve an embedded static asset path to `(content_type, bytes)`.
pub fn serve_ui_asset(path: &str) -> Option<(&'static str, &'static [u8])> {
    match path {
        "/" | "/index.html" => Some(("text/html; charset=utf-8", INDEX_HTML)),
        "/assets/hallow-ui.js" => Some(("text/javascript; charset=utf-8", APP_JS)),
        "/assets/hallow-ui.css" => Some(("text/css; charset=utf-8", APP_CSS)),
        "/assets/logo.svg" => Some(("image/svg+xml", LOGO_SVG)),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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

        assert!(serve_ui_asset("/nonexistent.bin").is_none());
    }
}
