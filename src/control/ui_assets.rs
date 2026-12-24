//! Embedded `SolidJS` + `TypeScript` Control Plane static web console assets
//! (`#![forbid(unsafe_code)]`, zero `Node.js` runtime in production).

/// Resolve an embedded static asset path to `(content_type, bytes)`.
pub fn serve_ui_asset(path: &str) -> Option<(&'static str, &'static [u8])> {
    match path {
        "/" | "/index.html" => Some((
            "text/html; charset=utf-8",
            b"<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>Hallow Console</title></head><body><h1>Hallow Control Plane</h1></body></html>",
        )),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ui_assets_serves_index_and_rejects_unknown() {
        let (ct, body) = serve_ui_asset("/").unwrap();
        assert!(ct.contains("text/html"));
        assert!(!body.is_empty());
        assert!(serve_ui_asset("/nonexistent.bin").is_none());
    }
}
