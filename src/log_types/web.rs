//! The parts of a web address and of a browser name.

use serde_json::{Map, Number, Value};

pub(super) fn parse_datadog_url(raw: &str, normalize_ending_slashes: bool) -> Map<String, Value> {
    let mut out = Map::new();
    let mut s = raw.trim();
    if s.is_empty() {
        return out;
    }

    // Split optional fragment `#...`
    if let Some((before, _frag)) = s.split_once('#') {
        s = before;
    }

    // Split optional query `?k=v&...`
    let query_part = if let Some((before, q)) = s.split_once('?') {
        s = before;
        Some(q)
    } else {
        None
    };

    // Parse optional scheme + authority `scheme://host[:port]/path`
    let path_str = if let Some((scheme, rest)) = s.split_once("://") {
        if !scheme.is_empty()
            && scheme
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
        {
            out.insert("scheme".to_owned(), Value::String(scheme.to_owned()));
            let (authority, path) = match rest.find('/') {
                Some(idx) => (&rest[..idx], &rest[idx..]),
                None => (rest, ""),
            };
            // Strip optional `user:pass@`
            let host_port = authority.rsplit_once('@').map_or(authority, |(_, hp)| hp);
            let (host, port) = split_host_port(host_port);
            if !host.is_empty() {
                out.insert("host".to_owned(), Value::String(host.to_ascii_lowercase()));
            }
            if let Some(p) = port {
                out.insert("port".to_owned(), Value::Number(Number::from(p)));
            }
            path
        } else {
            s
        }
    } else {
        s
    };

    if !path_str.is_empty() {
        let final_path = if normalize_ending_slashes && path_str.len() > 1 {
            path_str.trim_end_matches('/')
        } else {
            path_str
        };
        out.insert("path".to_owned(), Value::String(final_path.to_owned()));
    } else if out.contains_key("scheme") {
        out.insert("path".to_owned(), Value::String(String::new()));
    }

    if let Some(q) = query_part {
        let mut qmap = Map::new();
        for pair in q.split('&') {
            if pair.is_empty() {
                continue;
            }
            let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
            if !k.is_empty() {
                qmap.insert(k.to_owned(), Value::String(v.to_owned()));
            }
        }
        if !qmap.is_empty() {
            out.insert("queryString".to_owned(), Value::Object(qmap));
        }
    }

    out
}

pub(super) fn split_host_port(hp: &str) -> (&str, Option<i64>) {
    if let Some(bracket_end) = hp.strip_prefix('[').and_then(|r| r.find(']')) {
        let host = &hp[..=bracket_end + 1];
        let rest = &hp[bracket_end + 2..];
        let port = rest.strip_prefix(':').and_then(|p| p.parse::<i64>().ok());
        return (host, port);
    }
    if let Some((h, p)) = hp.rsplit_once(':')
        && let Ok(port) = p.parse::<i64>()
    {
        return (h, Some(port));
    }
    (hp, None)
}

pub(super) fn percent_decode_lossy(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        if bytes[i] == b'+' {
            out.push(b' ');
        } else {
            out.push(bytes[i]);
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub(super) const fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

pub(super) fn parse_user_agent(ua: &str) -> Map<String, Value> {
    let mut out = Map::new();
    let s = ua.trim();
    if s.is_empty() {
        return out;
    }

    let browser = parse_ua_browser(s);
    let os = parse_ua_os(s);
    let device = parse_ua_device(s, &browser, &os);

    out.insert("browser".to_owned(), Value::Object(browser));
    out.insert("device".to_owned(), Value::Object(device));
    out.insert("os".to_owned(), Value::Object(os));
    out
}

pub(super) fn parse_ua_browser(ua: &str) -> Map<String, Value> {
    let mut m = Map::new();
    if ua.contains("GoogleImageProxy") {
        m.insert(
            "family".to_owned(),
            Value::String("GmailImageProxy".to_owned()),
        );
        return m;
    }

    // Standard `uap-core` browser & bot families.
    let candidates: &[(&str, &str)] = &[
        ("Edg/", "Edge"),
        ("Edge/", "Edge"),
        ("OPR/", "Opera"),
        ("Opera/", "Opera"),
        ("Chrome/", "Chrome"),
        ("CriOS/", "Chrome Mobile iOS"),
        ("Firefox/", "Firefox"),
        ("FxiOS/", "Firefox iOS"),
        ("MSIE ", "IE"),
        ("curl/", "curl"),
        ("Wget/", "Wget"),
        ("Go-http-client/", "Go-http-client"),
        ("Googlebot/", "Googlebot"),
        ("bingbot/", "Bingbot"),
        ("facebookexternalhit/", "FacebookBot"),
        ("YandexAccessibilityBot/", "YandexAccessibilityBot"),
        ("Apache-HttpClient/", "Apache-HttpClient"),
        ("Microsoft-CryptoAPI/", "Microsoft-CryptoAPI"),
        ("insomnia/", "insomnia"),
    ];

    for &(prefix, family) in candidates {
        if let Some(pos) = ua.find(prefix) {
            m.insert("family".to_owned(), Value::String(family.to_owned()));
            let ver = extract_version_token(&ua[pos + prefix.len()..]);
            insert_version_parts(&mut m, ver);
            return m;
        }
    }

    if let Some(pos) = ua.find("python-requests/") {
        m.insert(
            "family".to_owned(),
            Value::String("Python Requests".to_owned()),
        );
        let ver = extract_version_token(&ua[pos + 16..]);
        let parts: Vec<&str> = ver.split('.').filter(|p| !p.is_empty()).collect();
        if let Some(&v) = parts.first() {
            m.insert("major".to_owned(), Value::String(v.to_owned()));
        }
        if let Some(&v) = parts.get(1) {
            m.insert("minor".to_owned(), Value::String(v.to_owned()));
        }
        return m;
    }

    if let Some(pos) = ua.find("Java/") {
        m.insert("family".to_owned(), Value::String("Java".to_owned()));
        let ver = extract_version_token(&ua[pos + 5..]);
        // `uap-core` maps `Java/1.8.0_181` -> major="8", minor="0", patch="181".
        let normalized = ver.strip_prefix("1.").unwrap_or(ver).replace('_', ".");
        insert_version_parts(&mut m, &normalized);
        return m;
    }

    if ua.contains("Mediatoolkitbot") {
        m.insert(
            "family".to_owned(),
            Value::String("Mediatoolkitbot".to_owned()),
        );
        return m;
    }

    if ua.contains("Safari/") {
        m.insert("family".to_owned(), Value::String("Safari".to_owned()));
        if let Some(pos) = ua.find("Version/") {
            let ver = extract_version_token(&ua[pos + 8..]);
            insert_version_parts(&mut m, ver);
        }
        return m;
    }

    if ua.contains("Trident/")
        && let Some(pos) = ua.find("rv:")
    {
        m.insert("family".to_owned(), Value::String("IE".to_owned()));
        let ver = extract_version_token(&ua[pos + 3..]);
        insert_version_parts(&mut m, ver);
        return m;
    }

    m.insert("family".to_owned(), Value::String("Other".to_owned()));
    m
}

pub(super) fn parse_ua_os(ua: &str) -> Map<String, Value> {
    let mut m = Map::new();
    if let Some(pos) = ua.find("iPhone OS ").or_else(|| ua.find("CPU OS ")) {
        let offset = if ua[pos..].starts_with("iPhone OS ") {
            10
        } else {
            7
        };
        m.insert("family".to_owned(), Value::String("iOS".to_owned()));
        let ver = extract_version_token(&ua[pos + offset..]).replace('_', ".");
        insert_version_parts(&mut m, &ver);
        return m;
    }
    if let Some(pos) = ua.find("Mac OS X ") {
        m.insert("family".to_owned(), Value::String("Mac OS X".to_owned()));
        let ver = extract_version_token(&ua[pos + 9..]).replace('_', ".");
        insert_version_parts(&mut m, &ver);
        return m;
    }
    if let Some(pos) = ua.find("Android ") {
        m.insert("family".to_owned(), Value::String("Android".to_owned()));
        let ver = extract_version_token(&ua[pos + 8..]);
        insert_version_parts(&mut m, ver);
        return m;
    }
    if let Some(pos) = ua.find("Windows NT ") {
        m.insert("family".to_owned(), Value::String("Windows".to_owned()));
        let ver = extract_version_token(&ua[pos + 11..]);
        let major = match ver {
            "10.0" => "10",
            "6.3" => "8.1",
            "6.2" => "8",
            "6.1" => "7",
            "6.0" => "Vista",
            "5.1" | "5.2" => "XP",
            other => other,
        };
        if !major.is_empty() {
            m.insert("major".to_owned(), Value::String(major.to_owned()));
        }
        return m;
    }
    if ua.contains("Windows 2000") || ua.contains("Windows+2000") {
        m.insert("family".to_owned(), Value::String("Windows".to_owned()));
        m.insert("major".to_owned(), Value::String("2000".to_owned()));
        return m;
    }
    if ua.contains("Win95") || ua.contains("Windows 95") {
        m.insert("family".to_owned(), Value::String("Windows".to_owned()));
        m.insert("major".to_owned(), Value::String("95".to_owned()));
        return m;
    }
    if ua.contains("Win98") || ua.contains("Windows 98") {
        m.insert("family".to_owned(), Value::String("Windows".to_owned()));
        m.insert("major".to_owned(), Value::String("98".to_owned()));
        return m;
    }
    if ua.contains("Ubuntu") {
        m.insert("family".to_owned(), Value::String("Ubuntu".to_owned()));
        return m;
    }
    if ua.contains("Linux") || ua.to_ascii_lowercase().contains("(linux/") {
        m.insert("family".to_owned(), Value::String("Linux".to_owned()));
        return m;
    }
    if ua.contains("Windows") {
        m.insert("family".to_owned(), Value::String("Windows".to_owned()));
        return m;
    }
    m.insert("family".to_owned(), Value::String("Other".to_owned()));
    m
}

pub(super) fn parse_ua_device(
    ua: &str,
    browser: &Map<String, Value>,
    os: &Map<String, Value>,
) -> Map<String, Value> {
    let mut m = Map::new();
    let ua_lower = ua.to_ascii_lowercase();
    let browser_family = browser.get("family").and_then(Value::as_str).unwrap_or("");
    let is_spider = ua_lower.contains("bot")
        || ua_lower.contains("spider")
        || ua_lower.contains("crawl")
        || ua_lower.contains("facebookexternalhit")
        || matches!(
            browser_family,
            "FacebookBot" | "YandexAccessibilityBot" | "Mediatoolkitbot" | "Java"
        );
    if is_spider {
        m.insert("brand".to_owned(), Value::String("Spider".to_owned()));
        m.insert("category".to_owned(), Value::String("Bot".to_owned()));
        m.insert("family".to_owned(), Value::String("Spider".to_owned()));
        m.insert("model".to_owned(), Value::String("Desktop".to_owned()));
        return m;
    }
    if ua.contains("iPhone") {
        m.insert("brand".to_owned(), Value::String("Apple".to_owned()));
        m.insert("category".to_owned(), Value::String("Mobile".to_owned()));
        m.insert("family".to_owned(), Value::String("iPhone".to_owned()));
        m.insert("model".to_owned(), Value::String("iPhone".to_owned()));
        return m;
    }
    if ua.contains("iPad") {
        m.insert("brand".to_owned(), Value::String("Apple".to_owned()));
        m.insert("category".to_owned(), Value::String("Tablet".to_owned()));
        m.insert("family".to_owned(), Value::String("iPad".to_owned()));
        m.insert("model".to_owned(), Value::String("iPad".to_owned()));
        return m;
    }
    if ua.contains("Macintosh") || os.get("family").and_then(Value::as_str) == Some("Mac OS X") {
        m.insert("brand".to_owned(), Value::String("Apple".to_owned()));
        m.insert("category".to_owned(), Value::String("Desktop".to_owned()));
        m.insert("family".to_owned(), Value::String("Mac".to_owned()));
        m.insert("model".to_owned(), Value::String("Mac".to_owned()));
        return m;
    }
    if ua.contains("Mobile") || os.get("family").and_then(Value::as_str) == Some("Android") {
        m.insert("category".to_owned(), Value::String("Mobile".to_owned()));
        m.insert("family".to_owned(), Value::String("Other".to_owned()));
        return m;
    }
    if matches!(
        os.get("family").and_then(Value::as_str),
        Some("Linux" | "Ubuntu" | "Windows")
    ) {
        m.insert("category".to_owned(), Value::String("Desktop".to_owned()));
        m.insert("family".to_owned(), Value::String("Other".to_owned()));
        return m;
    }
    m.insert("category".to_owned(), Value::String("Other".to_owned()));
    m.insert("family".to_owned(), Value::String("Other".to_owned()));
    m
}

pub(super) fn extract_version_token(s: &str) -> &str {
    let end = s
        .find(|c: char| !(c.is_ascii_digit() || c == '.' || c == '_'))
        .unwrap_or(s.len());
    &s[..end]
}

pub(super) fn insert_version_parts(m: &mut Map<String, Value>, ver: &str) {
    let parts: Vec<&str> = ver.split('.').filter(|p| !p.is_empty()).collect();
    if let Some(&v) = parts.first() {
        m.insert("major".to_owned(), Value::String(v.to_owned()));
    }
    if let Some(&v) = parts.get(1) {
        m.insert("minor".to_owned(), Value::String(v.to_owned()));
    }
    if let Some(&v) = parts.get(2) {
        m.insert("patch".to_owned(), Value::String(v.to_owned()));
    }
    if let Some(&v) = parts.get(3) {
        m.insert("patch_minor".to_owned(), Value::String(v.to_owned()));
    }
}
