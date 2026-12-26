# Security Policy

## Supported Versions

Hallow is currently in pre-1.0 active development (`0.x`). Security fixes are applied to `main` and released on the latest minor version.

| Version | Supported |
| :--- | :--- |
| Latest `0.x` release (`>= 0.11.0`) | Yes |
| Older `0.x` releases | Upgrade to latest |

## Reporting a Vulnerability

**Please do not report security vulnerabilities through public GitHub issues.**

Instead, please report them privately using **GitHub Security Advisories**:
1. Navigate to the **Security** tab of https://github.com/surya-koritala/Hallow
2. Click **Report a vulnerability**
3. Provide:
   - Affected component (e.g. wire parser, PII redactor, TLS/mTLS, Control Plane RBAC/JWT, Web Console)
   - Version (`hallow --version`) and OS/architecture
   - Minimal reproduction payload or configuration
   - Potential impact assessment

We aim to acknowledge reports within **48 hours** and provide a remediation timeline or patch within **7 days** for critical/high-severity findings.

## Security Architecture & Guarantees

- **Memory Safety:** `#![forbid(unsafe_code)]` across the `hallow` crate, eliminating buffer overflows and use-after-free bugs in untrusted network/wire parsers. Note: the default build links native C/assembly dependencies via `zstd-sys`, `libmimalloc-sys`, `ring`, and `aws-lc-sys`.
- **Bounded Resources:** Strict `max_request_bytes`, `max_decompressed_bytes` (decompression-bomb protection), bounded arenas, bounded queue byte budgets, and linear-time regex execution (`regex-automata`) preventing ReDoS.
- **Cryptography:** Rust TLS 1.3/mTLS (`rustls` + `ring`, or optional `--features fips` via `aws-lc-rs`), HMAC-SHA256 signed Fleet bundles, constant-time token comparison, SHA-256 hash-chained audit logs, and NIST SP 800-38G FF1 format-preserving PII encryption.
- **Minimal Container Surface:** Static `musl` binary packaged on `gcr.io/distroless/static-debian12:nonroot` (no shell, no package manager, non-root UID `65532`).
