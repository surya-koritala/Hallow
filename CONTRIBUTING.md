# Contributing to Hallow

Thank you for your interest in contributing to **Hallow**! We welcome bug reports, feature requests, connector packs, documentation improvements, and pull requests.

## Engineering Principles

Every change merged into `main` must uphold these non-negotiable standards:

- **`#![forbid(unsafe_code)]`**: Core Hallow forbids `unsafe` Rust across the crate. Zero C/C++ native build dependencies in default sources/destinations.
- **Zero-Allocation Hot Paths**: Avoid per-event heap allocations inside wire scanners, pipeline bytecode execution, PII scanning, Drain folding, and cardinality hashing.
- **High Test Coverage (`>= 95%`)**: `./scripts/check.sh` enforces `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, all unit & integration tests, and `>= 95%` line coverage via `cargo-llvm-cov`.
- **No Synthetic Secret Literals**: Never commit strings matching real cloud/API key prefixes (`AKIA...`, `AIza...`, `ghp_...`, `sk_live_...`, PEM private keys). Generate ephemeral test keys in memory or use RFC-safe fixtures (`alice@example.com`, `198.51.100.42`, `123-45-6789`).
- **Accurate Benchmarks**: Any performance claim must include reproducible benchmark scripts and raw hardware/cgroup measurements.

## Local Development Setup

### Prerequisites
- **Rust `1.97+`** (`rustup` automatically uses `rust-toolchain.toml`)
- **`cargo-llvm-cov`** (`cargo install cargo-llvm-cov`) for the coverage gate
- **Node.js `22+`** (only required if modifying the embedded Web Console under `ui/`)

### Running Checks Locally

```bash
# Full Rust quality, lint, test, and >= 95% coverage gate
./scripts/check.sh

# Validate example production config
cargo run -- validate -c deploy/hallow.example.toml

# Run the standalone node (Web Console at http://127.0.0.1:9090)
cargo run -- run -c deploy/hallow.example.toml

# Run the Fleet Leader (Web Console at http://127.0.0.1:9095)
cargo run -- leader --bind 127.0.0.1:9095 --data-dir /tmp/hallow-leader
```

### Developing the Embedded Web Console (`ui/`)

The Web Console is built with SolidJS + TypeScript and embedded directly into the Rust binary via `include_bytes!` (zero Node.js runtime in production).

```bash
cd ui
npm ci
npm run typecheck
npm run build
```

> **Important:** Whenever you edit files under `ui/src/` or `ui/index.html`, run `npm run build` and commit the updated `ui/dist/` assets. CI checks that `ui/dist/` stays strictly in sync with `ui/src/`.

## Pull Request Workflow

1. Fork the repository and create a feature branch from `main` (e.g. `feat/my-connector` or `fix/syslog-framing`).
2. Keep commits focused with clear conventional commit titles (`feat(...)`, `fix(...)`, `docs(...)`, `chore(...)`).
3. Ensure `./scripts/check.sh` (and `cd ui && npm run typecheck && npm run build` if UI files changed) passes locally.
4. Open a Pull Request against `main` filling out the PR template checklist.
5. Wait for all CI checks (`rust-check`, `ui-check`, `packaging-check`) to pass before merge.

Contributions are under the license of the part that they change, see [LICENSING.md](LICENSING.md). When you contribute, you also agree that the copyright holder of Hallow may license your contribution under other terms, such as a commercial license. You keep the copyright, and you confirm that the work is yours to give.

## Reporting Issues

- For bugs, use the **Bug Report** issue template and include your Hallow version (`hallow --version`), OS/arch, config snippet (redacted), and minimal reproduction steps.
- For security vulnerabilities, **do not open a public issue** — follow [SECURITY.md](SECURITY.md).
