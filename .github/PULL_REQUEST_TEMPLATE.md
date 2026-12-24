## Summary

<!-- Briefly describe what this PR changes and why. -->

## Type of Change

- [ ] Bug fix
- [ ] New feature / connector / pack
- [ ] Performance optimization
- [ ] Documentation / packaging / CI

## Verification Checklist

- [ ] `./scripts/check.sh` passes locally (`cargo fmt --check`, `clippy -D warnings`, all tests, `>= 95%` line coverage)
- [ ] Zero `unsafe` code added in core Hallow (`#![forbid(unsafe_code)]`)
- [ ] Zero synthetic secret literals or hardcoded credentials committed
- [ ] If `ui/src/` changed: ran `cd ui && npm run typecheck && npm run build` and committed `ui/dist/`
- [ ] Updated `README.md`, `deploy/hallow.example.toml`, or `CHANGELOG.md` if user-facing behavior changed
