# Architecture Analysis & Roadmap

This document captures the design decisions behind `v0.1.0` of `bun-security-guard` and outlines future improvements.

## Why v0.1.0 Queries OSV Directly

During initial prototyping, we tested `@nodesecure/vulnera` (the NodeSecure vulnerability strategy package) under Bun `1.4.4`:

- `@nodesecure/vulnera` depends on `@openally/httpie`, which imports `undici` and calls `new Agent().compose(interceptors.redirect())` at module load time.
- Bun's built-in `undici` compatibility layer does not implement `Agent.prototype.compose`, causing an immediate `TypeError` on import.
- Pulling `@nodesecure/vulnera` also installed ~279 transitive packages, adding unnecessary startup overhead to every `bun install`.

Because Bun's `Security.Scanner` runs inline on every package manager invocation, **startup latency and runtime reliability** matter most. Calling `https://api.osv.dev/v1/querybatch` directly with Bun's native `fetch()` gives us the exact same OSV intelligence with **zero runtime dependencies**.

---

## Planned Improvements

### 1. Static AST Malware Analysis (`@nodesecure/js-x-ray`)
OSV only catches **known** vulnerabilities (CVEs / GHSA). A brand-new malicious package published to npm won't have a CVE yet.

- Bun provides `pkg.tarball` (the exact `.tgz` URL or local path) in `scan({ packages })`.
- Future versions can download/extract tarballs in memory for newly added packages and run `@nodesecure/js-x-ray` (`AstAnalyser`) to detect:
  - Code obfuscation (`obfuscator.io`, `jjencode`, etc.)
  - Suspicious `eval()` / `new Function()` usage
  - `process.env` serialization or exfiltration patterns
  - Hardcoded IPs / suspicious network calls
- **Calibration challenge:** `js-x-ray` produces legitimate warnings in many popular libraries (bundlers, test runners, CLIs). We will need a clear severity mapping:
  - `fatal`: obfuscated code or high-confidence exfiltration patterns
  - `warn` (or filtered): noisy/common AST patterns

### 2. CVSS Score Fallback
Currently, `extractSeverity()` relies on `database_specific.severity` and defaults to `medium` if absent. Some OSV records only provide a `severity[].score` CVSS v3/v4 vector string (e.g. `CVSS:3.1/AV:N/AC:L/...`). Adding a lightweight CVSS base-score parser will ensure those advisories are accurately classified as `high` or `critical`.

### 3. Offline / Network Resilience
Right now, if OSV is unreachable (offline or timeout), `queryOsvBatch()` throws. Future versions should support a configurable failure mode (`BUN_SECURITY_GUARD_OFFLINE_MODE=warn|fail|stale`):
- `warn`: emit a single `warn` advisory and allow interactive installs to proceed.
- `stale`: fall back to expired SQLite cache entries when offline.
- `fail`: strict mode for CI/CD.

### 4. Local Allowlist / Ignore Rules
Support an optional `~/.bun-security-guard/allowlist.json` (or `.toml`) to ignore specific false positives or accepted-risk CVEs, ideally with an `expiresAt` date and `reason` field.

### 5. Cache Maintenance & Eviction
Add a lightweight periodic cleanup (e.g. prune `package_cache` rows older than 30 days) so `cache.db` stays small over months of usage.

### 6. npm Provenance & Metadata Signals
Optionally query npm registry metadata for newly seen packages to check:
- Presence of npm provenance attestations (SLSA)
- Deprecated package flags
- Recent maintainer changes
