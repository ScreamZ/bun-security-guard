# bun-security-guard

A fast, zero-runtime-dependency [Bun Security Scanner](https://bun.com/docs/pm/security-scanner-api) backed by the [OSV](https://osv.dev) vulnerability database and a local SQLite cache.

## Why?

Bun already ships strong supply-chain defaults (blocking arbitrary `postinstall` scripts and supporting `minimumReleaseAge` in `bunfig.toml`), plus a native **Security Scanner API** that inspects packages *before* installation.

`bun-security-guard` fills the vulnerability-checking gap globally across all your projects:

- **Zero runtime dependencies** — uses Bun's native `fetch()` and `bun:sqlite` for instant startup on every `bun install` / `bun add`.
- **SQLite cache (WAL mode)** — caches scan results per `name@version` (6h default TTL) so repeated installs are near-instant.
- **Batch OSV lookups** — queries `https://api.osv.dev/v1/querybatch` (up to 1,000 packages per request) and fetches full details only for packages with advisories.
- **Configurable severity threshold** — blocks `high` and `critical` vulnerabilities by default (`fatal`), while surfacing `low`/`medium` as `warn`.

## Installation & Global Setup

Clone the repository next to your global `~/.bunfig.toml`:

```bash
git clone https://github.com/ScreamZ/bun-security-guard.git ~/.bun-security-guard
cd ~/.bun-security-guard
bun install --production
```

Then enable it globally in `~/.bunfig.toml`:

```toml
[install]
# Recommended alongside the scanner to block freshly published compromised packages
minimumReleaseAge = 259200 # 3 days in seconds

[install.security]
scanner = "/Users/<your-username>/.bun-security-guard/src/scanner.ts"
```

> **Note:** Replace `<your-username>` with your actual home directory (or use the full absolute path, e.g. `/Users/screamz/.bun-security-guard/src/scanner.ts`).

## Configuration

All options are controlled via environment variables:

| Variable | Default | Description |
| --- | --- | --- |
| `BUN_SECURITY_GUARD_FAIL_ON` | `high` | Minimum severity that triggers a `fatal` advisory (`low`, `medium`, `high`, `critical`). |
| `BUN_SECURITY_GUARD_CACHE_TTL_SECONDS` | `21600` (6h) | Cache TTL in seconds. Set to `0` to disable caching. |
| `BUN_SECURITY_GUARD_CACHE_DB` | `~/.bun-security-guard/cache.db` | Custom path for the SQLite cache file. |

## How It Works

1. Bun invokes `scanner.scan({ packages })` during `bun install`, `bun add`, `bun update`, etc.
2. Non-registry specifiers (`file:`, `link:`, `github:`, etc.) are skipped; registry packages are deduplicated by `name@version`.
3. Each `name@version` is checked against the local SQLite `package_cache` table.
4. Only uncached packages are sent in batches to OSV (`/v1/querybatch`).
5. Advisory details are fetched (`/v1/vulns/{id}`) for any flagged package, mapped to `fatal` or `warn`, and persisted to SQLite (including clean `[]` results).

## Development

```bash
bun run typecheck
bun test
```

See [ROADMAP.md](./ROADMAP.md) for architectural notes and planned security layers (AST analysis with `@nodesecure/js-x-ray`, provenance checks, allowlists, and more).

## License

MIT
