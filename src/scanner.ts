import { ScanCache, type CacheEntry } from "./cache.ts";
import {
  extractSeverity,
  extractUrl,
  queryOsvBatch,
  type OsvVulnerability,
  type Severity,
} from "./osv.ts";

const SEVERITY_RANK: Record<Severity, number> = {
  info: 0,
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
};

function getFatalThreshold(): Severity {
  const raw = process.env.BUN_SECURITY_GUARD_FAIL_ON?.toLowerCase();
  if (raw === "critical" || raw === "high" || raw === "medium" || raw === "low") {
    return raw;
  }
  return "high";
}

function isRegistrySemver(version: string): boolean {
  return !/^(file:|link:|github:|git\+|https?:|\.\/|\.\.\/)/.test(version);
}

function toAdvisory(
  pkgName: string,
  vuln: OsvVulnerability,
  fatalThreshold: Severity,
): Bun.Security.Advisory {
  const severity = extractSeverity(vuln);
  const level: Bun.Security.Advisory["level"] =
    SEVERITY_RANK[severity] >= SEVERITY_RANK[fatalThreshold] ? "fatal" : "warn";

  const cves = vuln.aliases?.filter((a) => a.startsWith("CVE-")) ?? [];
  const cveSuffix = cves.length > 0 ? ` (${cves.join(", ")})` : "";
  const title = vuln.summary ?? vuln.id;

  return {
    level,
    package: pkgName,
    url: extractUrl(vuln),
    description: `[${severity}] ${title}${cveSuffix}`,
  };
}

export const scanner: Bun.Security.Scanner = {
  version: "1",
  async scan({ packages }) {
    const cache = new ScanCache();
    try {
      const advisories: Bun.Security.Advisory[] = [];
      const uncached: Array<{ name: string; version: string; key: string }> = [];
      const seenKeys = new Set<string>();

      for (const pkg of packages) {
        if (!isRegistrySemver(pkg.version)) continue;

        const key = `${pkg.name}@${pkg.version}`;
        if (seenKeys.has(key)) continue;
        seenKeys.add(key);

        const cached = cache.get(key);
        if (cached !== null) {
          advisories.push(...cached);
        } else {
          uncached.push({ name: pkg.name, version: pkg.version, key });
        }
      }

      if (uncached.length === 0) {
        return advisories;
      }

      const vulnsByKey = await queryOsvBatch(uncached);
      const fatalThreshold = getFatalThreshold();
      const cacheEntries: CacheEntry[] = [];

      for (const item of uncached) {
        const vulns = vulnsByKey.get(item.key) ?? [];
        const pkgAdvisories = vulns.map((v) => toAdvisory(item.name, v, fatalThreshold));

        advisories.push(...pkgAdvisories);
        cacheEntries.push({ key: item.key, advisories: pkgAdvisories });
      }

      cache.setMany(cacheEntries);
      return advisories;
    } finally {
      cache.close();
    }
  },
};
