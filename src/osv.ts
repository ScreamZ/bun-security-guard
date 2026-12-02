const OSV_API = "https://api.osv.dev/v1";
const BATCH_SIZE = 1000;

export type Severity = "info" | "low" | "medium" | "high" | "critical";

export interface OsvQueryPackage {
  name: string;
  version: string;
}

interface OsvBatchResponse {
  results?: Array<{
    vulns?: Array<{ id: string; modified?: string }>;
  }>;
}

export interface OsvVulnerability {
  id: string;
  summary?: string;
  details?: string;
  aliases?: string[];
  severity?: Array<{ type: string; score: string }>;
  database_specific?: {
    severity?: string;
    [key: string]: unknown;
  };
  references?: Array<{ type: string; url: string }>;
}

export function extractSeverity(vuln: OsvVulnerability): Severity {
  const dbSeverity = vuln.database_specific?.severity?.toLowerCase();
  if (
    dbSeverity === "critical" ||
    dbSeverity === "high" ||
    dbSeverity === "medium" ||
    dbSeverity === "low" ||
    dbSeverity === "info"
  ) {
    return dbSeverity;
  }
  if (dbSeverity === "moderate") return "medium";

  return "medium";
}

export function extractUrl(vuln: OsvVulnerability): string {
  const advisoryRef = vuln.references?.find((r) => r.type === "ADVISORY")?.url;
  return advisoryRef ?? `https://osv.dev/vulnerability/${vuln.id}`;
}

export async function queryOsvBatch(
  packages: OsvQueryPackage[],
): Promise<Map<string, OsvVulnerability[]>> {
  const byPackageKey = new Map<string, OsvVulnerability[]>();
  if (packages.length === 0) return byPackageKey;

  const vulnIdsByKey = new Map<string, string[]>();
  const uniqueIds = new Set<string>();

  for (let i = 0; i < packages.length; i += BATCH_SIZE) {
    const chunk = packages.slice(i, i + BATCH_SIZE);
    const res = await fetch(`${OSV_API}/querybatch`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        queries: chunk.map((pkg) => ({
          version: pkg.version,
          package: { name: pkg.name, ecosystem: "npm" },
        })),
      }),
    });

    if (!res.ok) {
      throw new Error(`OSV querybatch failed with HTTP ${res.status}`);
    }

    const data = (await res.json()) as OsvBatchResponse;
    const results = data.results ?? [];

    for (let j = 0; j < chunk.length; j++) {
      const pkg = chunk[j]!;
      const key = `${pkg.name}@${pkg.version}`;
      const ids = results[j]?.vulns?.map((v) => v.id) ?? [];
      if (ids.length > 0) {
        vulnIdsByKey.set(key, ids);
        for (const id of ids) uniqueIds.add(id);
      }
    }
  }

  if (uniqueIds.size === 0) return byPackageKey;

  const detailsById = new Map<string, OsvVulnerability>();
  await Promise.all(
    Array.from(uniqueIds).map(async (id) => {
      const res = await fetch(`${OSV_API}/vulns/${encodeURIComponent(id)}`);
      if (res.ok) {
        detailsById.set(id, (await res.json()) as OsvVulnerability);
      } else {
        detailsById.set(id, { id });
      }
    }),
  );

  for (const [key, ids] of vulnIdsByKey) {
    byPackageKey.set(
      key,
      ids.map((id) => detailsById.get(id) ?? { id }),
    );
  }

  return byPackageKey;
}
