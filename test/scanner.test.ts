import { afterEach, describe, expect, test } from "bun:test";
import { rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { ScanCache } from "../src/cache.ts";
import { scanner } from "../src/scanner.ts";

const tempFiles: string[] = [];

function createTempDbPath(): string {
  const path = join(tmpdir(), `bsg-test-${crypto.randomUUID()}.db`);
  tempFiles.push(path, `${path}-wal`, `${path}-shm`);
  return path;
}

afterEach(() => {
  delete process.env.BUN_SECURITY_GUARD_CACHE_DB;
  delete process.env.BUN_SECURITY_GUARD_CACHE_TTL_SECONDS;
  for (const file of tempFiles.splice(0)) {
    rmSync(file, { force: true });
  }
});

describe("ScanCache", () => {
  test("stores and retrieves advisories within TTL", () => {
    const dbPath = createTempDbPath();
    const cache = new ScanCache(dbPath);
    try {
      const advisories: Bun.Security.Advisory[] = [
        {
          level: "fatal",
          package: "lodash",
          url: "https://osv.dev/vulnerability/GHSA-35jh-r3h4-6jhm",
          description: "[high] Command Injection in lodash",
        },
      ];

      expect(cache.get("lodash@4.17.20", 1_000)).toBeNull();
      cache.setMany([{ key: "lodash@4.17.20", advisories }], 1_000);
      expect(cache.get("lodash@4.17.20", 2_000)).toEqual(advisories);
    } finally {
      cache.close();
    }
  });

  test("expires entries past TTL", () => {
    process.env.BUN_SECURITY_GUARD_CACHE_TTL_SECONDS = "10";
    const dbPath = createTempDbPath();
    const cache = new ScanCache(dbPath);
    try {
      cache.setMany([{ key: "pkg@1.0.0", advisories: [] }], 1_000);
      expect(cache.get("pkg@1.0.0", 5_000)).toEqual([]);
      expect(cache.get("pkg@1.0.0", 12_000)).toBeNull();
    } finally {
      cache.close();
    }
  });
});

describe("scanner", () => {
  test("detects known vulnerabilities in lodash@4.17.20 and caches results", async () => {
    const dbPath = createTempDbPath();
    process.env.BUN_SECURITY_GUARD_CACHE_DB = dbPath;

    const packages: Bun.Security.Package[] = [
      {
        name: "lodash",
        version: "4.17.20",
        requestedRange: "^4.17.20",
        tarball: "https://registry.npmjs.org/lodash/-/lodash-4.17.20.tgz",
      },
      {
        name: "local-pkg",
        version: "file:./local-pkg",
        requestedRange: "file:./local-pkg",
        tarball: "",
      },
    ];

    const first = await scanner.scan({ packages });
    expect(first.length).toBeGreaterThan(0);
    expect(first.some((a) => a.package === "lodash" && a.level === "fatal")).toBe(true);

    // Second call should hit SQLite cache and return identical advisories
    const second = await scanner.scan({ packages });
    expect(second).toEqual(first);
  });
});
