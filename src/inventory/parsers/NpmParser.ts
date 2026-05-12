import { readFileSync } from "node:fs";
import type { DependencyEntry, Ecosystem } from "../../core/types.js";
import type { LockfileParser } from "../Inventory.js";

export class NpmParser implements LockfileParser {
  readonly ecosystem: Ecosystem = "npm";
  readonly lockfileName = "package-lock.json";

  parse(path: string): DependencyEntry[] {
    const raw = readFileSync(path, "utf-8");
    const lockfile = JSON.parse(raw) as NpmLockfile;
    const entries: DependencyEntry[] = [];

    if (lockfile.lockfileVersion === 3 || lockfile.lockfileVersion === 2) {
      // v2/v3: packages field (flat map)
      if (lockfile.packages) {
        for (const [key, pkg] of Object.entries(lockfile.packages)) {
          if (key === "") continue; // root package
          const name = extractPackageName(key);
          if (!name) continue;

          entries.push({
            name,
            version: pkg.version ?? "unknown",
            ecosystem: this.ecosystem,
            // Direct deps: "node_modules/pkg" (one level). Transitive: "node_modules/a/node_modules/b"
            isDirect: key.split("node_modules/").length === 2,
            lockfilePath: path,
          });
        }
      }
    } else if (lockfile.dependencies) {
      // v1: nested dependencies
      parseDepsV1(lockfile.dependencies, entries, path, true);
    }

    return entries;
  }
}

function extractPackageName(key: string): string | undefined {
  // "node_modules/@scope/name" -> "@scope/name"
  // "node_modules/name" -> "name"
  const match = key.match(/node_modules\/(.+)$/);
  if (!match) return undefined;
  // Handle nested: "node_modules/a/node_modules/b" -> "b"
  const parts = match[1].split("/node_modules/");
  return parts[parts.length - 1];
}

function parseDepsV1(
  deps: Record<string, NpmDependencyV1>,
  entries: DependencyEntry[],
  lockfilePath: string,
  isDirect: boolean
): void {
  for (const [name, dep] of Object.entries(deps)) {
    entries.push({
      name,
      version: dep.version,
      ecosystem: "npm",
      isDirect,
      lockfilePath,
    });

    if (dep.dependencies) {
      parseDepsV1(dep.dependencies, entries, lockfilePath, false);
    }
  }
}

interface NpmLockfile {
  lockfileVersion?: number;
  packages?: Record<string, { version?: string }>;
  dependencies?: Record<string, NpmDependencyV1>;
}

interface NpmDependencyV1 {
  version: string;
  dependencies?: Record<string, NpmDependencyV1>;
}
