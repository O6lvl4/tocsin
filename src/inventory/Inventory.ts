import { existsSync, readdirSync } from "node:fs";
import { resolve, basename } from "node:path";
import type { DependencyEntry, Ecosystem, Inventory as InventoryType } from "../core/types.js";
import { NpmParser } from "./parsers/NpmParser.js";
import { CargoParser } from "./parsers/CargoParser.js";

export interface LockfileParser {
  readonly ecosystem: Ecosystem;
  readonly lockfileName: string;
  parse(path: string): DependencyEntry[];
}

const PARSERS: LockfileParser[] = [
  new NpmParser(),
  new CargoParser(),
];

const LOCKFILE_NAMES = PARSERS.map((p) => p.lockfileName);

export function scanInventory(
  lockfiles?: string[],
  autoDetect = true,
  searchDir = "."
): InventoryType {
  const paths: string[] = [...(lockfiles ?? [])];

  if (autoDetect) {
    const dir = resolve(searchDir);
    if (existsSync(dir)) {
      try {
        const files = readdirSync(dir);
        for (const file of files) {
          if (LOCKFILE_NAMES.includes(file)) {
            const fullPath = resolve(dir, file);
            if (!paths.includes(fullPath)) {
              paths.push(fullPath);
            }
          }
        }
      } catch {
        // Permission error, skip
      }
    }
  }

  const entries: DependencyEntry[] = [];
  const ecosystems = new Set<Ecosystem>();

  for (const path of paths) {
    const absPath = resolve(path);
    if (!existsSync(absPath)) continue;

    const fileName = basename(absPath);
    const parser = PARSERS.find((p) => p.lockfileName === fileName);
    if (!parser) continue;

    try {
      const parsed = parser.parse(absPath);
      entries.push(...parsed);
      ecosystems.add(parser.ecosystem);
    } catch (err) {
      console.error(
        `Failed to parse ${absPath}: ${err instanceof Error ? err.message : err}`
      );
    }
  }

  return {
    entries,
    ecosystems,
    scannedAt: new Date(),
    lockfiles: paths,
  };
}
