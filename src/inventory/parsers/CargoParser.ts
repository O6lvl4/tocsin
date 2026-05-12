import { readFileSync } from "node:fs";
import type { DependencyEntry, Ecosystem } from "../../core/types.js";
import type { LockfileParser } from "../Inventory.js";

export class CargoParser implements LockfileParser {
  readonly ecosystem: Ecosystem = "cargo";
  readonly lockfileName = "Cargo.lock";

  parse(path: string): DependencyEntry[] {
    const raw = readFileSync(path, "utf-8");
    const entries: DependencyEntry[] = [];

    // Cargo.lock is TOML — parse [[package]] blocks manually
    // to avoid a TOML dependency
    const packageBlocks = raw.split(/\n\[\[package\]\]\n/).slice(1);

    for (const block of packageBlocks) {
      const name = extractField(block, "name");
      const version = extractField(block, "version");
      const source = extractField(block, "source");

      if (!name || !version) continue;

      // Packages from crates.io have source = "registry+..."
      // Local/path dependencies don't have source or have source = "path+..."
      const isFromRegistry =
        source?.startsWith("registry+") ?? false;

      entries.push({
        name,
        version,
        ecosystem: this.ecosystem,
        isDirect: false, // Cargo.lock doesn't distinguish; would need Cargo.toml
        lockfilePath: path,
      });
    }

    return entries;
  }
}

function extractField(block: string, field: string): string | undefined {
  const regex = new RegExp(`^${field}\\s*=\\s*"([^"]*)"`, "m");
  const match = block.match(regex);
  return match?.[1];
}
