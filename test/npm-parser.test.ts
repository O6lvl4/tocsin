import { describe, it, expect } from "vitest";
import { NpmParser } from "../src/inventory/parsers/NpmParser.js";
import { writeFileSync, mkdtempSync, rmSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";

const parser = new NpmParser();

describe("NpmParser", () => {
  function withLockfile(lockfile: object, fn: (path: string) => void) {
    const dir = mkdtempSync(join(tmpdir(), "tocsin-test-"));
    const path = join(dir, "package-lock.json");
    writeFileSync(path, JSON.stringify(lockfile));
    try {
      fn(path);
    } finally {
      rmSync(dir, { recursive: true });
    }
  }

  it("should parse v3 lockfile and detect direct deps", () => {
    withLockfile(
      {
        lockfileVersion: 3,
        packages: {
          "": { name: "my-app", version: "1.0.0" },
          "node_modules/axios": { version: "1.7.0" },
          "node_modules/axios/node_modules/follow-redirects": { version: "1.15.0" },
        },
      },
      (path) => {
        const entries = parser.parse(path);
        expect(entries).toHaveLength(2);

        const axios = entries.find((e) => e.name === "axios")!;
        expect(axios.isDirect).toBe(true);
        expect(axios.version).toBe("1.7.0");

        const followRedirects = entries.find((e) => e.name === "follow-redirects")!;
        expect(followRedirects.isDirect).toBe(false);
      }
    );
  });

  it("should parse v1 lockfile", () => {
    withLockfile(
      {
        lockfileVersion: 1,
        dependencies: {
          lodash: {
            version: "4.17.21",
            dependencies: {
              "nested-dep": { version: "1.0.0" },
            },
          },
        },
      },
      (path) => {
        const entries = parser.parse(path);
        expect(entries).toHaveLength(2);

        const lodash = entries.find((e) => e.name === "lodash")!;
        expect(lodash.isDirect).toBe(true);

        const nested = entries.find((e) => e.name === "nested-dep")!;
        expect(nested.isDirect).toBe(false);
      }
    );
  });

  it("should handle scoped packages", () => {
    withLockfile(
      {
        lockfileVersion: 3,
        packages: {
          "": {},
          "node_modules/@tanstack/router": { version: "1.0.0" },
        },
      },
      (path) => {
        const entries = parser.parse(path);
        expect(entries[0].name).toBe("@tanstack/router");
        expect(entries[0].isDirect).toBe(true);
      }
    );
  });
});
