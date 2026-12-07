import { randomBytes } from "node:crypto";
import path from "node:path";
import {
  cloudflareTest,
  readD1Migrations,
} from "@cloudflare/vitest-pool-workers";
import { defineConfig } from "vitest/config";

export default defineConfig({
  plugins: [
    cloudflareTest(async () => ({
      wrangler: { configPath: "../../wrangler.jsonc" },
      miniflare: {
        bindings: {
          JWT_SECRET: randomBytes(32).toString("hex"),
          DATA_ENCRYPTION_SECRET: randomBytes(32).toString("hex"),
          TEST_MIGRATIONS: await readD1Migrations(
            path.resolve(import.meta.dirname, "migrations"),
          ),
        },
      },
    })),
  ],
  test: {
    include: ["src/**/*.worker.test.ts"],
  },
});
