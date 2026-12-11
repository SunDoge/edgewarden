import { pbkdf2Sync } from "node:crypto";
import { expect, test } from "vitest";
import { createApiTestHarness } from "../test-support/api-harness";
import { createBackupRestoreFixture } from "../test-support/backup-restore-fixture";
import {
  hashPasswordServer,
  verifyLoginPassword,
  verifyPassword,
} from "./auth";

test("server password verifiers use independent salts and survive an email change", async () => {
  const input = "fixture-client-hash";
  const first = await hashPasswordServer(input);
  const second = await hashPasswordServer(input);
  expect(first).not.toBe(second);
  expect(await verifyPassword(input, first, "new@example.test")).toBe(true);
  expect(await verifyPassword("wrong", first, "new@example.test")).toBe(false);
});

test("legacy verifiers remain usable and raw values are limited to the password grant", async () => {
  const input = "fixture-legacy-client-hash";
  const email = "legacy@example.test";
  const legacy = `$s$${pbkdf2Sync(input, email, 100_000, 32, "sha256").toString("base64")}`;
  expect(await verifyPassword(input, legacy, email)).toBe(true);
  expect(await verifyPassword(input, legacy, "different@example.test")).toBe(
    false,
  );
  expect(await verifyPassword(input, input, email)).toBe(false);
  expect(await verifyLoginPassword(input, input, email)).toBe(true);
  expect(await verifyLoginPassword("", "", email)).toBe(false);
});

test("a password login upgrades the legacy verifier stored in D1", async () => {
  const harness = await createApiTestHarness({
    adminPassword: "legacy-hash-fixture-admin",
    jwtSecret: "legacy-hash-fixture-signing-key-at-least-32-characters",
    dataEncryptionSecret:
      "legacy-hash-fixture-encryption-at-least-32-characters",
  });
  try {
    const clientHash = "legacy-fixture-client-hash";
    const { userId } = await createBackupRestoreFixture({
      database: harness.database,
      request: harness.request,
      masterPasswordHash: clientHash,
    });
    const stored = await harness.database
      .prepare("SELECT master_password_hash FROM users WHERE id = ?")
      .bind(userId)
      .first<string>("master_password_hash");
    expect(stored).toMatch(/^\$s\$2\$/);
    expect(
      await verifyPassword(clientHash, stored!, "changed@example.test"),
    ).toBe(true);
  } finally {
    await harness.dispose();
  }
});
