import * as OTPAuth from "otpauth";
import { afterAll, beforeAll, expect, test, vi } from "vitest";
import { encryptCredential } from "./services/credential-protection";
import { D1Dialect } from "./services/db/d1-dialect";
import {
  type ApiTestHarness,
  createApiTestHarness,
  expectJson,
} from "./test-support/api-harness";
import { createBackupRestoreFixture } from "./test-support/backup-restore-fixture";
import { serializeYubikeyConfig } from "./utils/yubico";

const masterPasswordHash = "authenticator-fixture-password";
const encryptionSecret = "authenticator-fixture-encryption";
const fixtureRecoveryCode = "A1B2C3D4E5F60718";
const totpSecret = "JBSWY3DPEHPK3PXP";

let harness: ApiTestHarness;
beforeAll(async () => {
  harness = await createApiTestHarness({
    adminPassword: "authenticator-fixture-admin",
    jwtSecret: "authenticator-fixture-signing-key",
    dataEncryptionSecret: encryptionSecret,
  });
});
afterAll(async () => harness?.dispose());

async function fixture() {
  const account = await createBackupRestoreFixture({
    database: harness.database,
    request: harness.request,
    masterPasswordHash,
  });
  const email = `backup-restore-${account.userId}@example.com`;
  const read = () =>
    harness.database
      .prepare(
        "SELECT totp_secret, totp_recovery_code, yubikey_config, security_stamp FROM users WHERE id = ?",
      )
      .bind(account.userId)
      .first<{
        totp_secret: string | null;
        totp_recovery_code: string | null;
        yubikey_config: string;
      }>();
  const login = (provider: string, token: string) =>
    harness.request("/identity/connect/token", {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "password",
        username: email,
        password: masterPasswordHash,
        deviceIdentifier: `backup-${account.userId}`,
        deviceName: "Authenticator fixture",
        deviceType: "14",
        twoFactorProvider: provider,
        twoFactorToken: token,
      }),
    });
  return { account, read, login };
}

async function configure(token: string) {
  const client = harness.authenticated(token);
  const { authenticator, userVerificationToken } = await expectJson<{
    authenticator: { key: string; enabled: boolean };
    userVerificationToken: string;
  }>(
    await client.json("/api/two-factor/get-authenticator", {
      masterPasswordHash,
    }),
  );
  const totp = new OTPAuth.TOTP({
    secret: OTPAuth.Secret.fromBase32(authenticator.key),
  });
  return {
    currentToken: () => totp.generate(),
    enable: () =>
      client.json(
        "/api/two-factor/authenticator",
        {
          key: authenticator.key,
          token: totp.generate(),
          userVerificationToken,
        },
        { method: "PUT" },
      ),
    disable: () =>
      client.json(
        "/api/two-factor/authenticator",
        {
          key: authenticator.key,
          userVerificationToken,
        },
        { method: "DELETE" },
      ),
  };
}

test("adding or removing the authenticator preserves the account recovery code", async () => {
  const { account, read, login } = await fixture();
  const recovery = await encryptCredential(
    fixtureRecoveryCode,
    encryptionSecret,
    "totp-recovery",
  );
  const yubikey = serializeYubikeyConfig({
    keys: ["ccccccbbbbbb"],
    nfc: false,
  });
  await harness.database
    .prepare(
      "UPDATE users SET totp_recovery_code = ?, yubikey_config = ? WHERE id = ?",
    )
    .bind(recovery, yubikey, account.userId)
    .run();
  const setup = await configure(account.accessToken);
  const enabled = await expectJson<{ recoveryCode: string }>(
    await setup.enable(),
  );
  expect(enabled.recoveryCode).toBe(fixtureRecoveryCode);
  expect((await read())?.totp_recovery_code).toBe(recovery);
  const { access_token: token } = await expectJson<{ access_token: string }>(
    await login("0", setup.currentToken()),
  );
  const removal = await configure(token);
  expect((await removal.disable()).status).toBe(204);
  expect(await read()).toMatchObject({
    totp_secret: null,
    yubikey_config: yubikey,
    totp_recovery_code: recovery,
  });
  expect((await login("8", fixtureRecoveryCode)).status).toBe(200);
});

test.each(["enable", "disable"] as const)(
  "rejects authenticator %s from a device revoked before the write",
  async (operation) => {
    const { account, read } = await fixture();
    if (operation === "disable") {
      const encrypted = await encryptCredential(
        totpSecret,
        encryptionSecret,
        "totp-secret",
      );
      await harness.database
        .prepare("UPDATE users SET totp_secret = ? WHERE id = ?")
        .bind(encrypted, account.userId)
        .run();
    }
    const actions = await configure(account.accessToken);
    const before = await read();
    const batch = D1Dialect.prototype.batch;
    const revoke = vi
      .spyOn(D1Dialect.prototype, "batch")
      .mockImplementationOnce(async function (this: D1Dialect, queries) {
        await harness.database
          .prepare("DELETE FROM devices WHERE user_id = ?")
          .bind(account.userId)
          .run();
        return batch.call(this, queries);
      });
    try {
      expect((await actions[operation]()).status).toBe(409);
      expect(revoke).toHaveBeenCalledOnce();
      expect(await read()).toEqual(before);
    } finally {
      revoke.mockRestore();
    }
  },
);
