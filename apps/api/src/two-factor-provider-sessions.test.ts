import { verifyRegistrationResponse } from "@simplewebauthn/server";
import { afterAll, afterEach, beforeAll, expect, test, vi } from "vitest";
import { D1Dialect } from "./services/db/d1-dialect";
import { loginEmailCodeProof } from "./services/login-email-codes";
import {
  type ApiTestHarness,
  createApiTestHarness,
  expectJson,
} from "./test-support/api-harness";
import { createBackupRestoreFixture } from "./test-support/backup-restore-fixture";
import * as yubico from "./utils/yubico";

vi.mock("@simplewebauthn/server", async (original) => ({
  ...(await original<typeof import("@simplewebauthn/server")>()),
  verifyRegistrationResponse: vi.fn(),
}));

const password = "two-factor-session-fixture-password";
const jwtSecret = "two-factor-session-fixture-signing-key";
const twoFactorEmail = "two-factor-recipient@example.test";
let h: ApiTestHarness;
beforeAll(async () => {
  h = await createApiTestHarness({
    adminPassword: "two-factor-session-fixture-admin",
    jwtSecret,
    dataEncryptionSecret: "two-factor-session-fixture-encryption",
  });
  Object.assign(h.bindings, {
    YUBICO_CLIENT_ID: "123456",
    YUBICO_SECRET_KEY: btoa("fixture-yubico-secret"),
  });
});
afterEach(() => vi.restoreAllMocks());
afterAll(async () => h?.dispose());

test.each([
  ["email", "PUT", "email", 400, 200],
  ["email", "DELETE", "email", 409, 204],
  ["yubikey", "PUT", "yubikey", 409, 200],
  ["yubikey", "DELETE", "yubikey", 409, 204],
  ["webauthn", "PUT", "webauthn", 409, 200],
  ["webauthn", "DELETE", "webauthn", 409, 200],
  ["webauthn", "DELETE", "webauthn/all", 409, 204],
] as const)(
  "%s %s %s rechecks the device and revokes outstanding approvals",
  async (provider, method, endpoint, deniedStatus, committedStatus) => {
    const account = await createBackupRestoreFixture({
      database: h.database,
      request: h.request,
      masterPasswordHash: password,
    });
    const user = await h.database
      .prepare("SELECT id, email, security_stamp FROM users WHERE id = ?")
      .bind(account.userId)
      .first<{ id: string; email: string; security_stamp: string }>();
    if (!user) throw new Error("Missing fixture account");
    const backupIdentifier = crypto.randomUUID();
    const { access_token: backupToken } = await expectJson<{
      access_token: string;
    }>(
      await h.request("/identity/connect/token", {
        method: "POST",
        body: new URLSearchParams({
          grant_type: "password",
          username: user.email,
          password,
          deviceIdentifier: backupIdentifier,
          deviceName: "Backup fixture",
          deviceType: "14",
        }),
      }),
    );
    const approvalId = crypto.randomUUID();
    const timestamp = Math.floor(Date.now() / 1000);
    await h.database
      .prepare(
        "INSERT INTO device_trust_tokens (token,user_id,device_identifier,expires_at) VALUES (?,?,?,?)",
      )
      .bind(crypto.randomUUID(), user.id, backupIdentifier, timestamp + 300)
      .run();
    await h.database
      .prepare(`INSERT INTO auth_requests
    (id,user_id,type,request_device_identifier,request_device_type,access_code_hash,public_key,creation_date,approved,response_date)
    VALUES (?,?,0,?,14,'fixture-proof','fixture-public-key',?,1,?)`)
      .bind(approvalId, user.id, crypto.randomUUID(), timestamp, timestamp)
      .run();
    const client = h.authenticated(account.accessToken);
    const backup = h.authenticated(backupToken);
    const json = (path: string, body: object = {}) =>
      client.json(`/api/two-factor/${path}`, {
        masterPasswordHash: password,
        ...body,
      });
    let payload: object;
    if (provider === "email") {
      const code = "123456";
      const challenge = {
        purpose: "enroll",
        scope: "",
        recipient: twoFactorEmail,
      } as const;
      if (method === "PUT") {
        const proof = await loginEmailCodeProof(
          jwtSecret,
          user,
          challenge,
          code,
        );
        await h.database
          .prepare(`INSERT INTO login_email_codes
        (user_id,purpose,scope,recipient,security_stamp,proof,expires_at,resend_at,attempts)
        VALUES (?,'enroll','',?,?,?,?,?,0)`)
          .bind(
            user.id,
            twoFactorEmail,
            user.security_stamp,
            proof,
            timestamp + 300,
            timestamp + 60,
          )
          .run();
      } else {
        await h.database
          .prepare("UPDATE users SET two_factor_email = ? WHERE id = ?")
          .bind(twoFactorEmail, user.id)
          .run();
      }
      payload = {
        masterPasswordHash: password,
        email: twoFactorEmail,
        token: code,
      };
    } else if (provider === "yubikey") {
      await h.database
        .prepare("UPDATE users SET yubikey_config = ? WHERE id = ?")
        .bind(
          yubico.serializeYubikeyConfig({ keys: ["ccccccbbbbbb"], nfc: true }),
          user.id,
        )
        .run();
      const { userVerificationToken } = await expectJson<{
        userVerificationToken: string;
      }>(await json("get-yubikey"));
      vi.spyOn(yubico, "verifyYubicoOtp").mockResolvedValue(true);
      payload = {
        key1: "bbbbbbcccccc" + "c".repeat(32),
        nfc: false,
        userVerificationToken,
      };
    } else {
      if (method === "DELETE") {
        for (const id of [0, 1]) {
          await h.database
            .prepare(`INSERT INTO webauthn_credentials
          (id,user_id,purpose,name,public_key,credential_id,counter,type,provider_key_id,created_at,updated_at)
          VALUES (?,?,'twoFactor','fixture-key','test-public-key',?,0,'public-key',?,1,1)`)
            .bind(crypto.randomUUID(), user.id, crypto.randomUUID(), id)
            .run();
        }
      }
      const { userVerificationToken } = await expectJson<{
        userVerificationToken: string;
      }>(await json("get-webauthn"));
      payload = { id: 0, userVerificationToken };
      if (method === "PUT") {
        const { token } = await expectJson<{ token: string }>(
          await json("get-webauthn-challenge", { userVerificationToken }),
        );
        const credentialId = crypto.randomUUID();
        vi.mocked(verifyRegistrationResponse).mockResolvedValue({
          verified: true,
          registrationInfo: {
            fmt: "none",
            aaguid: "00000000-0000-0000-0000-000000000000",
            credential: {
              id: credentialId,
              publicKey: new Uint8Array([1]),
              counter: 0,
            },
            credentialType: "public-key",
            attestationObject: new Uint8Array(),
            userVerified: true,
            credentialDeviceType: "singleDevice",
            credentialBackedUp: false,
            origin: "http://localhost",
          },
        });
        payload = {
          ...payload,
          token,
          deviceResponse: {
            id: credentialId,
            rawId: credentialId,
            response: { clientDataJSON: "e30", attestationObject: "oA" },
          },
        };
      }
    }
    const snapshot = () =>
      h.database
        .prepare(`SELECT security_stamp, two_factor_email, yubikey_config, totp_recovery_code,
    (SELECT count(*) FROM webauthn_credentials WHERE user_id = users.id) AS keys,
    (SELECT sum(attempts) FROM login_email_codes WHERE user_id = users.id) AS email_attempts,
    (SELECT revision_date FROM user_revisions WHERE user_id = users.id) AS revision,
    (SELECT count(*) FROM auth_requests WHERE user_id = users.id) AS approvals,
    (SELECT count(*) FROM device_trust_tokens WHERE user_id = users.id) AS remembered
    FROM users WHERE id = ?`)
        .bind(user.id)
        .first<{ approvals: number; remembered: number }>();
    const before = await snapshot();
    expect(before).toMatchObject({ approvals: 1, remembered: 1 });
    const batch = D1Dialect.prototype.batch;
    let revoked = false;
    const revoke = vi
      .spyOn(D1Dialect.prototype, "batch")
      .mockImplementationOnce(async function (this: D1Dialect, queries) {
        revoked = true;
        await h.database
          .prepare(
            "DELETE FROM devices WHERE user_id = ? AND device_identifier = ?",
          )
          .bind(user.id, `backup-${user.id}`)
          .run();
        return batch.call(this, queries);
      });
    const path = `/api/two-factor/${endpoint}`;
    try {
      const deniedPayload =
        provider === "email" && method === "PUT"
          ? { ...payload, token: "654321" }
          : payload;
      const denied = await client.json(path, deniedPayload, { method });
      expect(denied.status, await denied.text()).toBe(deniedStatus);
      expect(revoked).toBe(true);
      expect(await snapshot()).toEqual(before);
    } finally {
      revoke.mockRestore();
    }
    const updated = await backup.json(path, payload, { method });
    expect(updated.status, await updated.text()).toBe(committedStatus);
    expect(await snapshot()).toMatchObject({ approvals: 0, remembered: 0 });
  },
);
