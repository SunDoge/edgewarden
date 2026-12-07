import {
  verifyAuthenticationResponse,
  verifyRegistrationResponse,
} from "@simplewebauthn/server";
import { afterAll, afterEach, beforeAll, expect, test, vi } from "vitest";
import { D1Dialect } from "./services/db/d1-dialect";
import {
  type ApiTestHarness,
  createApiTestHarness,
  expectJson,
} from "./test-support/api-harness";
import { createBackupRestoreFixture } from "./test-support/backup-restore-fixture";

vi.mock("@simplewebauthn/server", async (original) => ({
  ...(await original<typeof import("@simplewebauthn/server")>()),
  verifyAuthenticationResponse: vi.fn(),
  verifyRegistrationResponse: vi.fn(),
}));

const password = "account-passkey-fixture-password";
let h: ApiTestHarness;
beforeAll(async () => {
  h = await createApiTestHarness({
    adminPassword: "account-passkey-fixture-admin",
    jwtSecret: "account-passkey-fixture-signing-key",
    dataEncryptionSecret: "account-passkey-fixture-encryption-secret",
  });
});
afterEach(() => vi.restoreAllMocks());
afterAll(async () => h?.dispose());

test.each([
  ["enroll", "revocation", 409],
  ["enroll", "key rotation", 409],
  ["configure", "revocation before assertion claim", 400],
  ["configure", "revocation after assertion claim", 409],
  ["remove", "revocation", 409],
] as const)(
  "account passkey %s refuses a request overtaken by %s",
  async (operation, transition, status) => {
    const { userId, accessToken } = await createBackupRestoreFixture({
      database: h.database,
      request: h.request,
      masterPasswordHash: password,
    });
    const credentialId = crypto.randomUUID();
    const externalId = crypto.randomUUID();
    const client = h.authenticated(accessToken);
    const secret = { secret: password };
    const deviceResponse = {
      id: externalId,
      rawId: externalId,
      response: {
        clientDataJSON: "e30",
        attestationObject: "oA",
        authenticatorData: "AQ",
        signature: "AA",
      },
    };
    if (operation !== "enroll") {
      await h.database
        .prepare(`INSERT INTO webauthn_credentials
          (id,user_id,purpose,name,public_key,credential_id,counter,type,supports_prf,created_at,updated_at)
          VALUES (?,?,'login','Fixture key','AQ',?,0,'public-key',1,1,1)`)
        .bind(credentialId, userId, externalId)
        .run();
    }

    let mutate: () => Promise<Response>;
    if (operation === "enroll") {
      const { token } = await expectJson<{ token: string }>(
        await client.json("/api/webauthn/attestation-options", secret),
      );
      vi.mocked(verifyRegistrationResponse).mockResolvedValue({
        verified: true,
        registrationInfo: {
          fmt: "none",
          aaguid: "00000000-0000-0000-0000-000000000000",
          credential: {
            id: externalId,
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
      mutate = () => client.json("/api/webauthn", { token, deviceResponse });
    } else if (operation === "configure") {
      const { token } = await expectJson<{ token: string }>(
        await client.json("/api/webauthn/assertion-options", {
          ...secret,
          credentialId,
        }),
      );
      vi.mocked(verifyAuthenticationResponse).mockResolvedValue({
        verified: true,
        authenticationInfo: {
          credentialID: externalId,
          newCounter: 1,
          userVerified: true,
          credentialDeviceType: "singleDevice",
          credentialBackedUp: false,
          origin: "http://localhost",
          rpID: "localhost",
        },
      });
      mutate = () =>
        client.json(
          "/api/webauthn",
          {
            token,
            deviceResponse,
            encryptedUserKey: "2.AA|AA|AA",
            encryptedPublicKey: "2.AQ|AQ|AQ",
            encryptedPrivateKey: "2.Ag|Ag|Ag",
          },
          { method: "PUT" },
        );
    } else {
      mutate = () =>
        client.json(`/api/webauthn/${credentialId}/delete`, secret);
    }

    const snapshot = () =>
      h.database
        .prepare(`SELECT
          (SELECT count(*) FROM webauthn_credentials WHERE user_id = users.id) AS credentials,
          (SELECT encrypted_user_key FROM webauthn_credentials WHERE id = ?) AS wrapped_key,
          (SELECT revision_date FROM user_revisions WHERE user_id = users.id) AS revision,
          (SELECT count(*) FROM audit_logs
            WHERE actor_user_id = users.id AND target_type = 'accountPasskey') AS audit_events
          FROM users WHERE id = ?`)
        .bind(credentialId, userId)
        .first();
    const before = await snapshot();
    const batch = D1Dialect.prototype.batch;
    let remaining = transition === "revocation after assertion claim" ? 2 : 1;
    const spy = vi
      .spyOn(D1Dialect.prototype, "batch")
      .mockImplementation(async function (this: D1Dialect, queries) {
        if (--remaining === 0) {
          if (transition === "key rotation") {
            await h.database
              .prepare(
                "UPDATE users SET account_key_rotation_id = ? WHERE id = ?",
              )
              .bind(crypto.randomUUID(), userId)
              .run();
          } else {
            await h.database
              .prepare(
                "DELETE FROM devices WHERE user_id = ? AND device_identifier = ?",
              )
              .bind(userId, `backup-${userId}`)
              .run();
          }
        }
        return batch.call(this, queries);
      });
    const response = await mutate();
    spy.mockRestore();
    expect(remaining).toBe(0);
    expect(response.status, await response.text()).toBe(status);
    expect(await snapshot()).toEqual(before);
    const challenge = await h.database
      .prepare("SELECT used_at FROM webauthn_challenges WHERE user_id = ?")
      .bind(userId)
      .first<{ used_at: number | null }>();
    if (transition === "revocation after assertion claim")
      expect(challenge?.used_at).toEqual(expect.any(Number));
    else if (operation !== "remove") expect(challenge?.used_at).toBeNull();
  },
);
