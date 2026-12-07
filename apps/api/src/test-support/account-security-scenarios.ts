import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, sign } from "node:crypto";
import { isoCBOR } from "@simplewebauthn/server/helpers";
import * as OTPAuth from "otpauth";
import { test, vi } from "vitest";
import { createDatabase } from "../middleware/db";
import { invalidateUserCache } from "../services/auth";
import { encryptCredential } from "../services/credential-protection";
import { AUTH_REQUEST_TTL_SECONDS } from "../services/db/auth-requests";
import { D1Dialect } from "../services/db/d1-dialect";
import {
  DEFAULT_EMAIL_SETTINGS,
  EMAIL_SETTINGS_KEY,
  saveStoredEmailSettings,
} from "../services/email";
import {
  clearLoginFailures,
  loginAttemptIdentifierHash,
  recordLoginFailure,
} from "../services/login-attempts";
import { runMaintenance } from "../services/maintenance";
import { loadYubicoCredentials } from "../services/yubico-config";
import { now, toIso } from "../utils/time";
import { expectJson } from "./api-harness";

export interface AccountSecurityScenarioContext {
  readonly database: D1Database;
  readonly bindings: CloudflareBindings;
  readonly accessToken: string;
  memberAccessToken: string;
  request: (path: string, init?: RequestInit) => Promise<Response>;
  email: string;
  memberEmail: string;
  masterPasswordHash: string;
  dataEncryptionSecret: string;
  adminPassword: string;
}

export function registerAccountSecurityScenarios(
  context: AccountSecurityScenarioContext,
): void {
  const request = context.request;
  const EMAIL = context.email;
  const MEMBER_EMAIL = context.memberEmail;
  const MASTER_PASSWORD_HASH = context.masterPasswordHash;
  const DATA_ENCRYPTION_SECRET = context.dataEncryptionSecret;

  test("initializes V2 account keys only on a fresh account and never overwrites them", async () => {
    const email = `initialize-keys-${crypto.randomUUID()}@example.com`;
    const password = "key-initialization-password-hash";
    const post = (path: string, body: unknown, token?: string) =>
      request(path, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          ...(token ? { authorization: `Bearer ${token}` } : {}),
        },
        body: JSON.stringify(body),
      });
    const registered = await post("/api/edgewarden/accounts/register", {
      email,
      key: "2.aW52|Y2lwaGVydGV4dA==|bWFj",
      masterPasswordHash: password,
      kdf: 0,
      kdfIterations: 600_000,
      adminPassword: context.adminPassword,
    });
    assert.equal(registered.status, 204, await registered.clone().text());
    const account = await context.database
      .prepare("SELECT id FROM users WHERE email = ?")
      .bind(email)
      .first<{ id: string }>();
    assert.ok(account);
    const publicKeysPath = `/api/users/${account.id}/keys`;
    const lookupPublicKeys = () =>
      request(publicKeysPath, {
        headers: { authorization: `Bearer ${context.memberAccessToken}` },
      });
    assert.equal((await request(publicKeysPath)).status, 401);
    assert.equal((await lookupPublicKeys()).status, 404);
    const login = await request("/identity/connect/token", {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "password",
        username: email,
        password,
      }),
    });
    const { access_token: token } = await expectJson<{ access_token: string }>(
      login,
    );
    const headers = { authorization: `Bearer ${token}` };
    const revision = async () =>
      expectJson<number>(
        await request("/api/accounts/revision-date", { headers }),
      );
    const init = (data: unknown) => post("/api/accounts/keys", data, token);
    const userKeyId = crypto.randomUUID().replaceAll("-", "");
    const payload = {
      publicKey: "legacy-public-alias",
      encryptedPrivateKey: "legacy-private-alias",
      userKeyId,
      accountKeys: {
        publicKeyEncryptionKeyPair: {
          publicKey: "v2-public-key",
          wrappedPrivateKey: "7.YQ==",
          signedPublicKey: "v2-signed-public-key",
        },
        securityState: {
          securityState: "v2-security-state",
          securityVersion: 1,
        },
        signatureKeyPair: {
          signatureAlgorithm: "mldsa44",
          wrappedSigningKey: "7.Yg==",
          verifyingKey: "v2-verifying-key",
        },
      },
    };
    assert.equal(
      (
        await init({
          ...payload,
          accountKeys: { ...payload.accountKeys, signatureKeyPair: null },
        })
      ).status,
      400,
    );

    const { id: folderId } = await expectJson<{ id: string }>(
      await post("/api/folders", { name: "existing-v1-folder" }, token),
    );
    const blockedRevision = await revision();
    assert.equal((await init(payload)).status, 409);
    assert.equal(await revision(), blockedRevision);
    await context.database
      .prepare("DELETE FROM folders WHERE id = ?")
      .bind(folderId)
      .run();

    const initialized = await expectJson<{
      publicKey: string;
      privateKey: string;
      accountKeys: { signatureKeyPair: { verifyingKey: string } };
    }>(await init(payload));
    assert.equal(initialized.publicKey, "v2-public-key");
    assert.equal(initialized.privateKey, "7.YQ==");
    assert.equal(
      initialized.accountKeys.signatureKeyPair.verifyingKey,
      "v2-verifying-key",
    );
    assert.deepEqual(await expectJson(await lookupPublicKeys()), {
      object: "publicKeys",
      publicKey: "v2-public-key",
      signedPublicKey: "v2-signed-public-key",
      verifyingKey: "v2-verifying-key",
    });
    assert.equal(
      (
        await post(
          "/api/accounts/key-management/regenerate-keys",
          {
            userPublicKey: "cHVibGljLWtleQ==",
            userKeyEncryptedUserPrivateKey: "2.YQ==|Yg==|Yw==",
          },
          token,
        )
      ).status,
      400,
    );
    const after = await revision();
    assert.ok(after > blockedRevision);
    assert.equal((await init(payload)).status, 200);
    assert.equal(
      (await init({ ...payload, userKeyId: "1".repeat(32) })).status,
      409,
    );
    assert.equal(
      (
        await init({
          publicKey: "replacement",
          encryptedPrivateKey: "replacement",
        })
      ).status,
      409,
    );
    assert.equal(await revision(), after);
    const stored = await context.database
      .prepare(
        "SELECT user_key_id, signature_algorithm, private_key FROM users WHERE email = ?",
      )
      .bind(email)
      .first();
    assert.deepEqual(stored, {
      user_key_id: userKeyId,
      signature_algorithm: "mldsa44",
      private_key: "7.YQ==",
    });
  });

  test("regenerates V1 asymmetric keys and resets dependent grants atomically", async () => {
    const email = `repair-${crypto.randomUUID()}@example.com`;
    const post = (path: string, body: unknown, token?: string) =>
      request(path, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          ...(token ? { authorization: `Bearer ${token}` } : {}),
        },
        body: JSON.stringify(body),
      });
    const registered = await post("/api/edgewarden/accounts/register", {
      email,
      masterPasswordHash: MASTER_PASSWORD_HASH,
      key: "personal-vault-key",
      kdf: 0,
      kdfIterations: 600_000,
      keys: {
        publicKey: "old-public-key",
        encryptedPrivateKey: "old-private-key",
      },
    });
    assert.equal(registered.status, 204);
    const { access_token: token } = await expectJson<{ access_token: string }>(
      await request("/identity/connect/token", {
        method: "POST",
        body: new URLSearchParams({
          grant_type: "password",
          username: email,
          password: MASTER_PASSWORD_HASH,
        }),
      }),
    );
    const database = context.database;
    const accountId = async (address: string) => {
      const row = await database
        .prepare("SELECT id FROM users WHERE email = ?")
        .bind(address)
        .first<{ id: string }>();
      assert.ok(row);
      return row.id;
    };
    const [userId, backupOwner] = await Promise.all([
      accountId(email),
      accountId(MEMBER_EMAIL),
    ]);
    const organizationId = crypto.randomUUID();
    const revokedOrgId = crypto.randomUUID();
    const accessId = crypto.randomUUID();
    const ts = Math.floor(Date.now() / 1000);
    const addMember = (
      orgId: string,
      account: string,
      address: string,
      role: string,
      status: string,
    ) =>
      database
        .prepare(
          "INSERT INTO org_members (id,org_id,user_id,email,key,role,status,created_at,updated_at) VALUES (?,?,?,?,'wrapped-org-key',?,?,?,?)",
        )
        .bind(
          crypto.randomUUID(),
          orgId,
          account,
          address,
          role,
          status,
          ts,
          ts,
        );
    const payload = {
      userPublicKey: "cmVwYWlyZWQta2V5",
      userKeyEncryptedUserPrivateKey: "2.YQ==|Yg==|Yw==",
    };
    const repair = () =>
      post("/api/accounts/key-management/regenerate-keys", payload, token);
    const keys = () =>
      request("/api/accounts/keys", {
        headers: { authorization: `Bearer ${token}` },
      }).then((response) =>
        expectJson<{ key: string; publicKey: string; privateKey: string }>(
          response,
        ),
      );
    const membership = () =>
      database
        .prepare(
          "SELECT status, key FROM org_members WHERE org_id = ? AND user_id = ?",
        )
        .bind(organizationId, userId)
        .first();
    const access = () =>
      database
        .prepare(
          "SELECT status, key_encrypted, recovery_initiated_at FROM emergency_access WHERE id = ?",
        )
        .bind(accessId)
        .first();
    try {
      await database.batch([
        ...[organizationId, revokedOrgId].map((id) =>
          database
            .prepare(
              "INSERT INTO organizations (id,name,created_at,updated_at) VALUES (?,?,?,?)",
            )
            .bind(id, "Repair fixture", ts, ts),
        ),
        addMember(organizationId, userId, email, "owner", "confirmed"),
        addMember(revokedOrgId, userId, email, "member", "revoked"),
        database
          .prepare(
            "INSERT INTO emergency_access (id,grantor_id,grantee_id,key_encrypted,type,status,wait_time_days,recovery_initiated_at,created_at,updated_at) VALUES (?,?,?,'old-grant-key',0,4,7,?,?,?)",
          )
          .bind(accessId, backupOwner, userId, ts, ts, ts),
      ]);
      const oldKeys = await keys();
      assert.equal((await repair()).status, 409);
      assert.equal((await keys()).publicKey, oldKeys.publicKey);
      assert.deepEqual(await membership(), {
        status: "confirmed",
        key: "wrapped-org-key",
      });
      assert.equal((await access())?.status, 4);
      await addMember(
        organizationId,
        backupOwner,
        MEMBER_EMAIL,
        "owner",
        "confirmed",
      ).run();
      assert.equal((await repair()).status, 204);
      const repaired = await keys();
      assert.equal(repaired.key, oldKeys.key);
      assert.equal(repaired.publicKey, payload.userPublicKey);
      assert.equal(repaired.privateKey, payload.userKeyEncryptedUserPrivateKey);
      assert.deepEqual(await membership(), { status: "accepted", key: null });
      assert.deepEqual(await access(), {
        status: 1,
        key_encrypted: null,
        recovery_initiated_at: null,
      });
      assert.equal(
        await database
          .prepare(
            "SELECT id FROM org_members WHERE org_id = ? AND user_id = ?",
          )
          .bind(revokedOrgId, userId)
          .first(),
        null,
      );
      await database
        .prepare(
          "UPDATE org_members SET status = 'confirmed', key = 'new-org-key' WHERE org_id = ? AND user_id = ?",
        )
        .bind(organizationId, userId)
        .run();
      assert.equal((await repair()).status, 204);
      assert.deepEqual(await membership(), {
        status: "confirmed",
        key: "new-org-key",
      });
    } finally {
      await database
        .prepare("DELETE FROM organizations WHERE id IN (?, ?)")
        .bind(organizationId, revokedOrgId)
        .run();
      await database
        .prepare("DELETE FROM users WHERE id = ?")
        .bind(userId)
        .run();
    }
  });

  test("rotates a complete account key snapshot and fences stale authenticated writes", async () => {
    const email = `rotation-${crypto.randomUUID()}@example.com`;
    const oldHash = "rotation-original-password-hash";
    const nextHash = "rotation-replacement-password-hash";
    const endpoint = "/api/edgewarden/accounts/key-rotation";
    const post = (path: string, data: unknown, token?: string) =>
      request(path, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          ...(token ? { authorization: `Bearer ${token}` } : {}),
        },
        body: JSON.stringify(data),
      });
    const tokenRequest = (body: Record<string, string>) =>
      request("/identity/connect/token", {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams(body),
      });
    const login = (password: string) =>
      tokenRequest({ grant_type: "password", username: email, password });
    const registered = await post("/api/edgewarden/accounts/register", {
      email,
      masterPasswordHash: oldHash,
      key: "original-wrapped-account-key",
      kdf: 0,
      kdfIterations: 600_000,
      adminPassword: context.adminPassword,
    });
    assert.equal(registered.status, 204);
    const session = await expectJson<{
      access_token: string;
      refresh_token: string;
    }>(await login(oldHash), 200);
    const headers = { authorization: `Bearer ${session.access_token}` };
    const firstFolder = await expectJson<{ id: string }>(
      await post(
        "/api/folders",
        { name: "first-encrypted-folder" },
        session.access_token,
      ),
      200,
    );
    const getSnapshot = async () => {
      const response = await request(endpoint, { headers });
      assert.equal(response.headers.get("cache-control"), "private, no-store");
      return expectJson<{ snapshotToken: string }>(response, 200);
    };
    const snapshot = await getSnapshot();
    const makeRotation = (snapshotToken: string, folderIds: string[]) => ({
      snapshotToken,
      masterPasswordHash: oldHash,
      newMasterPasswordHash: nextHash,
      newUserKeyId: crypto.randomUUID().replaceAll("-", ""),
      masterKeyWrappedUserKey: "updated-wrapped-account-key",
      encryptedPrivateKey: null,
      ciphers: [],
      folders: folderIds.map((id) => ({
        id,
        name: "rewrapped-encrypted-folder",
      })),
      sends: [],
      attachments: [],
      emergencyAccess: [],
      devices: [],
      passkeys: [],
    });
    const incomplete = await post(
      endpoint,
      makeRotation(snapshot.snapshotToken, []),
      session.access_token,
    );
    assert.equal(incomplete.status, 400);
    const secondFolder = await expectJson<{ id: string }>(
      await post(
        "/api/folders",
        { name: "second-encrypted-folder" },
        session.access_token,
      ),
      200,
    );
    const ids = [firstFolder.id, secondFolder.id];
    const stale = await post(
      endpoint,
      makeRotation(snapshot.snapshotToken, ids),
      session.access_token,
    );
    assert.equal(stale.status, 409);
    const { db, dialect } = await createDatabase(context.database);
    const account = await db
      .selectFrom("users")
      .select([
        "id",
        "user_key_id",
        "security_stamp",
        "account_key_rotation_id",
      ])
      .where("email", "=", email)
      .executeTakeFirstOrThrow();
    dialect.guardAccountKeyWrites(
      account.id,
      account.user_key_id,
      account.security_stamp,
      account.account_key_rotation_id,
    );

    const deviceIdentifier = crypto.randomUUID();
    const device = await expectJson<{ access_token: string }>(
      await tokenRequest({
        grant_type: "password",
        username: email,
        password: oldHash,
        deviceIdentifier,
        deviceType: "0",
      }),
      200,
    );
    const current = await getSnapshot();
    const replacement = makeRotation(current.snapshotToken, ids);
    const runBatch = D1Dialect.prototype.batch;
    let revoked = false;
    const batch = vi
      .spyOn(D1Dialect.prototype, "batch")
      .mockImplementation(async function (this: D1Dialect, queries) {
        const first = queries[0];
        const statement = first && ("sql" in first ? first : first.compile());
        if (!revoked && statement?.sql.startsWith('update "users"')) {
          revoked = true;
          await context.database
            .prepare(
              "UPDATE devices SET session_stamp = ? WHERE device_identifier = ?",
            )
            .bind(crypto.randomUUID(), deviceIdentifier)
            .run();
        }
        return runBatch.call(this, queries);
      });
    try {
      const rejected = await post(endpoint, replacement, device.access_token);
      assert.ok(
        revoked,
        `Rotation never reached the write batch: ${rejected.status}`,
      );
      assert.equal(rejected.status, 409, await rejected.text());
    } finally {
      batch.mockRestore();
    }
    const rotated = await post(endpoint, replacement, session.access_token);
    assert.equal(rotated.status, 204, await rotated.text());
    const readFolders = () =>
      db
        .selectFrom("folders")
        .select("name")
        .where("user_id", "=", account.id)
        .orderBy("id")
        .execute();
    assert.deepEqual(
      await readFolders(),
      ids.map(() => ({ name: "rewrapped-encrypted-folder" })),
    );
    const staleUpdate = () =>
      db
        .updateTable("folders")
        .set({ name: "written-with-old-key" })
        .where("id", "=", ids[0]);
    await assert.rejects(
      staleUpdate().execute(),
      /account key changed before write/,
    );
    await assert.rejects(
      dialect.batch([staleUpdate()]),
      /account key changed before write/,
    );
    assert.deepEqual(
      await readFolders(),
      ids.map(() => ({ name: "rewrapped-encrypted-folder" })),
    );
    assert.equal(
      (await request("/api/accounts/profile", { headers })).status,
      401,
    );
    assert.equal(
      (
        await tokenRequest({
          grant_type: "refresh_token",
          refresh_token: session.refresh_token,
        })
      ).status,
      400,
    );
    assert.equal((await login(oldHash)).status, 400);
    const nextSession = await expectJson<{ Key: string; access_token: string }>(
      await login(nextHash),
      200,
    );
    assert.equal(nextSession.Key, replacement.masterKeyWrappedUserKey);
    const personalCipher = { type: 1, name: "encrypted-personal-item" };
    const staleCipher = {
      ...personalCipher,
      encryptedByKeyId: "a".repeat(32),
    };
    const staleCreate = await post(
      "/api/ciphers",
      staleCipher,
      nextSession.access_token,
    );
    assert.equal(staleCreate.status, 422);
    const staleImport = await post(
      "/api/ciphers/import",
      { ciphers: [staleCipher] },
      nextSession.access_token,
    );
    assert.equal(staleImport.status, 422);
    const freshCreate = await post(
      "/api/ciphers",
      { ...personalCipher, encryptedByKeyId: replacement.newUserKeyId },
      nextSession.access_token,
    );
    const created = await expectJson<{ id: string }>(freshCreate, 200);
    const staleEdit = await request(`/api/ciphers/${created.id}`, {
      method: "PUT",
      headers: {
        authorization: `Bearer ${nextSession.access_token}`,
        "content-type": "application/json",
      },
      body: JSON.stringify(staleCipher),
    });
    assert.equal(staleEdit.status, 422);
    assert.equal(
      (await post("/api/ciphers", personalCipher, nextSession.access_token))
        .status,
      200,
    );
  });

  test("commits the official V1 key rotation payload atomically", async () => {
    const email = `official-rotation-${crypto.randomUUID()}@example.com`;
    const endpoint = "/api/accounts/key-management/rotate-user-account-keys";
    const publicKey = "account-rsa-public-key";
    const post = (path: string, json: unknown, token?: string) =>
      request(path, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          ...(token ? { authorization: `Bearer ${token}` } : {}),
        },
        body: JSON.stringify(json),
      });
    const login = (password: string) =>
      request("/identity/connect/token", {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          grant_type: "password",
          username: email,
          password,
        }),
      });
    const oldHash = "official-rotation-original-hash";
    const newHash = "official-rotation-replacement-hash";
    const registered = await post("/api/edgewarden/accounts/register", {
      email,
      kdf: 0,
      kdfIterations: 600_000,
      key: "old-wrapped-account-key",
      keys: { publicKey, encryptedPrivateKey: "old-wrapped-private-key" },
      masterPasswordHash: oldHash,
      adminPassword: context.adminPassword,
    });
    assert.equal(registered.status, 204);
    const { access_token } = await expectJson<{ access_token: string }>(
      await login(oldHash),
    );
    const cipher = await expectJson<{ id: string; revisionDate: string }>(
      await post(
        "/api/ciphers",
        {
          type: 1,
          name: "old-name",
          login: { password: "2.old-iv|old-password|old-mac" },
        },
        access_token,
      ),
    );
    const folder = await expectJson<{ id: string }>(
      await post("/api/folders", { name: "old-folder-name" }, access_token),
    );
    const { db, dialect } = await createDatabase(context.database);
    const account = await db
      .selectFrom("users")
      .selectAll()
      .where("email", "=", email)
      .executeTakeFirstOrThrow();
    assert.equal(account.user_key_id, null);
    const attachmentId = crypto.randomUUID();
    const storageKey = `attachments/${cipher.id}/${attachmentId}.bin`;
    const deviceId = crypto.randomUUID();
    const sendId = crypto.randomUUID();
    const timestamp = Math.floor(Date.now() / 1000);
    await context.bindings.ATTACHMENTS_R2.put(storageKey, new Uint8Array(256));
    await dialect.batch([
      db.insertInto("attachments").values({
        id: attachmentId,
        cipher_id: cipher.id,
        file_name: "old-wrapped-file-name",
        key: "old-wrapped-file-key",
        size: 256,
        size_name: "256 Bytes",
        storage_key: storageKey,
        created_at: timestamp,
      }),
      db.insertInto("devices").values({
        id: deviceId,
        device_identifier: deviceId,
        user_id: account.id,
        name: "Trusted device",
        type: 1,
        created_at: timestamp,
        updated_at: timestamp,
        encrypted_user_key: "old-device-user-key",
        encrypted_public_key: "old-device-public-key",
        encrypted_private_key: "device-private-key-kept",
      }),
      db.insertInto("sends").values({
        id: sendId,
        user_id: account.id,
        key: "old-send-key",
        name: "send-name",
        type: 0,
        data: '{"text":"kept-send-ciphertext"}',
        created_at: timestamp,
        updated_at: timestamp,
        deletion_date: timestamp + 86_400,
      }),
    ]);
    const item = {
      id: cipher.id,
      type: 1,
      name: "new-cipher-name",
      key: "new-item-key",
      lastKnownRevisionDate: cipher.revisionDate,
      login: { password: "2.new-iv|new-password|new-mac" },
      attachments2: {
        [attachmentId]: {
          fileName: "new-wrapped-file-name",
          key: "new-wrapped-file-key",
        },
      },
    };
    const payload = {
      oldMasterKeyAuthenticationHash: oldHash,
      accountKeys: {
        publicKeyEncryptionKeyPair: {
          publicKey,
          wrappedPrivateKey: "new-wrapped-private-key",
        },
      },
      accountUnlockData: {
        masterPasswordUnlockData: {
          kdfType: 0,
          kdfIterations: 600_000,
          email,
          masterKeyAuthenticationHash: newHash,
          masterKeyEncryptedUserKey: "new-wrapped-account-key",
        },
        emergencyAccessUnlockData: [],
        organizationAccountRecoveryUnlockData: [],
        passkeyUnlockData: [],
        deviceKeyUnlockData: [
          {
            deviceId,
            encryptedPublicKey: "new-device-public-key",
            encryptedUserKey: "new-device-user-key",
          },
        ],
      },
      accountData: {
        folders: [{ id: folder.id, name: "new-folder-name" }],
        sends: [{ id: sendId, key: "new-send-key" }],
        ciphers: [item],
      },
    };
    const incomplete = await post(
      endpoint,
      {
        ...payload,
        accountData: {
          ...payload.accountData,
          ciphers: [{ ...item, attachments2: {} }],
        },
      },
      access_token,
    );
    assert.equal(incomplete.status, 400);
    const missingPassword = await post(
      endpoint,
      {
        ...payload,
        accountData: {
          ...payload.accountData,
          ciphers: [{ ...item, login: {} }],
        },
      },
      access_token,
    );
    assert.equal(missingPassword.status, 400);
    const stale = await post(
      endpoint,
      {
        ...payload,
        accountData: {
          ...payload.accountData,
          ciphers: [{ ...item, lastKnownRevisionDate: "2025-01-01T00:00:00Z" }],
        },
      },
      access_token,
    );
    assert.equal(stale.status, 409);
    assert.equal(
      (
        await db
          .selectFrom("users")
          .select("key")
          .where("id", "=", account.id)
          .executeTakeFirstOrThrow()
      ).key,
      "old-wrapped-account-key",
    );

    dialect.guardAccountKeyWrites(
      account.id,
      account.user_key_id,
      account.security_stamp,
      account.account_key_rotation_id,
    );
    const rotated = await post(endpoint, payload, access_token);
    assert.equal(rotated.status, 200, await rotated.text());
    await assert.rejects(
      db
        .updateTable("folders")
        .set({ name: "stale write" })
        .where("id", "=", folder.id)
        .execute(),
      /account key changed before write/,
    );
    const updated = await db
      .selectFrom("users")
      .select(["key", "private_key", "public_key", "user_key_id"])
      .where("id", "=", account.id)
      .executeTakeFirstOrThrow();
    assert.deepEqual(updated, {
      key: "new-wrapped-account-key",
      private_key: "new-wrapped-private-key",
      public_key: publicKey,
      user_key_id: null,
    });
    const file = await db
      .selectFrom("attachments")
      .select(["file_name", "key", "storage_key"])
      .where("id", "=", attachmentId)
      .executeTakeFirstOrThrow();
    assert.deepEqual(file, {
      file_name: "new-wrapped-file-name",
      key: "new-wrapped-file-key",
      storage_key: storageKey,
    });
    const sent = await db
      .selectFrom("sends")
      .select(["key", "data"])
      .where("id", "=", sendId)
      .executeTakeFirstOrThrow();
    assert.deepEqual(sent, {
      key: "new-send-key",
      data: '{"text":"kept-send-ciphertext"}',
    });
    const device = await db
      .selectFrom("devices")
      .select([
        "encrypted_user_key",
        "encrypted_public_key",
        "encrypted_private_key",
      ])
      .where("id", "=", deviceId)
      .executeTakeFirstOrThrow();
    assert.deepEqual(device, {
      encrypted_user_key: "new-device-user-key",
      encrypted_public_key: "new-device-public-key",
      encrypted_private_key: "device-private-key-kept",
    });
    assert.equal((await login(oldHash)).status, 400);
    assert.equal((await login(newHash)).status, 200);
  });

  test("keeps existing sessions through a V2 upgrade and revokes them at the next key rotation", async () => {
    const email = `v2-rotation-${crypto.randomUUID()}@example.com`;
    const oldHash = "v2-rotation-account-password-hash";
    const newHash = "v2-rotation-replacement-password-hash";
    const publicKey = "account-rsa-public-key";
    const verifyingKey = "account-v2-verifying-key";
    const requestJson = (
      method: string,
      path: string,
      json: unknown,
      token?: string,
    ) =>
      request(path, {
        method,
        headers: {
          "content-type": "application/json",
          ...(token ? { authorization: `Bearer ${token}` } : {}),
        },
        body: JSON.stringify(json),
      });
    const login = (password: string) =>
      request("/identity/connect/token", {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          grant_type: "password",
          username: email,
          password,
        }),
      });
    const rotateKeys = "/api/accounts/key-management/rotate-user-keys";
    const rotatePassword =
      "/api/accounts/key-management/rotate-user-account-keys";
    const registered = await requestJson(
      "POST",
      "/api/edgewarden/accounts/register",
      {
        email,
        kdf: 0,
        kdfIterations: 600_000,
        key: "old-master-wrapped-key",
        keys: { publicKey, encryptedPrivateKey: "2.old-private-key" },
        masterPasswordHash: oldHash,
        adminPassword: context.adminPassword,
      },
    );
    assert.equal(registered.status, 204);
    const before = await expectJson<{
      access_token: string;
      refresh_token: string;
    }>(await login(oldHash));
    const cipher = await expectJson<{ id: string; revisionDate: string }>(
      await requestJson(
        "POST",
        "/api/ciphers",
        { name: "2.old-item-name", type: 1 },
        before.access_token,
      ),
    );
    const unlockData = {
      emergencyAccessUnlockData: [],
      organizationAccountRecoveryUnlockData: [],
      passkeyUnlockData: [],
      deviceKeyUnlockData: [],
    };
    const envelope = JSON.stringify({
      format_version: 1,
      wrapped_cek: "7.Y2Vr",
      envelope: "c2VhbGVkLWNpcGhlcnRleHQ=",
    });
    const fixtureEnvelope = (label: string) => `7.${btoa(label)}`;
    const blob = {
      id: cipher.id,
      type: 1,
      name: null,
      key: fixtureEnvelope("item-key-1"),
      data: envelope,
      lastKnownRevisionDate: cipher.revisionDate,
      encryptedByKeyId: "1".repeat(32),
    };
    const accountKeys = {
      publicKeyEncryptionKeyPair: {
        publicKey,
        wrappedPrivateKey: fixtureEnvelope("private-key-1"),
        signedPublicKey: "signed-public-key",
      },
      securityState: {
        securityState: "signed-account-state",
        securityVersion: 0,
      },
      signatureKeyPair: {
        signatureAlgorithm: "ed25519",
        verifyingKey,
        wrappedSigningKey: fixtureEnvelope("signing-key-1"),
      },
    };
    const { db, dialect } = await createDatabase(context.database);
    const original = await db
      .selectFrom("users")
      .selectAll()
      .where("email", "=", email)
      .executeTakeFirstOrThrow();
    assert.equal(original.user_key_id, null);
    dialect.guardAccountKeyWrites(
      original.id,
      original.user_key_id,
      original.security_stamp,
      original.account_key_rotation_id,
    );
    const v2UpgradeToken = {
      wrappedUserKey1: fixtureEnvelope("v1-under-v2"),
      wrappedUserKey2: `2.${["iv", "v2-under-v1", "mac"].map(btoa).join("|")}`,
    };
    const upgrade = await requestJson(
      "POST",
      rotateKeys,
      {
        newUserKeyId: blob.encryptedByKeyId,
        wrappedAccountCryptographicState: accountKeys,
        unlockData: { ...unlockData, v2UpgradeToken },
        unlockMethodData: {
          unlockMethod: 1,
          masterPasswordUnlockData: {
            salt: email,
            kdf: { kdfType: 0, iterations: 600_000 },
            masterKeyWrappedUserKey: "v2-first-wrapped-account-key",
            containedKeyId: blob.encryptedByKeyId,
          },
        },
        accountData: { ciphers: [blob], folders: [], sends: [] },
      },
      before.access_token,
    );
    assert.equal(upgrade.status, 200, await upgrade.text());
    await assert.rejects(
      db
        .updateTable("ciphers")
        .set({ name: "stale-encrypted-write" })
        .where("id", "=", cipher.id)
        .execute(),
      /account key changed before write/,
    );
    const upgraded = await expectJson<{
      access_token: string;
      AccountKeys: Record<string, unknown>;
    }>(
      await request("/identity/connect/token", {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          grant_type: "refresh_token",
          refresh_token: before.refresh_token,
        }),
      }),
    );
    assert.deepEqual(upgraded.AccountKeys, {
      object: "privateKeys",
      publicKeyEncryptionKeyPair: {
        ...accountKeys.publicKeyEncryptionKeyPair,
        object: "publicKeyEncryptionKeyPair",
      },
      securityState: accountKeys.securityState,
      signatureKeyPair: {
        object: "signatureKeyPair",
        verifyingKey,
        wrappedSigningKey: accountKeys.signatureKeyPair.wrappedSigningKey,
      },
    });
    const sync = async (token: string) =>
      expectJson<{
        profile: { accountKeys: unknown };
        userDecryption: { v2UpgradeToken?: typeof v2UpgradeToken };
        ciphers: Array<{
          id: string;
          name: string | null;
          data: string;
          key: string;
          revisionDate: string;
        }>;
      }>(
        await request("/api/sync", {
          headers: { authorization: `Bearer ${token}` },
        }),
      );
    const loaded = await sync(before.access_token);
    assert.deepEqual(loaded.userDecryption.v2UpgradeToken, v2UpgradeToken);
    const legacyWrite = await requestJson(
      "POST",
      "/api/ciphers",
      { type: 1, name: "2.old-name" },
      before.access_token,
    );
    assert.equal(legacyWrite.status, 422);
    const legacyFolder = await requestJson(
      "POST",
      "/api/folders",
      { name: "2.old-folder" },
      before.access_token,
    );
    assert.equal(legacyFolder.status, 422);
    assert.deepEqual(loaded.profile.accountKeys, upgraded.AccountKeys);
    assert.equal(loaded.ciphers[0].name, null);
    assert.equal(loaded.ciphers[0].data, envelope);
    assert.equal(loaded.ciphers[0].key, blob.key);
    const readWebSnapshot = async () =>
      expectJson<{
        snapshotToken: string;
        account: { v2: { userKeyId: string; keys: typeof accountKeys } };
      }>(
        await request("/api/edgewarden/accounts/key-rotation", {
          headers: { authorization: `Bearer ${upgraded.access_token}` },
        }),
      );
    const webSnapshot = await readWebSnapshot();
    assert.equal(webSnapshot.account.v2.userKeyId, blob.encryptedByKeyId);
    assert.deepEqual(webSnapshot.account.v2.keys, accountKeys);

    const nextBlob = {
      ...blob,
      key: fixtureEnvelope("item-key-2"),
      lastKnownRevisionDate: loaded.ciphers[0].revisionDate,
      encryptedByKeyId: "2".repeat(32),
    };
    const next = {
      oldMasterKeyAuthenticationHash: oldHash,
      oldUserKeyId: blob.encryptedByKeyId,
      newUserKeyId: nextBlob.encryptedByKeyId,
      accountKeys: {
        ...accountKeys,
        publicKeyEncryptionKeyPair: {
          ...accountKeys.publicKeyEncryptionKeyPair,
          wrappedPrivateKey: fixtureEnvelope("private-key-2"),
        },
        signatureKeyPair: {
          ...accountKeys.signatureKeyPair,
          wrappedSigningKey: fixtureEnvelope("signing-key-2"),
        },
      },
      accountUnlockData: {
        ...unlockData,
        masterPasswordUnlockData: {
          email,
          kdfType: 0,
          kdfIterations: 600_000,
          masterKeyAuthenticationHash: newHash,
          masterKeyEncryptedUserKey: "v2-second-wrapped-account-key",
          containedKeyId: nextBlob.encryptedByKeyId,
        },
      },
      accountData: { ciphers: [nextBlob], folders: [], sends: [] },
    };
    const changedBlob = await requestJson(
      "POST",
      rotatePassword,
      {
        ...next,
        accountData: {
          ...next.accountData,
          ciphers: [
            {
              ...nextBlob,
              data: JSON.stringify({
                ...JSON.parse(envelope),
                envelope: "dGFtcGVyZWQ=",
              }),
            },
          ],
        },
      },
      upgraded.access_token,
    );
    assert.equal(changedBlob.status, 400);
    const changedSigner = await requestJson(
      "POST",
      rotatePassword,
      {
        ...next,
        accountKeys: {
          ...next.accountKeys,
          signatureKeyPair: {
            ...next.accountKeys.signatureKeyPair,
            verifyingKey: "another-signature-key",
          },
        },
      },
      upgraded.access_token,
    );
    assert.equal(changedSigner.status, 400);
    const folder = await expectJson<{ id: string }>(
      await requestJson(
        "POST",
        "/api/folders",
        { name: "7.Zm9sZGVy" },
        upgraded.access_token,
      ),
    );
    const withFolder = {
      ...next,
      accountData: {
        ...next.accountData,
        folders: [{ id: folder.id, name: "7.cmV3cmFwcGVk" }],
      },
    };
    const stale = await requestJson(
      "POST",
      rotatePassword,
      { ...withFolder, snapshotToken: webSnapshot.snapshotToken },
      upgraded.access_token,
    );
    assert.equal(stale.status, 409);
    const currentSnapshot = await readWebSnapshot();
    const rotated = await requestJson(
      "POST",
      rotatePassword,
      { ...withFolder, snapshotToken: currentSnapshot.snapshotToken },
      upgraded.access_token,
    );
    assert.equal(rotated.status, 200, await rotated.text());
    assert.equal((await login(oldHash)).status, 400);
    const after = await expectJson<{ access_token: string }>(
      await login(newHash),
    );
    const finalSync = await sync(after.access_token);
    assert.equal(finalSync.userDecryption.v2UpgradeToken, undefined);
    assert.equal(
      (
        await request("/api/sync", {
          headers: { authorization: `Bearer ${before.access_token}` },
        })
      ).status,
      401,
    );
    const rotatedItem = finalSync.ciphers[0];
    assert.equal(rotatedItem.data, envelope);
    assert.equal(rotatedItem.key, nextBlob.key);
    const legacyEdit = await requestJson(
      "PUT",
      `/api/ciphers/${cipher.id}`,
      {
        type: 1,
        name: "2.legacy-item",
        key: nextBlob.key,
      },
      after.access_token,
    );
    assert.equal(legacyEdit.status, 422);
    const created = await expectJson<{ data: string; name: null }>(
      await requestJson(
        "POST",
        "/api/ciphers",
        { type: 1, data: envelope, key: nextBlob.key },
        after.access_token,
      ),
    );
    assert.equal(created.data, envelope);
    assert.equal(created.name, null);
  });

  test("returns only the caller's complete unlock data for the official key rotation API", async () => {
    const officialEndpoint = "/api/accounts/key-management/key-rotation-data";
    assert.equal((await request(officialEndpoint)).status, 401);
    const { db } = await createDatabase(context.database);
    const account = await registerRotationUser("Rotation metadata account");
    const grantee = await registerRotationUser("Rotation emergency contact");
    const loginResponse = await request("/identity/connect/token", {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "password",
        username: account.email,
        password: MASTER_PASSWORD_HASH,
      }),
    });
    const { access_token } = await expectJson<{ access_token: string }>(
      loginResponse,
    );

    async function registerRotationUser(name: string) {
      const email = `rotation-meta-${crypto.randomUUID()}@example.com`;
      const publicKey = "account-public-key";
      const result = await request("/api/edgewarden/accounts/register", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          email,
          name,
          key: "wrapped-account-key",
          keys: { publicKey, encryptedPrivateKey: "wrapped-private-key" },
          masterPasswordHash: MASTER_PASSWORD_HASH,
          kdf: 0,
          kdfIterations: 600_000,
          adminPassword: context.adminPassword,
        }),
      });
      assert.equal(result.status, 204, await result.text());
      return db
        .selectFrom("users")
        .select(["id", "email", "name", "public_key"])
        .where("email", "=", email)
        .executeTakeFirstOrThrow();
    }
    const trustedId = crypto.randomUUID();
    const passkeyId = crypto.randomUUID();
    const completedKeySet = {
      encrypted_user_key: "wrapped-account-key",
      encrypted_public_key: "wrapped-public-key",
      encrypted_private_key: "private-key-not-returned",
    };
    const currentTime = Math.floor(Date.now() / 1000);
    const deviceDefaults = {
      user_id: account.id,
      name: "Rotation test device",
      type: 1,
      created_at: currentTime,
      updated_at: currentTime,
    };
    await db
      .insertInto("devices")
      .values([
        {
          ...deviceDefaults,
          ...completedKeySet,
          id: trustedId,
          device_identifier: trustedId,
        },
        {
          ...deviceDefaults,
          ...completedKeySet,
          id: crypto.randomUUID(),
          device_identifier: crypto.randomUUID(),
          encrypted_private_key: null,
        },
      ])
      .execute();
    const passkeyDefaults = {
      ...completedKeySet,
      user_id: account.id,
      name: "Rotation test passkey",
      public_key: "credential-public-key",
      created_at: currentTime,
      updated_at: currentTime,
    };
    await db
      .insertInto("webauthn_credentials")
      .values([
        {
          ...passkeyDefaults,
          id: passkeyId,
          credential_id: passkeyId,
          purpose: "login",
          supports_prf: 1,
        },
        {
          ...passkeyDefaults,
          id: crypto.randomUUID(),
          credential_id: crypto.randomUUID(),
          purpose: "login",
          supports_prf: 0,
        },
        {
          ...passkeyDefaults,
          id: crypto.randomUUID(),
          credential_id: crypto.randomUUID(),
          purpose: "twoFactor",
          supports_prf: 1,
        },
      ])
      .execute();
    const outgoingId = crypto.randomUUID();
    const grantDefaults = {
      type: 0,
      status: 2,
      wait_time_days: 7,
      key_encrypted: "wrapped-emergency-key-not-returned",
      created_at: currentTime,
      updated_at: currentTime,
    };
    await db
      .insertInto("emergency_access")
      .values([
        {
          ...grantDefaults,
          id: outgoingId,
          grantor_id: account.id,
          grantee_id: grantee.id,
        },
        {
          ...grantDefaults,
          id: crypto.randomUUID(),
          grantor_id: grantee.id,
          grantee_id: account.id,
        },
      ])
      .execute();
    const metadataResponse = await request(officialEndpoint, {
      headers: { authorization: `Bearer ${access_token}` },
    });
    assert.equal(
      metadataResponse.headers.get("cache-control"),
      "private, no-store",
    );
    const unwrapMetadata = {
      encryptedPublicKey: completedKeySet.encrypted_public_key,
      encryptedUserKey: completedKeySet.encrypted_user_key,
    };
    assert.deepEqual(await expectJson(metadataResponse), {
      object: "keyRotationData",
      organizationPasswordResetKeyData: [],
      emergencyAccessKeyData: [
        {
          id: outgoingId,
          granteeId: grantee.id,
          granteeName: grantee.name,
          granteeEmail: grantee.email,
          publicKey: "account-public-key",
          object: "emergencyAccessKeyData",
        },
      ],
      trustedDeviceKeyData: [
        {
          id: trustedId,
          ...unwrapMetadata,
          object: "trustedDeviceKeyData",
        },
      ],
      passkeyKeyData: [
        {
          id: passkeyId,
          ...unwrapMetadata,
          object: "passkeyKeyData",
        },
      ],
    });
  });

  test("verifies protected actions with single-use account email codes", async () => {
    const email = `action-otp-${crypto.randomUUID()}@example.com`;
    const otherEmail = `action-otp-${crypto.randomUUID()}@example.com`;
    async function registerAndLogin(address: string) {
      const registered = await request("/api/edgewarden/accounts/register", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          email: address,
          masterPasswordHash: MASTER_PASSWORD_HASH,
          adminPassword: context.adminPassword,
          key: "encrypted-test-vault-key",
          kdf: 0,
          kdfIterations: 600_000,
        }),
      });
      assert.equal(registered.status, 204, await registered.text());
      return login(address);
    }
    async function login(address: string, deviceIdentifier?: string) {
      const response = await request("/identity/connect/token", {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          grant_type: "password",
          username: address,
          password: MASTER_PASSWORD_HASH,
          ...(deviceIdentifier ? { deviceIdentifier, deviceType: "14" } : {}),
        }),
      });
      return (await expectJson<{ access_token: string }>(response))
        .access_token;
    }
    let accountToken = await registerAndLogin(email);
    const otherToken = await registerAndLogin(otherEmail);
    const bindings = context.bindings as CloudflareBindings & {
      EMAIL_FROM?: string;
      EMAIL_PROVIDER?: string;
    };
    const { EMAIL: binding, EMAIL_FROM, EMAIL_PROVIDER } = bindings;
    bindings.EMAIL_FROM = "vault@example.com";
    bindings.EMAIL_PROVIDER = "cloudflare";
    let failDelivery = true;
    const delivered: EmailMessageBuilder[] = [];
    bindings.EMAIL = {
      async send(message) {
        if (failDelivery) throw new Error("Test provider unavailable");
        if ("to" in message && "subject" in message) delivered.push(message);
        return { messageId: "account-action-otp-test" };
      },
    };
    const actionRequest = (
      path: string,
      payload?: unknown,
      token?: string,
      method = "POST",
    ) =>
      request(path, {
        method,
        headers: {
          ...(payload === undefined
            ? {}
            : { "content-type": "application/json" }),
          ...(token ? { authorization: `Bearer ${token}` } : {}),
        },
        body: payload === undefined ? undefined : JSON.stringify(payload),
      });
    const post = (action: string, payload?: unknown, token?: string) =>
      actionRequest(`/api/accounts/${action}-otp`, payload, token);
    const issue = () => post("request", undefined, accountToken);
    const verify = (body: unknown, token = accountToken) =>
      post("verify", body, token);
    const resetCooldown = () =>
      context.database
        .prepare(
          "UPDATE account_action_otps SET resend_at = 0 WHERE user_id = (SELECT id FROM users WHERE email = ?)",
        )
        .bind(email)
        .run();
    const readCode = () => {
      const code = delivered.at(-1)?.text?.match(/\b\d{6}\b/)?.[0];
      assert.ok(code);
      return code;
    };
    try {
      assert.equal((await post("request")).status, 401);
      assert.equal((await post("verify", { OTP: "123456" })).status, 401);
      assert.equal((await issue()).status, 502);
      failDelivery = false;
      const [firstStatus, retryStatus] = (await Promise.all([issue(), issue()]))
        .map((response) => response.status)
        .sort();
      assert.deepEqual([firstStatus, retryStatus], [200, 429]);
      assert.equal(delivered.length, 1);
      assert.equal(delivered[0]?.to, email);
      const code = readCode();
      assert.equal((await verify({ OTP: code }, otherToken)).status, 400);
      const verified = await Promise.all([
        verify({ OTP: code }),
        verify({ otp: code }),
      ]);
      assert.deepEqual(
        verified.map((response) => response.status).sort(),
        [200, 400],
      );
      assert.equal((await issue()).status, 429);

      await resetCooldown();
      assert.equal((await issue()).status, 200);
      const nextCode = readCode();
      const incorrectCode = nextCode === "000000" ? "000001" : "000000";
      for (let attempt = 0; attempt < 5; attempt++) {
        assert.equal((await verify({ OTP: incorrectCode })).status, 400);
      }
      assert.equal((await verify({ OTP: nextCode })).status, 400);

      await resetCooldown();
      assert.equal((await issue()).status, 200);
      await context.database
        .prepare(
          "UPDATE account_action_otps SET expires_at = 0 WHERE user_id = (SELECT id FROM users WHERE email = ?)",
        )
        .bind(email)
        .run();
      assert.equal((await verify({ OTP: readCode() })).status, 400);

      const freshCode = async () => {
        await resetCooldown();
        assert.equal((await issue()).status, 200);
        return readCode();
      };
      const deviceIdentifier = crypto.randomUUID();
      const deviceToken = await login(email, deviceIdentifier);
      const initialDeviceKeys = {
        encryptedUserKey: "initial-wrapped-user-key",
        encryptedPublicKey: "initial-wrapped-device-public-key",
        encryptedPrivateKey: "device-wrapped-device-private-key",
      };
      const installKeys = await actionRequest(
        `/api/devices/${deviceIdentifier}/keys`,
        initialDeviceKeys,
        deviceToken,
        "PUT",
      );
      assert.equal(installKeys.status, 200, await installKeys.clone().text());
      const rotatedDeviceKeys = {
        encryptedUserKey: "rotated-wrapped-user-key",
        encryptedPublicKey: "rotated-wrapped-device-public-key",
      };
      const updateTrust = (
        verification: { OTP: string } | { masterPasswordHash: string },
      ) =>
        actionRequest(
          "/api/devices/update-trust",
          {
            ...verification,
            currentDevice: rotatedDeviceKeys,
            otherDevices: null,
          },
          deviceToken,
        );
      const trustCode = await freshCode();
      const updated = await updateTrust({ OTP: trustCode });
      assert.equal(updated.status, 204, await updated.clone().text());
      assert.equal((await updateTrust({ OTP: trustCode })).status, 400);
      assert.equal((await verify({ OTP: trustCode })).status, 400);
      const readDeviceTrust = () =>
        context.database
          .prepare(
            "SELECT encrypted_user_key, encrypted_public_key, encrypted_private_key, mutation_token FROM devices WHERE device_identifier = ?",
          )
          .bind(deviceIdentifier)
          .first();
      const trustBeforeRevocation = await readDeviceTrust();
      assert.equal(
        trustBeforeRevocation?.encrypted_user_key,
        rotatedDeviceKeys.encryptedUserKey,
      );
      assert.equal(
        trustBeforeRevocation?.encrypted_public_key,
        rotatedDeviceKeys.encryptedPublicKey,
      );
      assert.equal(
        trustBeforeRevocation?.encrypted_private_key,
        initialDeviceKeys.encryptedPrivateKey,
      );

      const executeBatch = D1Dialect.prototype.batch;
      let revoked = false;
      const revokeDuringUpdate = vi
        .spyOn(D1Dialect.prototype, "batch")
        .mockImplementation(async function (this: D1Dialect, queries) {
          const first = queries[0];
          const statement = first && ("sql" in first ? first : first.compile());
          if (
            !revoked &&
            statement?.sql.startsWith('update "devices"') &&
            statement.parameters.includes(rotatedDeviceKeys.encryptedUserKey)
          ) {
            revoked = true;
            await context.database
              .prepare(
                "UPDATE devices SET session_stamp = ? WHERE device_identifier = ?",
              )
              .bind(crypto.randomUUID(), deviceIdentifier)
              .run();
          }
          return executeBatch.call(this, queries);
        });
      try {
        assert.equal(
          (await updateTrust({ masterPasswordHash: MASTER_PASSWORD_HASH }))
            .status,
          409,
        );
        assert.ok(revoked);
        assert.deepEqual(await readDeviceTrust(), trustBeforeRevocation);
      } finally {
        revokeDuringUpdate.mockRestore();
      }
      const twoFactor = (path: string, body: unknown, token = accountToken) =>
        actionRequest(`/api/two-factor/${path}`, body, token);
      const getProviderToken = async (provider: string) => {
        const otp = await freshCode();
        const { userVerificationToken } = await expectJson<{
          userVerificationToken: string;
        }>(await twoFactor(`get-${provider}`, { otp }));
        assert.ok(userVerificationToken);
        assert.equal((await verify({ OTP: otp })).status, 400);
        return userVerificationToken;
      };
      await getProviderToken("authenticator");
      await getProviderToken("yubikey");
      const webAuthnToken = await getProviderToken("webauthn");
      const emailToken = await getProviderToken("email");
      await expectJson(
        await twoFactor("get-webauthn-challenge", {
          userVerificationToken: webAuthnToken,
        }),
      );
      assert.equal(
        (
          await twoFactor(
            "get-webauthn-challenge",
            { userVerificationToken: webAuthnToken },
            otherToken,
          )
        ).status,
        400,
      );
      assert.equal(
        (
          await twoFactor("send-email", {
            email,
            userVerificationToken: webAuthnToken,
          })
        ).status,
        400,
      );
      assert.equal(
        (
          await twoFactor("send-email", {
            email,
            userVerificationToken: emailToken,
          })
        ).status,
        200,
      );
      const recoveryOtp = await freshCode();
      await expectJson(await twoFactor("get-recover", { OTP: recoveryOtp }));
      assert.equal((await verify({ OTP: recoveryOtp })).status, 400);

      const apiKeyPath = "/api/accounts/api-key";
      const rotationPath = "/api/accounts/rotate-api-key";
      const keyCode = await freshCode();
      assert.equal(
        (await actionRequest(apiKeyPath, { otp: keyCode }, otherToken)).status,
        400,
      );
      assert.equal(
        (
          await actionRequest(
            apiKeyPath,
            {
              otp: keyCode,
              masterPasswordHash: "incorrect-password",
            },
            accountToken,
          )
        ).status,
        400,
      );
      const key = await expectJson<{ apiKey: string }>(
        await actionRequest(apiKeyPath, { otp: keyCode }, accountToken),
      );
      assert.equal((await verify({ OTP: keyCode })).status, 400);
      assert.equal(
        (await actionRequest(rotationPath, { OTP: keyCode }, accountToken))
          .status,
        400,
      );
      const rotated = await expectJson<{ apiKey: string }>(
        await actionRequest(
          rotationPath,
          { OTP: await freshCode() },
          accountToken,
        ),
      );
      assert.notEqual(rotated.apiKey, key.apiKey);

      const cipher = await expectJson<{ id: string }>(
        await actionRequest(
          "/api/ciphers",
          { type: 1, name: "protected-purge-cipher" },
          accountToken,
        ),
      );
      await expectJson(
        await request(`/api/ciphers/${cipher.id}`, {
          headers: { authorization: `Bearer ${accountToken}` },
        }),
      );
      assert.equal(
        (
          await actionRequest(
            "/api/ciphers/purge",
            { otp: await freshCode() },
            accountToken,
          )
        ).status,
        200,
      );
      assert.equal(
        (
          await request(`/api/ciphers/${cipher.id}`, {
            headers: { authorization: `Bearer ${accountToken}` },
          })
        ).status,
        404,
      );

      const passkeyAction = (suffix: string, body: unknown, method = "POST") =>
        actionRequest(`/api/webauthn${suffix}`, body, accountToken, method);
      const registrationOptions = async () =>
        expectJson<{
          token: string;
          options: { challenge: string; rp: { id: string } };
        }>(
          await passkeyAction("/attestation-options", {
            otp: await freshCode(),
          }),
        );
      const stale = await registrationOptions();
      const signOutCode = await freshCode();
      const signOut = (token: string) =>
        actionRequest(
          "/api/accounts/security-stamp",
          { OTP: signOutCode },
          token,
        );
      assert.equal((await signOut(accountToken)).status, 200);
      assert.equal(
        (
          await actionRequest(
            "/api/accounts/profile",
            undefined,
            accountToken,
            "GET",
          )
        ).status,
        401,
      );
      accountToken = await login(email);
      assert.equal((await signOut(accountToken)).status, 400);
      const staleRegistration = await expectJson<{ message: string }>(
        await passkeyAction("", { token: stale.token, deviceResponse: {} }),
        400,
      );
      assert.match(staleRegistration.message, /challenge token is invalid/);

      const { token: registrationToken, options: creation } =
        await registrationOptions();
      const { publicKey, privateKey } = generateKeyPairSync("ec", {
        namedCurve: "prime256v1",
      });
      const { x, y } = publicKey.export({ format: "jwk" });
      assert.ok(x && y);
      const cose = isoCBOR.encode(
        new Map<number, number | Uint8Array>([
          [1, 2],
          [3, -7],
          [-1, 1],
          [-2, Buffer.from(x, "base64url")],
          [-3, Buffer.from(y, "base64url")],
        ]),
      );
      const rawId = Buffer.from(crypto.randomUUID().replaceAll("-", ""), "hex");
      const credentialId = rawId.toString("base64url");
      const rpHash = createHash("sha256").update(creation.rp.id).digest();
      const registrationData = Buffer.concat([
        rpHash,
        Buffer.from([0x45, 0, 0, 0, 0]),
        Buffer.alloc(16),
        Buffer.from([0, rawId.length]),
        rawId,
        cose,
      ]);
      const attestation = isoCBOR.encode(
        new Map<string, Parameters<typeof isoCBOR.encode>[0]>([
          ["fmt", "none"],
          ["authData", registrationData],
          ["attStmt", new Map()],
        ]),
      );
      const clientData = (type: string, challenge: string) =>
        Buffer.from(
          JSON.stringify({ type, challenge, origin: "http://localhost" }),
        );
      const credential = await expectJson<{ id: string }>(
        await passkeyAction("", {
          token: registrationToken,
          name: "Verified test passkey",
          deviceResponse: {
            id: credentialId,
            rawId: credentialId,
            response: {
              attestationObject: Buffer.from(attestation).toString("base64url"),
              clientDataJSON: clientData(
                "webauthn.create",
                creation.challenge,
              ).toString("base64url"),
            },
          },
        }),
      );
      accountToken = await login(email);
      const assertion = await expectJson<{
        token: string;
        options: { challenge: string };
      }>(
        await passkeyAction("/assertion-options", {
          OTP: await freshCode(),
          credentialId: credential.id,
        }),
      );
      const assertionData = Buffer.concat([
        rpHash,
        Buffer.from([0x05, 0, 0, 0, 1]),
      ]);
      const assertionClientData = clientData(
        "webauthn.get",
        assertion.options.challenge,
      );
      const signature = sign(
        "sha256",
        Buffer.concat([
          assertionData,
          createHash("sha256").update(assertionClientData).digest(),
        ]),
        privateKey,
      );
      const keySet = {
        token: assertion.token,
        encryptedUserKey: "2.aXY=|Y2lwaGVy|bWFj",
        encryptedPublicKey: "2.aXY=|Y2lwaGVy|bWFj",
        encryptedPrivateKey: "2.aXY=|Y2lwaGVy|bWFj",
        deviceResponse: {
          id: credentialId,
          rawId: credentialId,
          response: {
            authenticatorData: assertionData.toString("base64url"),
            clientDataJSON: assertionClientData.toString("base64url"),
            signature: signature.toString("base64url"),
          },
        },
      };
      assert.equal((await passkeyAction("", keySet, "PUT")).status, 200);
      assert.equal((await passkeyAction("", keySet, "PUT")).status, 400);
      assert.equal(
        (
          await passkeyAction(`/${credential.id}/delete`, {
            otp: await freshCode(),
          })
        ).status,
        200,
      );
      accountToken = await login(email);

      const deletionCode = await freshCode();
      assert.equal(
        (
          await actionRequest(
            "/api/accounts",
            { otp: deletionCode },
            accountToken,
            "DELETE",
          )
        ).status,
        204,
      );
      assert.equal(
        (
          await request("/api/accounts/profile", {
            headers: { authorization: `Bearer ${accountToken}` },
          })
        ).status,
        401,
      );
    } finally {
      bindings.EMAIL = binding;
      bindings.EMAIL_FROM = EMAIL_FROM;
      bindings.EMAIL_PROVIDER = EMAIL_PROVIDER;
      await context.database
        .prepare(
          "DELETE FROM account_action_otps WHERE user_id IN (SELECT id FROM users WHERE email = ? OR deleted_email = ?)",
        )
        .bind(email, email)
        .run();
    }
  });

  test("verifies and changes account email without changing the existing vault key", async () => {
    const id = crypto.randomUUID();
    const originalEmail = `email-test-${id}@example.com`;
    const newEmail = `email-changed-${id}@example.com`;
    const legacyEmail = `email-legacy-${id}@example.com`;
    const wrappedKey = "encrypted-original-vault-key";
    const bindings = context.bindings as CloudflareBindings & {
      EMAIL_FROM?: string;
      EMAIL_PROVIDER?: string;
    };
    const { EMAIL: binding, EMAIL_FROM, EMAIL_PROVIDER } = bindings;
    const delivered: EmailMessageBuilder[] = [];
    bindings.EMAIL = {
      async send(message) {
        if ("to" in message && "subject" in message) delivered.push(message);
        return { messageId: "account-email-test" };
      },
    };
    bindings.EMAIL_FROM = "vault@example.com";
    bindings.EMAIL_PROVIDER = "cloudflare";
    const post = (path: string, payload?: unknown, token?: string) =>
      request(path, {
        method: "POST",
        headers: {
          ...(payload === undefined
            ? {}
            : { "content-type": "application/json" }),
          ...(token ? { authorization: `Bearer ${token}` } : {}),
        },
        body: payload === undefined ? undefined : JSON.stringify(payload),
      });
    const login = (
      email: string,
      password = MASTER_PASSWORD_HASH,
      deviceIdentifier?: string,
    ) =>
      request("/identity/connect/token", {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          grant_type: "password",
          username: email,
          password,
          ...(deviceIdentifier ? { deviceIdentifier, deviceType: "0" } : {}),
        }),
      });
    const profile = (token: string) =>
      request("/api/accounts/profile", {
        headers: { authorization: `Bearer ${token}` },
      });
    const revokeBeforeWrite = async (
      path: string,
      body: unknown,
      statementPrefix: string,
    ) => {
      const deviceIdentifier = crypto.randomUUID();
      const { access_token } = await expectJson<{ access_token: string }>(
        await login(originalEmail, MASTER_PASSWORD_HASH, deviceIdentifier),
      );
      const executeBatch = D1Dialect.prototype.batch;
      let revoked = false;
      const batch = vi
        .spyOn(D1Dialect.prototype, "batch")
        .mockImplementation(async function (this: D1Dialect, queries) {
          const first = queries[0];
          const statement = first && ("sql" in first ? first : first.compile());
          if (
            !revoked &&
            statement?.sql.trimStart().startsWith(statementPrefix)
          ) {
            revoked = true;
            await context.database
              .prepare(
                "UPDATE devices SET session_stamp = ? WHERE device_identifier = ?",
              )
              .bind(crypto.randomUUID(), deviceIdentifier)
              .run();
          }
          return executeBatch.call(this, queries);
        });
      try {
        const response = await post(path, body, access_token);
        assert.ok(revoked, "The request did not reach its write");
        return response;
      } finally {
        batch.mockRestore();
      }
    };
    try {
      const registered = await post("/api/edgewarden/accounts/register", {
        email: originalEmail,
        masterPasswordHash: MASTER_PASSWORD_HASH,
        key: wrappedKey,
        kdf: 0,
        kdfIterations: 600_000,
      });
      assert.equal(registered.status, 204, await registered.clone().text());
      const first = await login(originalEmail);
      assert.equal(first.status, 200);
      const session = await first.json<{
        access_token: string;
        refresh_token: string;
      }>();
      const jwt = (token: string) =>
        JSON.parse(Buffer.from(token.split(".")[1], "base64url").toString());
      assert.equal(jwt(session.access_token).email_verified, false);
      const sendVerifyEmail = () =>
        post("/api/accounts/verify-email", undefined, session.access_token);
      const requests = await Promise.all([
        sendVerifyEmail(),
        sendVerifyEmail(),
      ]);
      assert.deepEqual(
        requests.map((response) => response.status),
        [200, 200],
      );
      assert.equal(delivered.length, 1);
      assert.equal(delivered[0]?.to, originalEmail);
      const url = delivered[0]?.text?.match(/https?:\/\/[^\s]+/)?.[0];
      assert.ok(url);
      const verification = Object.fromEntries(
        new URLSearchParams(new URL(url).hash.slice(1)),
      );
      assert.equal(
        (
          await post("/api/accounts/verify-email-token", {
            ...verification,
            token: "wrong-token",
          })
        ).status,
        400,
      );
      const verifications = await Promise.all([
        post("/api/accounts/verify-email-token", verification),
        post("/api/accounts/verify-email-token", verification),
      ]);
      assert.deepEqual(
        verifications.map((response) => response.status).sort(),
        [200, 400],
      );
      assert.equal(
        (
          await (
            await profile(session.access_token)
          ).json<{ emailVerified: boolean }>()
        ).emailVerified,
        true,
      );

      const proof = { masterPasswordHash: MASTER_PASSWORD_HASH, newEmail };
      const revokedStart = await revokeBeforeWrite(
        "/api/accounts/email-token",
        proof,
        "INSERT INTO account_email_challenges",
      );
      assert.equal(revokedStart.status, 200);
      assert.equal(delivered.length, 1);
      const start = await post(
        "/api/accounts/email-token",
        proof,
        session.access_token,
      );
      assert.equal(start.status, 200, await start.clone().text());
      assert.equal(delivered[1]?.to, newEmail);
      const code = delivered[1]?.text?.match(/\b\d{6}\b/)?.[0];
      assert.ok(code);
      for (const token of [code, "incorrect"]) {
        const revokedChange = await revokeBeforeWrite(
          "/api/accounts/email",
          { ...proof, token },
          'update "users"',
        );
        assert.equal(revokedChange.status, 400);
      }
      assert.deepEqual(
        await context.database
          .prepare(
            "SELECT attempts FROM account_email_challenges WHERE user_id = ? AND purpose = 'change'",
          )
          .bind(verification.userId)
          .first(),
        { attempts: 0 },
      );
      assert.equal(delivered.length, 2);
      assert.equal((await profile(session.access_token)).status, 200);
      assert.equal(
        (
          await post(
            "/api/accounts/email",
            { ...proof, token: "incorrect" },
            session.access_token,
          )
        ).status,
        400,
      );
      const change = await post(
        "/api/accounts/email",
        { ...proof, token: code },
        session.access_token,
      );
      assert.equal(change.status, 200, await change.clone().text());
      assert.equal(delivered[2]?.to, originalEmail);
      assert.equal((await profile(session.access_token)).status, 401);
      assert.equal(
        (
          await request("/identity/connect/token", {
            method: "POST",
            headers: { "content-type": "application/x-www-form-urlencoded" },
            body: new URLSearchParams({
              grant_type: "refresh_token",
              refresh_token: session.refresh_token,
            }),
          })
        ).status,
        400,
      );
      assert.equal((await login(originalEmail)).ok, false);
      const prelogin = await post("/identity/accounts/prelogin/password", {
        email: newEmail,
      });
      assert.equal(
        (await prelogin.json<{ salt: string }>()).salt,
        originalEmail,
      );
      const after = await login(
        newEmail,
        MASTER_PASSWORD_HASH,
        crypto.randomUUID(),
      );
      assert.equal(after.status, 200, await after.clone().text());
      const changedAccount = await after.json<{
        access_token: string;
        Key: string;
      }>();
      assert.equal(changedAccount.Key, wrappedKey);
      assert.equal(jwt(changedAccount.access_token).email_verified, true);

      const legacy = { ...proof, newEmail: legacyEmail };
      assert.equal(
        (
          await post(
            "/api/accounts/email-token",
            legacy,
            changedAccount.access_token,
          )
        ).status,
        200,
      );
      const legacyCode = delivered[3]?.text?.match(/\b\d{6}\b/)?.[0];
      assert.ok(legacyCode);
      const broadcasts: unknown[] = [];
      const originalRealtime = bindings.REALTIME;
      bindings.REALTIME = {
        getByName: () => ({
          fetch: async (_input: RequestInfo, init: RequestInit) => {
            broadcasts.push(JSON.parse(String(init.body)));
            return new Response(null, { status: 204 });
          },
        }),
      } as unknown as CloudflareBindings["REALTIME"];
      try {
        const legacyChange = await post(
          "/api/accounts/email",
          {
            ...legacy,
            token: legacyCode,
            newMasterPasswordHash: "legacy-new-password-hash",
            key: "rewrapped-for-legacy-client",
          },
          changedAccount.access_token,
        );
        assert.equal(legacyChange.status, 200, await legacyChange.clone().text());
        assert.equal(broadcasts.length, 1);
        assert.equal((broadcasts[0] as { type: string }).type, "logout");
        assert.equal(
          (broadcasts[0] as { contextId: string | null }).contextId,
          null,
        );
      } finally {
        bindings.REALTIME = originalRealtime;
      }
      const legacyPrelogin = await post(
        "/identity/accounts/prelogin/password",
        { email: legacyEmail },
      );
      assert.equal(
        (await legacyPrelogin.json<{ salt: string }>()).salt,
        legacyEmail,
      );
      const legacySession = await login(
        legacyEmail,
        "legacy-new-password-hash",
      );
      assert.equal(legacySession.status, 200);
      assert.equal(
        (await legacySession.json<{ Key: string }>()).Key,
        "rewrapped-for-legacy-client",
      );
    } finally {
      Object.assign(bindings, { EMAIL: binding, EMAIL_FROM, EMAIL_PROVIDER });
      await context.database
        .prepare("DELETE FROM users WHERE email IN (?, ?, ?)")
        .bind(originalEmail, newEmail, legacyEmail)
        .run();
    }
  });

  test.each(["web", "client"] as const)(
    "enrolls email two-step login and sends a recovery notice via %s",
    async (entryPoint) => {
      const email = `email-2fa-${crypto.randomUUID()}@example.com`;
      const recipient = `email-2fa-backup-${crypto.randomUUID()}@example.com`;
      await withLoginEmail(
        context,
        email,
        async ({ delivered, json, login }) => {
          const first = await expectJson<{
            access_token: string;
            refresh_token: string;
          }>(await login());
          const token = first.access_token;
          const { userVerificationToken } = await expectJson<{
            userVerificationToken: string;
          }>(
            await json(
              "/api/two-factor/get-email",
              { secret: MASTER_PASSWORD_HASH },
              token,
            ),
          );
          const change = { email: recipient, userVerificationToken };
          assert.equal(
            (await json("/api/two-factor/send-email", change, token)).status,
            200,
          );
          assert.equal(delivered[0]?.to, recipient);
          const enrollmentCode = otpFromMail(delivered[0]);
          assert.equal(
            (
              await json(
                "/api/two-factor/email",
                { ...change, email, token: enrollmentCode },
                token,
                "PUT",
              )
            ).status,
            400,
          );
          const { recoveryCode } = await expectJson<{ recoveryCode: string }>(
            await json(
              "/api/two-factor/email",
              { ...change, token: enrollmentCode },
              token,
              "PUT",
            ),
          );
          assert.ok(recoveryCode);
          assert.equal(
            (
              await request("/api/accounts/profile", {
                headers: { authorization: `Bearer ${token}` },
              })
            ).status,
            401,
          );
          assert.equal(
            (
              await request("/identity/connect/token", {
                method: "POST",
                body: new URLSearchParams({
                  grant_type: "refresh_token",
                  refresh_token: first.refresh_token,
                }),
              })
            ).status,
            400,
          );

          const required = await expectJson<{
            TwoFactorProviders: string[];
            TwoFactorProviders2: Record<string, { Email: string }>;
          }>(await login(), 400);
          assert.deepEqual(required.TwoFactorProviders, ["1"]);
          assert.equal(
            required.TwoFactorProviders2["1"]?.Email,
            "e***@example.com",
          );
          assert.equal(delivered[1]?.to, recipient);
          const loginCode = otpFromMail(delivered[1]);

          const invalidCode = loginCode === "000000" ? "111111" : "000000";
          assert.equal(
            (
              await login({
                twoFactorProvider: "1",
                twoFactorToken: invalidCode,
              })
            ).status,
            400,
          );
          const withCode = () =>
            login({ twoFactorProvider: "1", twoFactorToken: loginCode });
          const attempts = await Promise.all([withCode(), withCode()]);
          assert.deepEqual(
            attempts.map((result) => result.status).sort(),
            [200, 400],
          );
          assert.equal(
            (
              await json("/api/two-factor/send-email-login", {
                email,
                secret: "incorrect",
              })
            ).status,
            400,
          );
          assert.equal(delivered.length, 2);
          assert.equal(
            (
              await json("/api/two-factor/send-email-login", {
                email,
                secret: MASTER_PASSWORD_HASH,
              })
            ).status,
            200,
          );
          assert.equal(delivered[2]?.to, recipient);
          const recoverInWeb = (code: string) =>
            json("/identity/accounts/recover-2fa", {
              email,
              masterPasswordHash: MASTER_PASSWORD_HASH,
              recoveryCode: code,
            });
          const recoverInClient = (code: string) =>
            login({ twoFactorProvider: "8", twoFactorToken: code });
          const recover = entryPoint === "web" ? recoverInWeb : recoverInClient;
          const incorrectCode =
            recoveryCode === "1111111111111111"
              ? "0000000000000000"
              : "1111111111111111";
          assert.equal((await recover(incorrectCode)).status, 400);
          assert.equal(delivered.length, 3);
          assert.equal(
            (await recover(recoveryCode)).status,
            entryPoint === "web" ? 204 : 200,
          );
          assert.equal((await recoverInWeb(recoveryCode)).status, 400);
          assert.equal(delivered.length, 4);
          const notice = delivered[3];
          assert.equal(notice.to, email);
          assert.equal(notice.subject, "Two-step login was turned off");
          for (const content of [notice.text, notice.html]) {
            assert.ok(typeof content === "string");
            assert.ok(content.includes("Two-step login was turned off"));
            assert.ok(!content.includes(recoveryCode));
            assert.ok(!content.includes(MASTER_PASSWORD_HASH));
            assert.ok(!content.includes("http"));
          }
          assert.equal((await login()).status, 200);
        },
      );
    },
  );

  test("notifies the account once when concurrent logins register a new device", async () => {
    const email = `device-notice-${crypto.randomUUID()}@example.com`;
    await withLoginEmail(context, email, async ({ delivered, login }) => {
      const known = { deviceIdentifier: crypto.randomUUID() };
      assert.equal((await login(known)).status, 200);
      assert.equal(delivered.length, 0, "New account grace period");
      await context.database
        .prepare("UPDATE users SET created_at = 1 WHERE email = ?")
        .bind(email)
        .run();
      assert.equal((await login(known)).status, 200);
      assert.equal(delivered.length, 0, "Existing device");
      const device = {
        deviceIdentifier: crypto.randomUUID(),
        deviceName: "Private device name",
      };
      assert.equal((await login({ ...device, password: "wrong" })).status, 400);
      assert.equal(delivered.length, 0, "Failed sign-in");
      const results = await Promise.all([login(device), login(device)]);
      assert.deepEqual(
        results.map((result) => result.status),
        [200, 200],
      );
      assert.equal((await login(device)).status, 200);
      assert.equal(delivered.length, 1);
      const notice = delivered[0];
      assert.equal(notice.to, email);
      assert.equal(notice.subject, "New device signed in to Edgewarden");
      assert.ok(notice.text?.includes("A new device signed in"));
      assert.ok(!notice.text?.includes(device.deviceName));
      assert.ok(!notice.text?.includes(device.deviceIdentifier));
      assert.ok(!notice.text?.includes("http"));
    });
  });

  test("requires a new-device code only when enabled and binds it to the requesting device", async () => {
    const email = `device-email-${crypto.randomUUID()}@example.com`;
    await withLoginEmail(
      context,
      email,
      async ({ delivered, json, login }) => {
        const id = crypto.randomUUID();
        const known = await expectJson<{ access_token: string }>(
          await login({ deviceIdentifier: id }),
        );
        await context.database
          .prepare("UPDATE users SET created_at = 1 WHERE email = ?")
          .bind(email)
          .run();
        const challengeDevice = crypto.randomUUID();
        const otherDevice = crypto.randomUUID();
        const first = await expectJson<{
          error: string;
          error_description: string;
          ErrorModel: { Message: string; Object: string };
        }>(await login({ deviceIdentifier: challengeDevice }), 400);
        assert.equal(first.error, "device_error");
        assert.equal(
          first.error_description,
          "New device verification required",
        );
        assert.deepEqual(first.ErrorModel, {
          Message: "new device verification required",
          Object: "error",
        });
        assert.equal(delivered[0]?.to, email);
        const code = otpFromMail(delivered[0]);
        const wrongDevice = await expectJson<{
          error_description: string;
          ErrorModel: { Message: string };
        }>(
          await login({ deviceIdentifier: otherDevice, NewDeviceOtp: code }),
          400,
        );
        assert.equal(wrongDevice.error_description, "Invalid New Device OTP");
        assert.equal(wrongDevice.ErrorModel.Message, "invalid new device otp");
        assert.equal((await login({ deviceIdentifier: id })).status, 200);
        assert.equal(delivered.length, 1);

        await context.database
          .prepare(
            "UPDATE login_email_codes SET resend_at = 0, expires_at = 1 WHERE recipient = ? AND scope = ?",
          )
          .bind(email, challengeDevice)
          .run();
        assert.equal(
          (
            await json("/api/accounts/resend-new-device-otp", {
              email,
              masterPasswordHash: context.masterPasswordHash,
            })
          ).status,
          200,
        );
        const resent = otpFromMail(delivered[1]);
        const verified = await expectJson<{ access_token: string }>(
          await login({
            deviceIdentifier: challengeDevice,
            NewDeviceOtp: resent,
          }),
        );
        const claims = JSON.parse(
          Buffer.from(
            verified.access_token.split(".")[1],
            "base64url",
          ).toString(),
        );
        assert.equal(claims.email_verified, true);
        assert.equal(delivered.length, 3);
        assert.equal(
          delivered[2]?.subject,
          "New device signed in to Edgewarden",
        );
        const replay = await expectJson<{ error_description: string }>(
          await login({
            deviceIdentifier: crypto.randomUUID(),
            newDeviceOtp: resent,
          }),
          400,
        );
        assert.equal(replay.error_description, "Invalid New Device OTP");
        assert.equal(
          (await login({ deviceIdentifier: otherDevice })).status,
          400,
        );
        const otherCode = otpFromMail(delivered[3]);
        assert.equal(
          (
            await login({
              deviceIdentifier: otherDevice,
              newDeviceOtp: otherCode,
            })
          ).status,
          200,
        );
        assert.equal(
          (
            await json(
              "/api/accounts/verify-devices",
              {
                verifyDevices: false,
                secret: MASTER_PASSWORD_HASH,
              },
              known.access_token,
              "PUT",
            )
          ).status,
          200,
        );
        assert.equal(
          (await login({ deviceIdentifier: crypto.randomUUID() })).status,
          200,
        );
        assert.equal(delivered.length, 6);
      },
      true,
    );
  });

  test("supports current official device management and trust key retrieval", async () => {
    const headers = {
      authorization: `Bearer ${context.memberAccessToken}`,
      "content-type": "application/json",
    };
    const identifier = `official-device-${crypto.randomUUID()}`.slice(0, 50);
    const created = await request("/api/devices", {
      method: "POST",
      headers,
      body: JSON.stringify({
        type: 14,
        name: "Official client",
        identifier,
      }),
    });
    assert.equal(created.status, 200, await created.clone().text());
    const device = await created.json<{
      id: string;
      identifier: string;
      name: string;
      type: number;
      object: string;
      creationDate: string;
    }>();
    assert.equal(device.identifier, identifier);
    assert.equal(device.name, "Official client");
    assert.equal(device.type, 14);
    assert.equal(device.object, "device");

    const updated = await request(`/api/devices/${device.id}`, {
      method: "PUT",
      headers,
      body: JSON.stringify({
        type: 15,
        name: "Updated official client",
        identifier,
      }),
    });
    assert.equal(updated.status, 200, await updated.clone().text());
    assert.deepEqual(
      await updated.json<{ name: string; type: number }>().then((body) => ({
        name: body.name,
        type: body.type,
      })),
      { name: "Updated official client", type: 15 },
    );

    const keysPath = `/api/devices/${identifier}/retrieve-keys`;
    const retrieveKeys = (accessToken: string) =>
      request(keysPath, {
        method: "POST",
        headers: { authorization: `Bearer ${accessToken}` },
      });
    const untrusted = await expectJson<{
      encryptedUserKey: string | null;
      encryptedPublicKey: string | null;
    }>(await retrieveKeys(context.memberAccessToken));
    assert.equal(untrusted.encryptedUserKey, null);
    assert.equal(untrusted.encryptedPublicKey, null);
    const trusted = await request(`/api/devices/${identifier}/keys`, {
      method: "PUT",
      headers,
      body: JSON.stringify({
        encryptedUserKey: "device-wrapped-user-key",
        encryptedPublicKey: "user-wrapped-device-public-key",
        encryptedPrivateKey: "device-wrapped-device-private-key",
      }),
    });
    assert.equal(trusted.status, 200, await trusted.clone().text());
    const response = await retrieveKeys(context.memberAccessToken);
    assert.equal(response.headers.get("cache-control"), "no-store");
    assert.deepEqual(await expectJson(response), {
      id: device.id,
      identifier,
      name: "Updated official client",
      type: 15,
      creationDate: device.creationDate,
      encryptedUserKey: "device-wrapped-user-key",
      encryptedPublicKey: "user-wrapped-device-public-key",
      object: "protectedDevice",
    });
    assert.equal((await retrieveKeys(context.accessToken)).status, 404);
    assert.equal((await request(keysPath, { method: "POST" })).status, 401);

    const error = vi
      .spyOn(console, "error")
      .mockImplementation(() => undefined);
    try {
      const lostTrust = await request("/api/devices/lost-trust", {
        method: "POST",
        headers,
      });
      assert.equal(lostTrust.status, 204);
      const entry = error.mock.calls
        .map(
          ([message]) => JSON.parse(String(message)) as Record<string, unknown>,
        )
        .find((candidate) => candidate.event === "device.trust.lost");
      assert.ok(entry);
      assert.equal("userId" in entry, false);
    } finally {
      error.mockRestore();
    }

    const deactivatePath = `/api/devices/${device.id}/deactivate`;
    const unauthorized = await request(deactivatePath, {
      method: "POST",
      headers: { authorization: `Bearer ${context.accessToken}` },
    });
    assert.equal(unauthorized.status, 404);
    const removed = await request(deactivatePath, {
      method: "POST",
      headers,
    });
    assert.equal(removed.status, 200, await removed.clone().text());
    assert.equal((await retrieveKeys(context.memberAccessToken)).status, 404);
  });

  test("keeps device lists and approvals on the latest eligible login request", async () => {
    const db = context.database;
    const headers = { authorization: `Bearer ${context.memberAccessToken}` };
    const identifier = crypto.randomUUID();
    const unregisteredIdentifier = crypto.randomUUID();
    const timestamp = now();
    const userId = async (email: string) => {
      const user = await db
        .prepare("SELECT id FROM users WHERE email=?")
        .bind(email)
        .first<{ id: string }>();
      assert.ok(user);
      return user.id;
    };
    const [memberId, ownerId] = await Promise.all([
      userId(MEMBER_EMAIL),
      userId(EMAIL),
    ]);
    const deviceId = crypto.randomUUID();
    const addRequest = async (
      owner: string,
      type: number,
      createdAt: number,
      requestIdentifier = identifier,
    ) => {
      const id = crypto.randomUUID();
      await db
        .prepare(
          `INSERT INTO auth_requests
           (id,user_id,type,request_device_identifier,request_device_type,access_code_hash,public_key,creation_date)
           VALUES (?,?,?,?,14,'test-hash','test-public-key',?)`,
        )
        .bind(id, owner, type, requestIdentifier, createdAt)
        .run();
      return id;
    };
    const readDevice = async () => {
      const list = await expectJson<{
        data: {
          id: string;
          devicePendingAuthRequest: { id: string; creationDate: string } | null;
        }[];
      }>(await request("/api/devices", { headers }));
      const device = list.data.find((entry) => entry.id === deviceId);
      assert.ok(device);
      return device.devicePendingAuthRequest;
    };
    const readPending = async () => {
      const list = await expectJson<{
        data: {
          id: string;
          requestDeviceIdentifier: string;
          requestDeviceId: string | null;
        }[];
      }>(await request("/api/auth-requests/pending", { headers }));
      return list.data
        .filter(({ requestDeviceIdentifier }) =>
          [identifier, unregisteredIdentifier].includes(requestDeviceIdentifier),
        )
        .map(({ id, requestDeviceId }) => ({ id, requestDeviceId }));
    };
    const decide = (id: string, approved: boolean) =>
      request(`/api/auth-requests/${id}`, {
        method: "PUT",
        headers: { ...headers, "content-type": "application/json" },
        body: JSON.stringify({
          deviceIdentifier: identifier,
          requestApproved: approved,
          key: approved ? "test-encrypted-key" : null,
        }),
      });

    await db
      .prepare(
        "INSERT INTO devices (id,user_id,device_identifier,name,type,created_at,updated_at) VALUES (?,?,?,'Device approval test',14,?,?)",
      )
      .bind(deviceId, memberId, identifier, timestamp, timestamp)
      .run();
    try {
      await addRequest(memberId, 0, timestamp - AUTH_REQUEST_TTL_SECONDS - 1);
      await addRequest(ownerId, 0, timestamp);
      assert.equal(await readDevice(), null);
      assert.deepEqual(await readPending(), []);
      await addRequest(memberId, 0, timestamp - 1);
      const superseded = await addRequest(memberId, 1, timestamp - 1);
      const latest = await addRequest(memberId, 0, timestamp - 1);
      await addRequest(memberId, 2, timestamp);
      const unregistered = await addRequest(
        memberId,
        0,
        timestamp,
        unregisteredIdentifier,
      );
      assert.deepEqual(await readDevice(), {
        id: latest,
        creationDate: toIso(timestamp - 1),
      });
      assert.deepEqual(await readPending(), [
        { id: unregistered, requestDeviceId: null },
        { id: latest, requestDeviceId: deviceId },
      ]);
      assert.equal((await decide(latest, false)).status, 200);
      assert.equal(await readDevice(), null);
      assert.deepEqual(await readPending(), [
        { id: unregistered, requestDeviceId: null },
      ]);
      assert.equal((await decide(superseded, true)).status, 409);

      const next = await addRequest(memberId, 0, timestamp - 1);
      assert.equal((await decide(next, true)).status, 200);
      assert.equal(await readDevice(), null);
      assert.deepEqual(await readPending(), [
        { id: unregistered, requestDeviceId: null },
      ]);
    } finally {
      await db.batch([
        db
          .prepare(
            "DELETE FROM auth_requests WHERE request_device_identifier IN (?,?)",
          )
          .bind(identifier, unregisteredIdentifier),
        db.prepare("DELETE FROM devices WHERE id=?").bind(deviceId),
      ]);
    }
  });

  test("requires current user verification for authenticator secrets", async () => {
    const headers = {
      authorization: `Bearer ${context.memberAccessToken}`,
      "content-type": "application/json",
    };
    const missingVerification = await request(
      "/api/two-factor/get-authenticator",
      {
        method: "POST",
        headers,
        body: "{}",
      },
    );
    assert.equal(missingVerification.status, 400);

    const wrongVerification = await request(
      "/api/two-factor/get-authenticator",
      {
        method: "POST",
        headers,
        body: JSON.stringify({ masterPasswordHash: "wrong" }),
      },
    );
    assert.equal(wrongVerification.status, 400);

    const verified = await request("/api/two-factor/get-authenticator", {
      method: "POST",
      headers,
      body: JSON.stringify({ masterPasswordHash: MASTER_PASSWORD_HASH }),
    });
    assert.equal(verified.status, 200, await verified.clone().text());
    const setup = await verified.json<{
      authenticator: { key: string; enabled: boolean };
      userVerificationToken: string;
      key?: string;
      enabled?: boolean;
    }>();
    assert.ok(setup.authenticator.key);
    assert.ok(setup.userVerificationToken);
    assert.equal(setup.key, undefined);
    assert.equal(setup.enabled, undefined);

    const missingSetupToken = await request("/api/two-factor/authenticator", {
      method: "PUT",
      headers,
      body: JSON.stringify({
        key: setup.authenticator.key,
        token: "000000",
      }),
    });
    assert.equal(missingSetupToken.status, 400);

    const forgedSetupToken = await request("/api/two-factor/authenticator", {
      method: "PUT",
      headers,
      body: JSON.stringify({
        key: setup.authenticator.key,
        token: "000000",
        userVerificationToken: "forged",
      }),
    });
    assert.equal(forgedSetupToken.status, 400);

    const legacyUpdate = await request("/api/two-factor/authenticator", {
      method: "POST",
      headers,
      body: JSON.stringify({
        key: setup.authenticator.key,
        token: "000000",
        userVerificationToken: setup.userVerificationToken,
      }),
    });
    assert.equal(legacyUpdate.status, 404);

    const legacyDelete = await request("/api/two-factor/authenticator", {
      method: "DELETE",
      headers,
      body: JSON.stringify({ masterPasswordHash: MASTER_PASSWORD_HASH }),
    });
    assert.equal(legacyDelete.status, 400);

    const missingRecoveryVerification = await request(
      "/api/two-factor/get-recover",
      {
        method: "POST",
        headers,
        body: "{}",
      },
    );
    assert.equal(missingRecoveryVerification.status, 400);

    const recovery = await request("/api/two-factor/get-recover", {
      method: "POST",
      headers,
      body: JSON.stringify({ masterPasswordHash: MASTER_PASSWORD_HASH }),
    });
    assert.equal(recovery.status, 200, await recovery.clone().text());
    assert.deepEqual(await recovery.json(), {
      code: null,
      object: "twoFactorRecover",
    });
  });

  test("manages an authenticator through the current verification-token contract", async () => {
    const email = `authenticator-contract-${crypto.randomUUID()}@example.com`;
    const registration = await request("/api/edgewarden/accounts/register", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        email,
        name: "Authenticator contract",
        masterPasswordHash: MASTER_PASSWORD_HASH,
        key: "encrypted-authenticator-contract-key",
        kdf: 0,
        kdfIterations: 600_000,
      }),
    });
    assert.equal(registration.status, 204, await registration.clone().text());

    const login = async (twoFactorToken?: string) => {
      const form = new URLSearchParams({
        grant_type: "password",
        username: email,
        password: MASTER_PASSWORD_HASH,
      });
      if (twoFactorToken) {
        form.set("twoFactorProvider", "0");
        form.set("twoFactorToken", twoFactorToken);
      }
      return request("/identity/connect/token", {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded" },
        body: form,
      });
    };

    const initialLogin = await login();
    assert.equal(initialLogin.status, 200, await initialLogin.clone().text());
    const initialAccessToken = (
      await initialLogin.json<{ access_token: string }>()
    ).access_token;
    const headers = (accessToken: string) => ({
      authorization: `Bearer ${accessToken}`,
      "content-type": "application/json",
    });
    const getSetup = await request("/api/two-factor/get-authenticator", {
      method: "POST",
      headers: headers(initialAccessToken),
      body: JSON.stringify({ masterPasswordHash: MASTER_PASSWORD_HASH }),
    });
    assert.equal(getSetup.status, 200, await getSetup.clone().text());
    const setup = await getSetup.json<{
      authenticator: { key: string; enabled: boolean };
      userVerificationToken: string;
    }>();
    assert.equal(setup.authenticator.enabled, false);
    const totp = new OTPAuth.TOTP({
      secret: OTPAuth.Secret.fromBase32(setup.authenticator.key),
      digits: 6,
      period: 30,
    });
    const enabled = await request("/api/two-factor/authenticator", {
      method: "PUT",
      headers: headers(initialAccessToken),
      body: JSON.stringify({
        key: setup.authenticator.key,
        token: totp.generate(),
        userVerificationToken: setup.userVerificationToken,
      }),
    });
    assert.equal(enabled.status, 200, await enabled.clone().text());
    assert.ok((await enabled.json<{ recoveryCode: string }>()).recoveryCode);
    assert.equal(
      (
        await request("/api/accounts/profile", {
          headers: headers(initialAccessToken),
        })
      ).status,
      401,
    );

    const secondLogin = await login(totp.generate());
    assert.equal(secondLogin.status, 200, await secondLogin.clone().text());
    const secondAccessToken = (
      await secondLogin.json<{ access_token: string }>()
    ).access_token;
    const getRemoval = await request("/api/two-factor/get-authenticator", {
      method: "POST",
      headers: headers(secondAccessToken),
      body: JSON.stringify({ masterPasswordHash: MASTER_PASSWORD_HASH }),
    });
    assert.equal(getRemoval.status, 200, await getRemoval.clone().text());
    const removal = await getRemoval.json<{
      authenticator: { key: string; enabled: boolean };
      userVerificationToken: string;
    }>();
    assert.equal(removal.authenticator.enabled, true);
    assert.equal(removal.authenticator.key, setup.authenticator.key);

    const disabled = await request("/api/two-factor/authenticator", {
      method: "DELETE",
      headers: headers(secondAccessToken),
      body: JSON.stringify({
        key: removal.authenticator.key,
        userVerificationToken: removal.userVerificationToken,
      }),
    });
    assert.equal(disabled.status, 204, await disabled.clone().text());
    const stored = await context.database
      .prepare(
        "SELECT totp_secret, totp_recovery_code FROM users WHERE email = ?",
      )
      .bind(email)
      .first<{
        totp_secret: string | null;
        totp_recovery_code: string | null;
      }>();
    assert.equal(stored?.totp_secret, null);
    assert.equal(stored?.totp_recovery_code, null);
  });

  test("keeps approved device logins pending until account 2FA succeeds", async () => {
    const secret = "JBSWY3DPEHPK3PXP";
    const encryptedSecret = await encryptCredential(
      secret,
      DATA_ENCRYPTION_SECRET,
      "totp-secret",
    );
    const member = await context.database
      .prepare("SELECT id FROM users WHERE email = ?")
      .bind(MEMBER_EMAIL)
      .first<{ id: string }>();
    assert.ok(member?.id);
    await context.database
      .prepare("UPDATE users SET totp_secret = ? WHERE id = ?")
      .bind(encryptedSecret, member.id)
      .run();
    invalidateUserCache(member.id);

    try {
      const accessCode = crypto.randomUUID().replaceAll("-", "").slice(0, 25);
      const created = await request("/api/auth-requests", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          email: MEMBER_EMAIL,
          type: 0,
          deviceIdentifier: `device-${crypto.randomUUID()}`,
          deviceType: 14,
          accessCode,
          publicKey: "test-public-key",
        }),
      });
      assert.equal(created.status, 200, await created.clone().text());
      const authRequest = await created.json<{ id: string }>();
      const approved = await request(`/api/auth-requests/${authRequest.id}`, {
        method: "PUT",
        headers: {
          authorization: `Bearer ${context.memberAccessToken}`,
          "content-type": "application/json",
        },
        body: JSON.stringify({
          requestApproved: true,
          deviceIdentifier: "member-test-device",
          key: "encrypted-key",
          masterPasswordHash: null,
        }),
      });
      assert.equal(approved.status, 200, await approved.clone().text());
      const form = new URLSearchParams({
        grant_type: "password",
        username: MEMBER_EMAIL,
        password: accessCode,
        authRequest: authRequest.id,
        client_id: "web",
        deviceIdentifier: "approved-login-device",
        deviceName: "Approved browser",
        deviceType: "14",
      });
      const challenge = await request("/identity/connect/token", {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded" },
        body: form,
      });
      assert.equal(challenge.status, 400, await challenge.clone().text());
      assert.equal(
        await context.database
          .prepare("SELECT authentication_date FROM auth_requests WHERE id = ?")
          .bind(authRequest.id)
          .first<{ authentication_date: number | null }>()
          .then((row) => row?.authentication_date),
        null,
      );

      form.set("twoFactorProvider", "0");
      form.set("twoFactorRemember", "1");
      form.set(
        "twoFactorToken",
        new OTPAuth.TOTP({
          secret: OTPAuth.Secret.fromBase32(secret),
          digits: 6,
          period: 30,
        }).generate(),
      );
      const completed = await request("/identity/connect/token", {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded" },
        body: form,
      });
      assert.equal(completed.status, 200, await completed.clone().text());
      assert.ok(
        completed.headers
          .getSetCookie()
          .some((cookie) => cookie.includes("edgewarden_2fa_")),
      );
    } finally {
      await context.database.batch([
        context.database
          .prepare("UPDATE users SET totp_secret = NULL WHERE id = ?")
          .bind(member.id),
        context.database
          .prepare(
            "DELETE FROM device_trust_tokens WHERE user_id = ? AND device_identifier = ?",
          )
          .bind(member.id, "approved-login-device"),
      ]);
      invalidateUserCache(member.id);
    }
  });

  test("recovers two-factor authentication with two independent secrets", async () => {
    const recoveryCode = "A1B2C3D4E5F60718";
    const [encryptedTotpSecret, encryptedRecoveryCode] = await Promise.all([
      encryptCredential(
        "JBSWY3DPEHPK3PXP",
        DATA_ENCRYPTION_SECRET,
        "totp-secret",
      ),
      encryptCredential(recoveryCode, DATA_ENCRYPTION_SECRET, "totp-recovery"),
    ]);
    await context.database
      .prepare(
        "UPDATE users SET totp_secret = ?, totp_recovery_code = ? WHERE email = ?",
      )
      .bind(encryptedTotpSecret, encryptedRecoveryCode, EMAIL)
      .run();
    const recoveryUser = await context.database
      .prepare("SELECT id FROM users WHERE email = ?")
      .bind(EMAIL)
      .first<{ id: string }>();
    if (recoveryUser) invalidateUserCache(recoveryUser.id);
    const owner = await context.database
      .prepare("SELECT id FROM users WHERE email = ?")
      .bind(EMAIL)
      .first<{ id: string }>();
    assert.ok(owner?.id);
    const securityKeyId = crypto.randomUUID();
    const timestamp = Math.floor(Date.now() / 1000);
    await context.database
      .prepare(
        "INSERT INTO webauthn_credentials (id,user_id,name,public_key,credential_id,counter,type,transports,supports_prf,created_at,updated_at,purpose,provider_key_id) VALUES (?,?,?,?,?,0,'public-key','[]',0,?,?, 'twoFactor',0)",
      )
      .bind(
        securityKeyId,
        owner.id,
        "recovery test key",
        "AQID",
        `recover-${securityKeyId}`,
        timestamp,
        timestamp,
      )
      .run();
    const revisionBeforeRecovery = await context.database
      .prepare("SELECT revision_date FROM user_revisions WHERE user_id = ?")
      .bind(owner.id)
      .first<{ revision_date: number }>();
    assert.ok(revisionBeforeRecovery);

    const invalid = await request("/identity/accounts/recover-2fa", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        email: EMAIL,
        masterPasswordHash: MASTER_PASSWORD_HASH,
        recoveryCode: "0000000000000000",
      }),
    });
    assert.equal(invalid.status, 400);

    const { db: loginAttemptDb } = await createDatabase(context.database);
    try {
      await recordLoginFailure(loginAttemptDb, EMAIL);
      const incompleteLogin = await request("/identity/connect/token", {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          grant_type: "password",
          username: EMAIL,
          password: MASTER_PASSWORD_HASH,
          deviceIdentifier: `incomplete-2fa-${crypto.randomUUID()}`,
          deviceName: "Incomplete 2FA test",
          deviceType: "14",
        }),
      });
      assert.equal(incompleteLogin.status, 400);
      assert.ok(
        await loginAttemptDb
          .selectFrom("login_attempts")
          .select("identifier_hash")
          .where(
            "identifier_hash",
            "=",
            await loginAttemptIdentifierHash(EMAIL),
          )
          .executeTakeFirst(),
      );
    } finally {
      await clearLoginFailures(loginAttemptDb, EMAIL);
      await loginAttemptDb.destroy();
    }

    const recovered = await request("/identity/accounts/recover-2fa", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        email: EMAIL.toUpperCase(),
        masterPasswordHash: MASTER_PASSWORD_HASH,
        recoveryCode: "a1b2-c3d4-e5f6-0718",
      }),
    });
    assert.equal(recovered.status, 204, await recovered.clone().text());
    const user = await context.database
      .prepare(
        "SELECT totp_secret, totp_recovery_code FROM users WHERE email = ?",
      )
      .bind(EMAIL)
      .first<{
        totp_secret: string | null;
        totp_recovery_code: string | null;
      }>();
    assert.equal(user?.totp_secret, null);
    assert.equal(user?.totp_recovery_code, null);
    assert.equal(
      await context.database
        .prepare("SELECT revision_date FROM user_revisions WHERE user_id = ?")
        .bind(owner.id)
        .first<{ revision_date: number }>()
        .then((row) => row?.revision_date),
      revisionBeforeRecovery.revision_date + 1,
    );
    assert.equal(
      await context.database
        .prepare(
          "SELECT COUNT(*) AS count FROM webauthn_credentials WHERE id = ?",
        )
        .bind(securityKeyId)
        .first<{ count: number }>()
        .then((row) => Number(row?.count)),
      0,
    );
  });

  test("isolates login passkeys from two-factor WebAuthn credentials", async () => {
    const user = await context.database
      .prepare("SELECT id FROM users WHERE email = ?")
      .bind(MEMBER_EMAIL)
      .first<{ id: string }>();
    assert.ok(user?.id);
    const timestamp = Math.floor(Date.now() / 1000);
    const loginId = crypto.randomUUID();
    const twoFactorId = crypto.randomUUID();
    for (const [id, purpose] of [
      [loginId, "login"],
      [twoFactorId, "twoFactor"],
    ] as const) {
      await context.database
        .prepare(
          "INSERT INTO webauthn_credentials (id,user_id,name,public_key,credential_id,counter,type,transports,supports_prf,created_at,updated_at,purpose,provider_key_id) VALUES (?,?,?,?,?,0,'public-key','[]',0,?,?,?,?)",
        )
        .bind(
          id,
          user.id,
          `${purpose} key`,
          "AQID",
          `${purpose}-${id}`,
          timestamp,
          timestamp,
          purpose,
          purpose === "twoFactor" ? 0 : null,
        )
        .run();
    }
    const auth = { authorization: `Bearer ${context.memberAccessToken}` };
    const accountKeys = await request("/api/webauthn", { headers: auth });
    assert.equal(accountKeys.status, 200);
    assert.deepEqual(
      (await accountKeys.json<{ data: Array<{ id: string }> }>()).data.map(
        (item) => item.id,
      ),
      [loginId],
    );

    const settings = await request("/api/two-factor/get-webauthn", {
      method: "POST",
      headers: { ...auth, "content-type": "application/json" },
      body: JSON.stringify({ masterPasswordHash: MASTER_PASSWORD_HASH }),
    });
    assert.equal(settings.status, 200, await settings.clone().text());
    const settingsBody = await settings.json<{
      webAuthn: { keys: Array<{ id: number }> };
      userVerificationToken: string;
    }>();
    assert.deepEqual(
      settingsBody.webAuthn.keys.map((item) => item.id),
      [0],
    );
    assert.ok(settingsBody.userVerificationToken);

    const missingChallengeToken = await request(
      "/api/two-factor/get-webauthn-challenge",
      {
        method: "POST",
        headers: { ...auth, "content-type": "application/json" },
        body: "{}",
      },
    );
    assert.equal(missingChallengeToken.status, 400);
    const forgedChallengeToken = await request(
      "/api/two-factor/get-webauthn-challenge",
      {
        method: "POST",
        headers: { ...auth, "content-type": "application/json" },
        body: JSON.stringify({ userVerificationToken: "forged" }),
      },
    );
    assert.equal(forgedChallengeToken.status, 400);
    const legacyCreate = await request("/api/two-factor/webauthn", {
      method: "POST",
      headers: { ...auth, "content-type": "application/json" },
      body: "{}",
    });
    assert.equal(legacyCreate.status, 404);
    const legacyDelete = await request("/api/two-factor/webauthn", {
      method: "DELETE",
      headers: { ...auth, "content-type": "application/json" },
      body: JSON.stringify({
        id: twoFactorId,
        masterPasswordHash: MASTER_PASSWORD_HASH,
      }),
    });
    assert.equal(legacyDelete.status, 400);

    const login = await request("/identity/connect/token", {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "password",
        username: MEMBER_EMAIL,
        password: MASTER_PASSWORD_HASH,
        client_id: "web",
      }),
    });
    assert.equal(login.status, 400);
    const challenge = await login.json<{
      TwoFactorProviders: string[];
      TwoFactorProviders2: Record<string, { Challenge: { token: string } }>;
    }>();
    assert.ok(challenge.TwoFactorProviders.includes("7"));
    assert.ok(challenge.TwoFactorProviders2["7"].Challenge.token);

    const encryptedTotpSecret = await encryptCredential(
      "JBSWY3DPEHPK3PXP",
      DATA_ENCRYPTION_SECRET,
      "totp-secret",
    );
    await context.database
      .prepare("UPDATE users SET totp_secret = ? WHERE id = ?")
      .bind(encryptedTotpSecret, user.id)
      .run();
    invalidateUserCache(user.id);
    const nativeLogin = await request("/identity/connect/token", {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "password",
        client_id: "mobile",
        username: MEMBER_EMAIL,
        password: MASTER_PASSWORD_HASH,
      }),
    });
    assert.equal(nativeLogin.status, 400);
    const nativeChallenge = await nativeLogin.json<{
      TwoFactorProviders: string[];
      TwoFactorProviders2: Record<string, { challenge: string } | null>;
    }>();
    assert.deepEqual(nativeChallenge.TwoFactorProviders, ["0", "7"]);
    assert.equal(nativeChallenge.TwoFactorProviders2["0"], null);
    assert.ok(nativeChallenge.TwoFactorProviders2["7"]?.challenge);
    await context.database
      .prepare("UPDATE users SET totp_secret = NULL WHERE id = ?")
      .bind(user.id)
      .run();
    invalidateUserCache(user.id);

    const revisionBeforeDelete = await context.database
      .prepare("SELECT revision_date FROM user_revisions WHERE user_id = ?")
      .bind(user.id)
      .first<{ revision_date: number }>();
    assert.ok(revisionBeforeDelete);

    const remove = () =>
      request("/api/two-factor/webauthn/all", {
        method: "DELETE",
        headers: { ...auth, "content-type": "application/json" },
        body: JSON.stringify({
          userVerificationToken: settingsBody.userVerificationToken,
        }),
      });
    const removals = await Promise.all([remove(), remove()]);
    assert.equal(
      removals.filter((response) => response.status === 204).length,
      1,
    );
    assert.equal(
      removals.filter(
        (response) => response.status === 409 || response.status === 401,
      ).length,
      1,
    );
    const revisionAfterDelete = await context.database
      .prepare("SELECT revision_date FROM user_revisions WHERE user_id = ?")
      .bind(user.id)
      .first<{ revision_date: number }>();
    assert.ok(revisionAfterDelete);
    assert.ok(
      revisionAfterDelete.revision_date > revisionBeforeDelete.revision_date,
    );
    assert.equal(
      await context.database
        .prepare(
          "SELECT COUNT(*) AS count FROM webauthn_credentials WHERE id = ?",
        )
        .bind(loginId)
        .first<{ count: number }>()
        .then((row) => Number(row?.count)),
      1,
    );
    assert.equal(
      (await request("/api/webauthn", { headers: auth })).status,
      401,
    );
  });

  test("encrypts Yubico validation credentials and advertises YubiKey login", async () => {
    await context.database
      .prepare("UPDATE users SET yubikey_config = ? WHERE email = ?")
      .bind(JSON.stringify({ keys: ["ccccccbbbbbb"], nfc: true }), EMAIL)
      .run();
    const yubikeyUser = await context.database
      .prepare("SELECT id FROM users WHERE email = ?")
      .bind(EMAIL)
      .first<{ id: string }>();
    if (yubikeyUser) invalidateUserCache(yubikeyUser.id);
    const session = await request("/identity/connect/token", {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "password",
        username: EMAIL,
        password: MASTER_PASSWORD_HASH,
      }),
    });
    assert.equal(session.status, 400);
    // Use a newly signed token by temporarily clearing the provider, then restore it before authenticated checks.
    await context.database
      .prepare("UPDATE users SET yubikey_config = ? WHERE email = ?")
      .bind(JSON.stringify({ keys: [], nfc: false }), EMAIL)
      .run();
    if (yubikeyUser) invalidateUserCache(yubikeyUser.id);
    const authenticated = await request("/identity/connect/token", {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "password",
        username: EMAIL,
        password: MASTER_PASSWORD_HASH,
      }),
    });
    assert.equal(authenticated.status, 200, await authenticated.clone().text());
    const auth = {
      authorization: `Bearer ${(await authenticated.json<{ access_token: string }>()).access_token}`,
    };
    await context.database
      .prepare("UPDATE users SET yubikey_config = ? WHERE email = ?")
      .bind(JSON.stringify({ keys: ["ccccccbbbbbb"], nfc: true }), EMAIL)
      .run();
    if (yubikeyUser) invalidateUserCache(yubikeyUser.id);
    const secretKey = btoa("01234567890123456789");
    const configured = await request("/api/yubico-control/config", {
      method: "PUT",
      headers: { ...auth, "content-type": "application/json" },
      body: JSON.stringify({
        masterPasswordHash: MASTER_PASSWORD_HASH,
        clientId: "12345",
        secretKey,
      }),
    });
    assert.equal(configured.status, 200, await configured.clone().text());
    const stored = await context.database
      .prepare(
        "SELECT value FROM config WHERE key = 'security.yubico.credentials.v1'",
      )
      .first<{ value: string }>();
    assert.ok(stored?.value);
    assert.doesNotMatch(stored.value, /12345|MDEyMzQ1Njc4/);
    const { db: rotatedJwtDb } = await createDatabase(context.database);
    try {
      assert.deepEqual(
        await loadYubicoCredentials(rotatedJwtDb, {
          ...context.bindings,
          JWT_SECRET: "rotated-token-signing-secret-at-least-thirty-two-chars",
        }),
        { clientId: "12345", secretKey },
      );
      assert.deepEqual(
        await loadYubicoCredentials(rotatedJwtDb, {
          ...context.bindings,
          YUBICO_CLIENT_ID: " 67890 ",
          YUBICO_SECRET_KEY: ` ${btoa("environment-secret")} `,
        }),
        {
          clientId: "67890",
          secretKey: btoa("environment-secret"),
        },
      );
    } finally {
      await rotatedJwtDb.destroy();
    }

    const settings = await request("/api/two-factor/get-yubikey", {
      method: "POST",
      headers: { ...auth, "content-type": "application/json" },
      body: JSON.stringify({ masterPasswordHash: MASTER_PASSWORD_HASH }),
    });
    assert.equal(settings.status, 200, await settings.clone().text());
    const settingsBody = await settings.json<{
      yubiKey: { configured: boolean; enabled: boolean; nfc: boolean };
      userVerificationToken: string;
    }>();
    assert.deepEqual(
      [
        settingsBody.yubiKey.configured,
        settingsBody.yubiKey.enabled,
        settingsBody.yubiKey.nfc,
      ],
      [true, true, true],
    );
    assert.ok(settingsBody.userVerificationToken);
    const legacyUpdate = await request("/api/two-factor/yubikey", {
      method: "POST",
      headers: { ...auth, "content-type": "application/json" },
      body: "{}",
    });
    assert.equal(legacyUpdate.status, 404);
    const legacyDelete = await request("/api/two-factor/yubikey", {
      method: "DELETE",
      headers: { ...auth, "content-type": "application/json" },
      body: JSON.stringify({ masterPasswordHash: MASTER_PASSWORD_HASH }),
    });
    assert.equal(legacyDelete.status, 400);

    const login = await request("/identity/connect/token", {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "password",
        username: EMAIL,
        password: MASTER_PASSWORD_HASH,
      }),
    });
    assert.equal(login.status, 400);
    const body = await login.json<{
      TwoFactorProviders: string[];
      TwoFactorProviders2: Record<string, { Nfc: boolean }>;
    }>();
    assert.ok(body.TwoFactorProviders.includes("3"));
    assert.equal(body.TwoFactorProviders2["3"].Nfc, true);
    await context.database
      .prepare("UPDATE users SET yubikey_config = ? WHERE email = ?")
      .bind(JSON.stringify({ keys: [], nfc: false }), EMAIL)
      .run();
    if (yubikeyUser) invalidateUserCache(yubikeyUser.id);
  });

  test("disables TOTP only after password verification", async () => {
    const email = `disable-totp-${crypto.randomUUID()}@example.com`;
    const registration = await request("/api/edgewarden/accounts/register", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        email,
        name: "Disable TOTP",
        masterPasswordHash: MASTER_PASSWORD_HASH,
        key: "encrypted-disable-totp-key",
        kdf: 0,
        kdfIterations: 600_000,
      }),
    });
    assert.equal(registration.status, 204, await registration.clone().text());

    const encryptedSecret = await encryptCredential(
      "JBSWY3DPEHPK3PXP",
      DATA_ENCRYPTION_SECRET,
      "totp-secret",
    );
    const encryptedRecoveryCode = await encryptCredential(
      "A1B2C3D4E5F60718",
      DATA_ENCRYPTION_SECRET,
      "totp-recovery",
    );
    await context.database
      .prepare(
        "UPDATE users SET totp_secret = ?, totp_recovery_code = ? WHERE email = ?",
      )
      .bind(encryptedSecret, encryptedRecoveryCode, email)
      .run();
    const user = await context.database
      .prepare("SELECT id FROM users WHERE email = ?")
      .bind(email)
      .first<{ id: string }>();
    assert.ok(user?.id);
    invalidateUserCache(user.id);

    // Temporarily remove TOTP to obtain an authenticated session, then restore
    // it before exercising the authenticated disable endpoint.
    await context.database
      .prepare("UPDATE users SET totp_secret = NULL WHERE id = ?")
      .bind(user.id)
      .run();
    invalidateUserCache(user.id);
    const login = await request("/identity/connect/token", {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "password",
        username: email,
        password: MASTER_PASSWORD_HASH,
      }),
    });
    assert.equal(login.status, 200, await login.clone().text());
    const token = (await login.json<{ access_token: string }>()).access_token;
    const securityKeyId = crypto.randomUUID();
    const timestamp = Math.floor(Date.now() / 1000);
    await context.database.batch([
      context.database
        .prepare(
          "UPDATE users SET totp_secret = ?, yubikey_config = ? WHERE id = ?",
        )
        .bind(
          encryptedSecret,
          JSON.stringify({ keys: ["ccccccbcgujh"], nfc: false }),
          user.id,
        ),
      context.database
        .prepare(
          "INSERT INTO webauthn_credentials (id,user_id,name,public_key,credential_id,counter,type,transports,supports_prf,created_at,updated_at,purpose,provider_key_id) VALUES (?,?,?,?,?,0,'public-key','[]',0,?,?, 'twoFactor',0)",
        )
        .bind(
          securityKeyId,
          user.id,
          "disable-all test key",
          "AQID",
          `disable-all-${securityKeyId}`,
          timestamp,
          timestamp,
        ),
    ]);
    invalidateUserCache(user.id);

    const headers = {
      authorization: `Bearer ${token}`,
      "content-type": "application/json",
    };
    const rejected = await request("/api/edgewarden/two-factor/disable", {
      method: "POST",
      headers,
      body: JSON.stringify({ masterPasswordHash: "wrong" }),
    });
    assert.equal(rejected.status, 400, await rejected.clone().text());

    const disabled = await request("/api/edgewarden/two-factor/disable", {
      method: "POST",
      headers,
      body: JSON.stringify({ masterPasswordHash: MASTER_PASSWORD_HASH }),
    });
    assert.equal(disabled.status, 200, await disabled.clone().text());
    const stored = await context.database
      .prepare(
        "SELECT totp_secret, totp_recovery_code, yubikey_config FROM users WHERE id = ?",
      )
      .bind(user.id)
      .first<{
        totp_secret: string | null;
        totp_recovery_code: string | null;
        yubikey_config: string | null;
      }>();
    assert.equal(stored?.totp_secret, null);
    assert.equal(stored?.totp_recovery_code, null);
    assert.deepEqual(JSON.parse(stored?.yubikey_config ?? "{}"), {
      keys: [],
      nfc: false,
    });
    const remainingSecurityKeys = await context.database
      .prepare(
        "SELECT COUNT(*) AS count FROM webauthn_credentials WHERE user_id = ? AND purpose = 'twoFactor'",
      )
      .bind(user.id)
      .first<{ count: number }>();
    assert.equal(remainingSecurityKeys?.count, 0);
    assert.equal(
      (
        await request("/api/accounts/profile", {
          headers: { authorization: `Bearer ${token}` },
        })
      ).status,
      401,
    );

    const loginAfterDisable = await request("/identity/connect/token", {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "password",
        username: email,
        password: MASTER_PASSWORD_HASH,
      }),
    });
    assert.equal(
      loginAfterDisable.status,
      200,
      await loginAfterDisable.clone().text(),
    );
  });

  test("deletes an account only after password verification and protects the last organization owner", async () => {
    const ownerLogin = await request("/identity/connect/token", {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "password",
        username: EMAIL,
        password: MASTER_PASSWORD_HASH,
      }),
    });
    assert.equal(ownerLogin.status, 200, await ownerLogin.clone().text());
    const ownerToken = (await ownerLogin.json<{ access_token: string }>())
      .access_token;
    const blocked = await request("/api/accounts", {
      method: "DELETE",
      headers: {
        authorization: `Bearer ${ownerToken}`,
        "content-type": "application/json",
      },
      body: JSON.stringify({ masterPasswordHash: MASTER_PASSWORD_HASH }),
    });
    assert.equal(blocked.status, 409, await blocked.clone().text());

    const email = "delete-me@example.com";
    assert.equal(
      (
        await request("/api/edgewarden/accounts/register", {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({
            email,
            name: "Delete Me",
            masterPasswordHash: MASTER_PASSWORD_HASH,
            key: "encrypted-delete-key",
            kdf: 0,
            kdfIterations: 600_000,
          }),
        })
      ).status,
      204,
    );
    const login = await request("/identity/connect/token", {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "password",
        username: email,
        password: MASTER_PASSWORD_HASH,
        deviceIdentifier: "delete-device",
        deviceName: "Delete Device",
        deviceType: "14",
      }),
    });
    const token = (await login.json<{ access_token: string }>()).access_token;
    const deletingUser = await context.database
      .prepare("SELECT id FROM users WHERE email = ?")
      .bind(email)
      .first<{ id: string }>();
    assert.ok(deletingUser);
    const deletingCipherId = crypto.randomUUID();
    const deletingAttachmentId = crypto.randomUUID();
    const deletingAttachmentKey = `attachments/${deletingCipherId}/${deletingAttachmentId}.bin`;
    const timestamp = Math.floor(Date.now() / 1000);
    await context.database.batch([
      context.database
        .prepare(
          "INSERT INTO ciphers (id,user_id,type,name,favorite,data,reprompt,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?,?)",
        )
        .bind(
          deletingCipherId,
          deletingUser.id,
          1,
          "encrypted-delete-cipher",
          0,
          "{}",
          0,
          timestamp,
          timestamp,
        ),
      context.database
        .prepare(
          "INSERT INTO attachments (id,cipher_id,file_name,size,size_name,storage_key,created_at) VALUES (?,?,?,?,?,?,?)",
        )
        .bind(
          deletingAttachmentId,
          deletingCipherId,
          "encrypted-delete-file",
          1,
          "1 Byte",
          deletingAttachmentKey,
          timestamp,
        ),
    ]);
    const r2 = context.bindings.ATTACHMENTS_R2 as R2Bucket;
    await r2.put(deletingAttachmentKey, new Uint8Array([1]));
    const wrongPassword = await request("/api/accounts", {
      method: "DELETE",
      headers: {
        authorization: `Bearer ${token}`,
        "content-type": "application/json",
      },
      body: JSON.stringify({ masterPasswordHash: "wrong" }),
    });
    assert.equal(wrongPassword.status, 400);
    const deleted = await request("/api/accounts", {
      method: "DELETE",
      headers: {
        authorization: `Bearer ${token}`,
        "content-type": "application/json",
      },
      body: JSON.stringify({ masterPasswordHash: MASTER_PASSWORD_HASH }),
    });
    assert.equal(deleted.status, 204, await deleted.clone().text());
    const tombstone = await context.database
      .prepare("SELECT status, deletion_requested_at FROM users WHERE id = ?")
      .bind(deletingUser.id)
      .first<{ status: string; deletion_requested_at: number | null }>();
    assert.equal(tombstone?.status, "banned");
    assert.ok(tombstone?.deletion_requested_at);
    assert.equal(
      (
        await request("/api/accounts/profile", {
          headers: { authorization: `Bearer ${token}` },
        })
      ).status,
      401,
    );
    const { db } = await createDatabase(context.database);
    try {
      const firstRun = await runMaintenance(
        db,
        context.bindings,
        Math.floor(Date.now() / 1000) + 1,
      );
      assert.equal(firstRun.purgedUsers, 0);
      assert.ok(
        await context.database
          .prepare("SELECT 1 FROM users WHERE id = ?")
          .bind(deletingUser.id)
          .first(),
      );
      const secondRun = await runMaintenance(
        db,
        context.bindings,
        Math.floor(Date.now() / 1000) + 2,
      );
      assert.equal(secondRun.purgedUsers, 0);
    } finally {
      await db.destroy();
    }
    assert.equal(
      await context.database
        .prepare("SELECT COUNT(*) AS count FROM users WHERE deleted_email = ?")
        .bind(email)
        .first<{ count: number }>()
        .then((row) => Number(row?.count)),
      1,
    );
    assert.equal(
      await context.database
        .prepare(
          "SELECT 1 FROM audit_logs WHERE action = 'account.purged' AND target_type = 'user' AND target_id = ?",
        )
        .bind(deletingUser.id)
        .first(),
      null,
    );
    assert.ok(await r2.get(deletingAttachmentKey));
    // Test isolation: production maintenance never performs this physical delete.
    await context.database
      .prepare("DELETE FROM users WHERE id = ?")
      .bind(deletingUser.id)
      .run();
    await r2.delete(deletingAttachmentKey);
  });

  test("deletes an account by email and preserves its organization's other owner", async () => {
    const email = `delete-by-email-${crypto.randomUUID()}@example.com`;
    const requestLink = "/api/accounts/delete-recover";
    const confirmLink = "/api/accounts/delete-recover-token";
    await withLoginEmail(context, email, async ({ delivered, json, login }) => {
      const database = context.database;
      const owner = await database
        .prepare("SELECT id FROM users WHERE email = ?")
        .bind(email)
        .first<{ id: string }>();
      const otherOwner = await database
        .prepare("SELECT id FROM users WHERE email = ?")
        .bind(EMAIL)
        .first<{ id: string }>();
      assert.ok(owner && otherOwner);
      assert.equal(
        (await json(requestLink, { email: `missing-${email}` })).status,
        200,
      );
      assert.equal(delivered.length, 0);
      const issueLink = async () => {
        const previousCount = delivered.length;
        assert.equal(
          (await json(requestLink, { email: email.toUpperCase() })).status,
          200,
        );
        assert.equal(delivered.length, previousCount + 1);
        const mail = delivered.at(-1);
        assert.equal(mail?.to, email);
        const match = mail?.text?.match(/https?:\/\/\S+/)?.[0];
        assert.ok(match);
        const link = new URL(match);
        assert.equal(link.pathname, "/recover-delete");
        assert.equal(link.search, "");
        const params = new URLSearchParams(link.hash.slice(1));
        const proof = {
          userId: params.get("userId"),
          token: params.get("token"),
        };
        assert.equal(proof.userId, owner.id);
        assert.ok(proof.token);
        return proof;
      };
      const stale = await issueLink();
      await database
        .prepare("UPDATE users SET security_stamp = ? WHERE id = ?")
        .bind(crypto.randomUUID(), owner.id)
        .run();
      assert.equal((await json(confirmLink, stale)).status, 400);
      const proof = await issueLink();
      assert.equal(
        (await json(confirmLink, { ...proof, userId: otherOwner.id })).status,
        400,
      );
      const session = await expectJson<{ access_token: string }>(await login());
      const timestamp = Math.floor(Date.now() / 1000);
      const orgId = crypto.randomUUID();
      const addOwner = (id: string, address: string) =>
        database
          .prepare(
            "INSERT INTO org_members (id,org_id,user_id,email,role,status,access_all,key,created_at,updated_at) VALUES (?,?,?,?,'owner','confirmed',1,?,?,?)",
          )
          .bind(
            crypto.randomUUID(),
            orgId,
            id,
            address,
            "wrapped-key",
            timestamp,
            timestamp,
          );
      await database.batch([
        database
          .prepare(
            "INSERT INTO organizations (id,name,created_at,updated_at) VALUES (?,?,?,?)",
          )
          .bind(orgId, "Recovery test", timestamp, timestamp),
        addOwner(owner.id, email),
      ]);
      try {
        assert.equal((await json(confirmLink, proof)).status, 409);
        await addOwner(otherOwner.id, EMAIL).run();
        assert.equal((await json(confirmLink, proof)).status, 200);
        assert.equal((await json(confirmLink, proof)).status, 400);
        assert.equal(
          (
            await request("/api/accounts/profile", {
              headers: { authorization: `Bearer ${session.access_token}` },
            })
          ).status,
          401,
        );
        const members = await database
          .prepare("SELECT user_id, role FROM org_members WHERE org_id = ?")
          .bind(orgId)
          .all();
        assert.deepEqual(members.results, [
          { user_id: otherOwner.id, role: "owner" },
        ]);
        const recreated = await json("/api/edgewarden/accounts/register", {
          email,
          masterPasswordHash: MASTER_PASSWORD_HASH,
          key: "new-encrypted-vault-key",
          kdf: 0,
          kdfIterations: 600_000,
        });
        assert.equal(recreated.status, 204);
        const replacement = await database
          .prepare("SELECT id FROM users WHERE email = ?")
          .bind(email)
          .first<{ id: string }>();
        assert.notEqual(replacement?.id, owner.id);
      } finally {
        await database
          .prepare("DELETE FROM organizations WHERE id = ?")
          .bind(orgId)
          .run();
      }
    });
  });

  test("accepts a native WebAuthn assertion exactly once and binds it to the login device", async () => {
    const email = `native-fido-${crypto.randomUUID()}@example.com`;
    const database = context.database;
    const register = await request("/api/edgewarden/accounts/register", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        email,
        masterPasswordHash: MASTER_PASSWORD_HASH,
        key: "wrapped-vault-key",
        kdf: 0,
        kdfIterations: 600_000,
      }),
    });
    assert.equal(register.status, 204);
    const user = await database
      .prepare("SELECT id FROM users WHERE email = ?")
      .bind(email)
      .first<{ id: string }>();
    assert.ok(user);
    try {
      const { publicKey, privateKey } = generateKeyPairSync("ec", {
        namedCurve: "prime256v1",
      });
      const { x, y } = publicKey.export({ format: "jwk" });
      assert.ok(x && y);
      const cose = isoCBOR.encode(
        new Map<number, number | Uint8Array>([
          [1, 2],
          [3, -7],
          [-1, 1],
          [-2, Buffer.from(x, "base64url")],
          [-3, Buffer.from(y, "base64url")],
        ]),
      );
      const credentialId = Buffer.from(crypto.randomUUID()).toString(
        "base64url",
      );
      const time = Math.floor(Date.now() / 1000);
      await database
        .prepare(
          "INSERT INTO webauthn_credentials (id,user_id,name,public_key,credential_id,counter,type,supports_prf,created_at,updated_at,purpose,provider_key_id) VALUES (?,?,?,?,?,0,'public-key',0,?,?,'twoFactor',0)",
        )
        .bind(
          crypto.randomUUID(),
          user.id,
          "Test key",
          Buffer.from(cose).toString("base64url"),
          credentialId,
          time,
          time,
        )
        .run();

      const deviceIdentifier = crypto.randomUUID();
      const login = (form: Record<string, string> = {}) =>
        request("http://localhost/identity/connect/token", {
          method: "POST",
          body: new URLSearchParams({
            grant_type: "password",
            username: email,
            password: MASTER_PASSWORD_HASH,
            client_id: "desktop",
            deviceIdentifier,
            ...form,
          }),
        });
      const first = await expectJson<{
        TwoFactorProviders2: Record<
          string,
          {
            challenge: string;
            rpId: string;
            allowCredentials: { id: string }[];
          }
        >;
      }>(await login(), 400);
      const options = first.TwoFactorProviders2["7"];
      assert.equal(options.rpId, "localhost");
      assert.equal(options.allowCredentials[0].id, credentialId);
      const authenticatorData = Buffer.concat([
        createHash("sha256").update(options.rpId).digest(),
        Buffer.from([0x05, 0, 0, 0, 1]),
      ]);
      const makeAssertion = (topOrigin: string) => {
        const clientData = Buffer.from(
          JSON.stringify({
            type: "webauthn.get",
            challenge: options.challenge,
            origin: "http://localhost",
            crossOrigin: true,
            topOrigin,
          }),
        );
        const signature = sign(
          "sha256",
          Buffer.concat([
            authenticatorData,
            createHash("sha256").update(clientData).digest(),
          ]),
          privateKey,
        );
        return {
          twoFactorProvider: "7",
          twoFactorToken: JSON.stringify({
            id: credentialId,
            rawId: credentialId,
            type: "public-key",
            extensions: {},
            response: {
              authenticatorData: authenticatorData.toString("base64url"),
              clientDataJson: clientData.toString("base64url"),
              signature: signature.toString("base64url"),
            },
          }),
        };
      };
      assert.equal(
        (await login(makeAssertion("https://unapproved.example"))).status,
        400,
      );
      const assertion = makeAssertion(
        "chrome-extension://nngceckbapebfimnlniiiahkandclblb",
      );
      assert.equal(
        (await login({ ...assertion, deviceIdentifier: crypto.randomUUID() }))
          .status,
        400,
      );
      assert.equal((await login(assertion)).status, 200);
      assert.equal((await login(assertion)).status, 400);
    } finally {
      await database
        .prepare("DELETE FROM users WHERE id = ?")
        .bind(user.id)
        .run();
    }
  });

  test("remembers a verified two-step device until expiration or session revocation", async () => {
    const email = `remember-${crypto.randomUUID()}@example.com`;
    const database = context.database;
    const deviceIdentifier = crypto.randomUUID();
    const login = (fields: Record<string, string> = {}, cookie?: string) =>
      request("/identity/connect/token", {
        method: "POST",
        headers: cookie ? { cookie } : {},
        body: new URLSearchParams({
          grant_type: "password",
          username: email,
          password: MASTER_PASSWORD_HASH,
          deviceIdentifier,
          deviceType: "14",
          deviceName: "Remember test",
          ...fields,
        }),
      });
    const registered = await request("/api/edgewarden/accounts/register", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        email,
        masterPasswordHash: MASTER_PASSWORD_HASH,
        key: "wrapped-vault-key",
        kdf: 0,
        kdfIterations: 600_000,
      }),
    });
    assert.equal(registered.status, 204);
    const secret = new OTPAuth.Secret({ size: 20 });
    const authenticator = new OTPAuth.TOTP({ secret });
    await database
      .prepare("UPDATE users SET totp_secret = ? WHERE email = ?")
      .bind(
        await encryptCredential(
          secret.base32,
          DATA_ENCRYPTION_SECRET,
          "totp-secret",
        ),
        email,
      )
      .run();
    const readTrust = () =>
      database
        .prepare(
          "SELECT token, expires_at FROM device_trust_tokens WHERE device_identifier = ?",
        )
        .bind(deviceIdentifier)
        .first<{ token: string; expires_at: number }>();
    const checkChallenge = async (response: Response) => {
      assert.equal(response.status, 400);
      const error = await response.json<{ TwoFactorProviders: string[] }>();
      assert.deepEqual(error.TwoFactorProviders, ["0"]);
    };
    const totp = () => ({
      twoFactorProvider: "0",
      twoFactorToken: authenticator.generate(),
    });
    const remembered = (token: string) => ({
      twoFactorProvider: "5",
      twoFactorToken: token,
    });
    try {
      await checkChallenge(await login({ TwoFactorRemember: "1" }));
      assert.equal(await readTrust(), null);
      const regular = await expectJson<{ TwoFactorToken?: string }>(
        await login(totp()),
      );
      assert.equal(regular.TwoFactorToken, undefined);
      assert.equal(await readTrust(), null);

      const native = await expectJson<{ TwoFactorToken: string }>(
        await login({ ...totp(), TwoFactorRemember: "1" }),
      );
      assert.match(native.TwoFactorToken, /^[\w-]{43}$/);
      const trust = await readTrust();
      assert.ok(trust);
      assert.notEqual(trust.token, native.TwoFactorToken);
      assert.ok(trust.expires_at - Date.now() / 1000 > 29 * 86400);
      const trusted = await expectJson<{ TwoFactorToken?: string }>(
        await login({
          ...remembered(native.TwoFactorToken),
          twoFactorRemember: "1",
        }),
      );
      assert.equal(trusted.TwoFactorToken, undefined);
      assert.deepEqual(await readTrust(), trust);
      await checkChallenge(
        await login({
          ...remembered(native.TwoFactorToken),
          deviceIdentifier: crypto.randomUUID(),
        }),
      );
      const wrongPassword = await login({
        ...remembered(native.TwoFactorToken),
        password: "wrong-password",
      });
      assert.equal(wrongPassword.status, 400);
      assert.equal(
        (await wrongPassword.json<{ TwoFactorProviders?: unknown }>())
          .TwoFactorProviders,
        undefined,
      );

      await database
        .prepare(
          "UPDATE device_trust_tokens SET expires_at = 0 WHERE device_identifier = ?",
        )
        .bind(deviceIdentifier)
        .run();
      await checkChallenge(await login(remembered(native.TwoFactorToken)));
      const web = await login({
        ...totp(),
        twoFactorRemember: "1",
        client_id: "web",
      });
      assert.equal(web.status, 200);
      assert.equal(
        (await web.json<{ TwoFactorToken?: string }>()).TwoFactorToken,
        undefined,
      );
      const cookie = web.headers
        .getSetCookie()
        .find((entry) => entry.includes("edgewarden_2fa_"));
      assert.ok(cookie);
      assert.ok(
        cookie.includes("HttpOnly") && cookie.includes("SameSite=Strict"),
      );
      assert.ok(cookie.includes("Path=/identity/connect/token"));
      const cookieHeader = cookie.split(";", 1)[0];
      const browser = await expectJson<{ access_token: string }>(
        await login({ client_id: "web" }, cookieHeader),
      );
      await checkChallenge(await login(remembered(native.TwoFactorToken)));

      const deauthorized = await request("/api/accounts/security-stamp", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: `Bearer ${browser.access_token}`,
        },
        body: JSON.stringify({ masterPasswordHash: MASTER_PASSWORD_HASH }),
      });
      assert.equal(deauthorized.status, 200);
      assert.equal(await readTrust(), null);
      const rejected = await login({ client_id: "web" }, cookieHeader);
      await checkChallenge(rejected);
      assert.ok(
        rejected.headers
          .getSetCookie()
          .some((entry) => entry.includes("Max-Age=0")),
      );
    } finally {
      await database
        .prepare("DELETE FROM users WHERE email = ?")
        .bind(email)
        .run();
    }
  });

  test("deauthorizes sessions without removing devices and clears outstanding login approvals", async () => {
    const email = `sign-out-${crypto.randomUUID()}@example.com`;
    const database = context.database;
    const firstDevice = crypto.randomUUID();
    const secondDevice = crypto.randomUUID();
    const thirdDevice = crypto.randomUUID();
    const post = (path: string, data: object, token?: string) =>
      request(path, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          ...(token ? { authorization: `Bearer ${token}` } : {}),
        },
        body: JSON.stringify(data),
      });
    const tokenRequest = (parameters: Record<string, string>) =>
      request("/identity/connect/token", {
        method: "POST",
        body: new URLSearchParams(parameters),
      });
    const login = async (deviceIdentifier: string) =>
      expectJson<{ access_token: string; refresh_token: string }>(
        await tokenRequest({
          grant_type: "password",
          username: email,
          password: MASTER_PASSWORD_HASH,
          deviceIdentifier,
          deviceType: "14",
          deviceName: "Session test",
        }),
      );
    const readProfile = (token: string) =>
      request("/api/accounts/profile", {
        headers: { authorization: `Bearer ${token}` },
      });
    assert.equal(
      (
        await post("/api/edgewarden/accounts/register", {
          email,
          masterPasswordHash: MASTER_PASSWORD_HASH,
          key: "unchanged-vault-key",
          kdf: 0,
          kdfIterations: 600_000,
        })
      ).status,
      204,
    );
    const account = await database
      .prepare("SELECT id FROM users WHERE email = ?")
      .bind(email)
      .first<{ id: string }>();
    assert.ok(account);
    try {
      const first = await login(firstDevice);
      const second = await login(secondDevice);
      const time = Math.floor(Date.now() / 1_000);
      await database.batch([
        database
          .prepare(
            "UPDATE devices SET encrypted_user_key = ?, encrypted_public_key = ?, encrypted_private_key = ? WHERE user_id = ? AND device_identifier = ?",
          )
          .bind(
            "wrapped-user-key",
            "wrapped-public-key",
            "wrapped-private-key",
            account.id,
            firstDevice,
          ),
        database
          .prepare(
            "INSERT INTO device_trust_tokens (token,user_id,device_identifier,expires_at) VALUES (?,?,?,?)",
          )
          .bind(crypto.randomUUID(), account.id, firstDevice, time + 600),
        database
          .prepare(
            "INSERT INTO auth_requests (id,user_id,type,request_device_identifier,request_device_type,access_code_hash,public_key,creation_date,approved,response_date) VALUES (?,?,0,?,14,?,?,?,1,?)",
          )
          .bind(
            crypto.randomUUID(),
            account.id,
            thirdDevice,
            "challenge-hash",
            "public-key",
            time,
            time,
          ),
      ]);
      const route = "/api/accounts/security-stamp";
      assert.equal(
        (
          await post(
            route,
            { masterPasswordHash: "incorrect-hash" },
            first.access_token,
          )
        ).status,
        400,
      );
      assert.equal((await readProfile(second.access_token)).status, 200);
      const executeBatch = D1Dialect.prototype.batch;
      const revokeBeforeSignOut = vi
        .spyOn(D1Dialect.prototype, "batch")
        .mockImplementationOnce(async function (this: D1Dialect, queries) {
          await database
            .prepare(
              "UPDATE devices SET session_stamp = ? WHERE user_id = ? AND device_identifier = ?",
            )
            .bind(crypto.randomUUID(), account.id, firstDevice)
            .run();
          return executeBatch.call(this, queries);
        });
      try {
        assert.equal(
          (
            await post(
              route,
              { MasterPasswordHash: MASTER_PASSWORD_HASH },
              first.access_token,
            )
          ).status,
          409,
        );
        assert.equal((await readProfile(second.access_token)).status, 200);
      } finally {
        revokeBeforeSignOut.mockRestore();
      }
      assert.equal(
        (
          await post(
            route,
            { MasterPasswordHash: MASTER_PASSWORD_HASH },
            second.access_token,
          )
        ).status,
        200,
      );
      for (const session of [first, second]) {
        assert.equal((await readProfile(session.access_token)).status, 401);
        const refresh = await tokenRequest({
          grant_type: "refresh_token",
          refresh_token: session.refresh_token,
        });
        assert.equal(refresh.status, 400);
      }
      const [device, trust, approval] = await Promise.all([
        database
          .prepare(
            "SELECT encrypted_user_key, encrypted_public_key, encrypted_private_key FROM devices WHERE user_id = ? AND device_identifier = ?",
          )
          .bind(account.id, firstDevice)
          .first(),
        database
          .prepare("SELECT 1 FROM device_trust_tokens WHERE user_id = ?")
          .bind(account.id)
          .first(),
        database
          .prepare("SELECT 1 FROM auth_requests WHERE user_id = ?")
          .bind(account.id)
          .first(),
      ]);
      assert.deepEqual(device, {
        encrypted_user_key: "wrapped-user-key",
        encrypted_public_key: "wrapped-public-key",
        encrypted_private_key: "wrapped-private-key",
      });
      assert.equal(trust, null);
      assert.equal(approval, null);
      const fresh = await login(secondDevice);
      const profile = await expectJson<{ key: string }>(
        await readProfile(fresh.access_token),
      );
      assert.equal(profile.key, "unchanged-vault-key");
    } finally {
      await database
        .prepare("DELETE FROM users WHERE id = ?")
        .bind(account.id)
        .run();
    }
  });

  test("requires password verification and invalidates every session when removing all devices", async () => {
    const login = await request("/identity/connect/token", {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "password",
        username: EMAIL,
        password: MASTER_PASSWORD_HASH,
        deviceIdentifier: "final-device",
        deviceName: "Final device",
        deviceType: "0",
      }),
    });
    assert.equal(login.status, 200, await login.clone().text());
    const token = (await login.json<{ access_token: string }>()).access_token;
    const removed = await request("/api/edgewarden/devices", {
      method: "DELETE",
      headers: {
        authorization: `Bearer ${token}`,
        "content-type": "application/json",
      },
      body: JSON.stringify({ masterPasswordHash: MASTER_PASSWORD_HASH }),
    });
    assert.equal(removed.status, 200, await removed.clone().text());
    assert.equal(
      (
        await request("/api/accounts/profile", {
          headers: { authorization: `Bearer ${token}` },
        })
      ).status,
      401,
    );
  });
}

function otpFromMail(message?: EmailMessageBuilder) {
  const code = message?.text?.match(/\b\d{6}\b/)?.[0];
  assert.ok(code, "Expected a six digit code in the test email");
  return code;
}

async function withLoginEmail(
  context: AccountSecurityScenarioContext,
  email: string,
  scenario: (fixture: {
    delivered: EmailMessageBuilder[];
    json: (
      path: string,
      body: unknown,
      token?: string,
      method?: string,
    ) => Promise<Response>;
    login: (fields?: Record<string, string>) => Promise<Response>;
  }) => Promise<void>,
  enableDeviceVerification = false,
) {
  const bindings = context.bindings as CloudflareBindings & {
    EMAIL_FROM?: string;
    EMAIL_PROVIDER?: string;
  };
  const original = {
    EMAIL: bindings.EMAIL,
    EMAIL_FROM: bindings.EMAIL_FROM,
    EMAIL_PROVIDER: bindings.EMAIL_PROVIDER,
  };
  const previous = await context.database
    .prepare("SELECT value FROM config WHERE key = ?")
    .bind(EMAIL_SETTINGS_KEY)
    .first<{ value: string }>();
  const { db } = await createDatabase(context.database);
  const delivered: EmailMessageBuilder[] = [];
  Object.assign(bindings, {
    EMAIL: {
      async send(message: EmailMessageBuilder) {
        delivered.push(message);
        return { messageId: "login-email-test" };
      },
    },
    EMAIL_FROM: "vault@example.com",
    EMAIL_PROVIDER: "cloudflare",
  });
  const json = (path: string, body: unknown, token?: string, method = "POST") =>
    context.request(path, {
      method,
      headers: {
        "content-type": "application/json",
        ...(token ? { authorization: `Bearer ${token}` } : {}),
      },
      body: JSON.stringify(body),
    });
  const login = (fields?: Record<string, string>) =>
    context.request("/identity/connect/token", {
      method: "POST",
      body: new URLSearchParams({
        grant_type: "password",
        client_id: "desktop",
        username: email,
        password: context.masterPasswordHash,
        ...fields,
      }),
    });
  try {
    await saveStoredEmailSettings(db, context.dataEncryptionSecret, {
      ...DEFAULT_EMAIL_SETTINGS,
      newDeviceVerification: enableDeviceVerification,
    });
    const created = await json("/api/edgewarden/accounts/register", {
      email,
      masterPasswordHash: context.masterPasswordHash,
      key: "encrypted-user-key",
      kdf: 0,
      kdfIterations: 600_000,
      adminPassword: context.adminPassword,
    });
    assert.equal(created.status, 204, await created.text());
    await scenario({ delivered, json, login });
  } finally {
    Object.assign(bindings, original);
    await db.destroy();
    if (previous)
      await context.database
        .prepare("UPDATE config SET value = ? WHERE key = ?")
        .bind(previous.value, EMAIL_SETTINGS_KEY)
        .run();
    else
      await context.database
        .prepare("DELETE FROM config WHERE key = ?")
        .bind(EMAIL_SETTINGS_KEY)
        .run();
    await context.database
      .prepare("DELETE FROM users WHERE email = ? OR deleted_email = ?")
      .bind(email, email)
      .run();
  }
}
