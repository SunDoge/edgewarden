import assert from "node:assert/strict";
import { test, vi } from "vitest";
import { createDatabase } from "../middleware/db";
import {
  buildBackupArchive,
  parseBackupArchive,
} from "../services/backup/archive";
import { D1Dialect } from "../services/db/d1-dialect";
import { remindDueEmergencyAccess } from "../services/emergency-access-recovery";
import {
  runMaintenance,
  runScheduledMaintenance,
} from "../services/maintenance";
import type { WorkerBindings } from "../worker-bindings";

interface Context {
  readonly bindings: CloudflareBindings;
  readonly database: D1Database;
  readonly accessToken: string;
  readonly memberAccessToken: string;
  readonly memberEmail: string;
  readonly masterPasswordHash: string;
  request: (path: string, init?: RequestInit) => Promise<Response>;
}

export function registerEmergencyAccessScenarios(context: Context): void {
  test("runs zero-knowledge emergency access through confirmation and its wait deadline", async () => {
    const grantorAuth = {
      authorization: `Bearer ${context.accessToken}`,
      "content-type": "application/json",
    };
    const granteeAuth = {
      authorization: `Bearer ${context.memberAccessToken}`,
      "content-type": "application/json",
    };
    const invite = await context.request("/api/emergency-access/invite", {
      method: "POST",
      headers: grantorAuth,
      body: JSON.stringify({
        email: context.memberEmail,
        type: 0,
        waitTimeDays: 1,
      }),
    });
    assert.equal(invite.status, 200, await invite.text());
    const trustedResponse = await context.request(
      "/api/emergency-access/trusted",
      { headers: grantorAuth },
    );
    const trusted = (await trustedResponse.json()) as {
      data: Array<{ id: string; status: number }>;
    };
    assert.equal(trusted.data[0].status, 1);
    const id = trusted.data[0].id;
    const details = await context.request(`/api/emergency-access/${id}`, {
      headers: grantorAuth,
    });
    assert.equal(details.status, 200, await details.clone().text());
    const detailBody = await details.json<{
      id: string;
      granteeId: string;
      email: string;
      status: number;
      type: number;
      waitTimeDays: number;
      object: string;
    }>();
    assert.equal(detailBody.id, id);
    assert.ok(detailBody.granteeId);
    assert.equal(detailBody.email, context.memberEmail);
    assert.equal(detailBody.status, 1);
    assert.equal(detailBody.type, 0);
    assert.equal(detailBody.waitTimeDays, 1);
    assert.equal(detailBody.object, "emergencyAccessGranteeDetails");
    for (const obsolete of [
      `/api/emergency-access/${id}`,
      `/api/emergency-access/${id}/delete`,
    ]) {
      const response = await context.request(obsolete, {
        method: "POST",
        headers: grantorAuth,
        body: JSON.stringify({ type: 0, waitTimeDays: 1 }),
      });
      assert.equal(response.status, 404);
    }
    const revisions = () =>
      Promise.all(
        [grantorAuth, granteeAuth].map(async (headers) => {
          const response = await context.request(
            "/api/accounts/revision-date",
            {
              headers,
            },
          );
          assert.equal(response.status, 200);
          return response.json<number>();
        }),
      );
    const confirm = () =>
      context.request(`/api/emergency-access/${id}/confirm`, {
        method: "POST",
        headers: grantorAuth,
        body: JSON.stringify({ key: "4.client-encrypted-user-key" }),
      });
    const beforeConfirmation = await revisions();
    const confirmed = await confirm();
    assert.equal(confirmed.status, 200, await confirmed.text());
    const afterConfirmation = await revisions();
    assert.ok(afterConfirmation[0] > beforeConfirmation[0]);
    assert.ok(afterConfirmation[1] > beforeConfirmation[1]);
    assert.equal((await confirm()).status, 409);
    assert.deepEqual(await revisions(), afterConfirmation);
    const before = await revisions();
    const initiate = await context.request(
      `/api/emergency-access/${id}/initiate`,
      { method: "POST", headers: granteeAuth },
    );
    assert.equal(initiate.status, 200, await initiate.text());
    const after = await revisions();
    assert.ok(after[0] > before[0]);
    assert.ok(after[1] > before[1]);
    const duplicate = await context.request(
      `/api/emergency-access/${id}/initiate`,
      { method: "POST", headers: granteeAuth },
    );
    assert.equal(duplicate.status, 409);
    assert.deepEqual(await revisions(), after);
    const createdCipher = await context.request("/api/ciphers", {
      method: "POST",
      headers: grantorAuth,
      body: JSON.stringify({
        type: 2,
        name: "encrypted-note",
        secureNote: { type: 0 },
      }),
    });
    assert.equal(createdCipher.status, 200, await createdCipher.clone().text());
    const { id: cipherId } = await createdCipher.json<{ id: string }>();
    const encryptedBytes = new TextEncoder().encode(
      "encrypted-emergency-attachment",
    );
    const created = await context.request(
      `/api/ciphers/${cipherId}/attachment/v2`,
      {
        method: "POST",
        headers: grantorAuth,
        body: JSON.stringify({
          fileName: "2.encrypted-file-name",
          key: "2.AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
          fileSize: String(encryptedBytes.byteLength),
        }),
      },
    );
    assert.equal(created.status, 200, await created.clone().text());
    const { attachmentId, url } = await created.json<{
      attachmentId: string;
      url: string;
    }>();
    const uploadUrl = new URL(url);
    const uploaded = await context.request(
      `${uploadUrl.pathname}${uploadUrl.search}`,
      {
        method: "PUT",
        headers: {
          "content-type": "application/octet-stream",
          "content-length": String(encryptedBytes.byteLength),
        },
        body: encryptedBytes,
      },
    );
    assert.equal(uploaded.status, 201, await uploaded.text());
    const attachmentPath = `/api/emergency-access/${id}/${cipherId}/attachment/${attachmentId}`;
    assert.equal(
      (await context.request(attachmentPath, { headers: granteeAuth })).status,
      403,
    );
    const denied = await context.request(`/api/emergency-access/${id}/view`, {
      method: "POST",
      headers: granteeAuth,
    });
    assert.equal(denied.status, 403);
    const deadline = Math.floor(Date.now() / 1000);
    await context.database
      .prepare(
        "UPDATE emergency_access SET wait_time_days = 2, recovery_initiated_at = ? WHERE id = ?",
      )
      .bind(deadline - 2 * 86_400, id)
      .run();
    const env: WorkerBindings = context.bindings;
    const originalEmail = env.EMAIL;
    const originalSender = env.EMAIL_FROM;
    const originalProvider = env.EMAIL_PROVIDER;
    const originalPrivacy = env.EMAIL_PRIVACY_MODE;
    const delivered: EmailMessageBuilder[] = [];
    env.EMAIL = {
      async send(message) {
        if ("to" in message && "subject" in message) delivered.push(message);
        return { messageId: "recovery-test" };
      },
    };
    env.EMAIL_FROM = "vault@example.test";
    env.EMAIL_PROVIDER = "cloudflare";
    env.EMAIL_PRIVACY_MODE = "minimal";
    const { db } = await createDatabase(context.database);
    try {
      const recoveryState = () =>
        context.database
          .prepare(`
          SELECT ea.status,
                 grantor.revision_date AS grantor_revision,
                 grantee.revision_date AS grantee_revision
          FROM emergency_access ea
          JOIN user_revisions grantor ON grantor.user_id = ea.grantor_id
          JOIN user_revisions grantee ON grantee.user_id = ea.grantee_id
          WHERE ea.id = ?
        `)
          .bind(id)
          .first<{
            status: number;
            grantor_revision: number;
            grantee_revision: number;
          }>();
      const initial = await recoveryState();
      assert.equal(initial?.status, 3);
      const reminderAt = deadline - 86_400;
      const early = await runMaintenance(db, context.bindings, reminderAt - 1);
      assert.equal(early.emergencyAccessApprovals, 0);
      assert.equal(early.emergencyAccessReminders, 0);
      assert.equal(delivered.length, 0);
      assert.deepEqual(await recoveryState(), initial);
      const [job, concurrent] = await Promise.all([
        runMaintenance(db, context.bindings, reminderAt),
        remindDueEmergencyAccess(db, context.bindings, reminderAt),
      ]);
      assert.equal(job.emergencyAccessReminders + concurrent, 1);
      assert.equal(delivered.length, 1);
      assert.notEqual(delivered[0].to, context.memberEmail);
      assert.deepEqual(await recoveryState(), initial);
      const beforeDeadline = await runMaintenance(
        db,
        context.bindings,
        deadline - 1,
      );
      assert.equal(beforeDeadline.emergencyAccessReminders, 0);
      assert.equal(beforeDeadline.emergencyAccessApprovals, 0);
      const scheduled = await runScheduledMaintenance(context.bindings);
      assert.equal(scheduled.emergencyAccessApprovals, 1);
      assert.equal(scheduled.emergencyAccessReminders, 0);
      const approved = await recoveryState();
      assert.equal(approved?.status, 4);
      assert.ok(approved.grantor_revision > initial.grantor_revision);
      assert.ok(approved.grantee_revision > initial.grantee_revision);
      const repeated = await runScheduledMaintenance(context.bindings);
      assert.equal(repeated.emergencyAccessApprovals, 0);
      assert.deepEqual(await recoveryState(), approved);
      assert.equal(delivered.length, 3);
      assert.equal(
        delivered.filter((message) => message.to === context.memberEmail)
          .length,
        1,
      );
      for (const message of delivered) {
        assert.equal(message.subject, "Edgewarden security notification");
        assert.doesNotMatch(
          message.text ?? "",
          /https?:\/\/|emergency access/i,
        );
      }
    } finally {
      await db.destroy();
      env.EMAIL = originalEmail;
      env.EMAIL_FROM = originalSender;
      env.EMAIL_PROVIDER = originalProvider;
      env.EMAIL_PRIVACY_MODE = originalPrivacy;
    }
    const view = () =>
      context.request(`/api/emergency-access/${id}/view`, {
        method: "POST",
        headers: granteeAuth,
      });
    const readView = async (response: Response) => {
      assert.equal(response.status, 200, await response.clone().text());
      return response.json<ViewBody>();
    };
    type ViewBody = {
      keyEncrypted: string;
      ciphers: Array<{
        id: string;
        name: string;
        edit: boolean;
        attachments: Array<{ id: string; fileName: string }>;
      }>;
    };
    const payload = await readView(await view());
    assert.equal(payload.keyEncrypted, "4.client-encrypted-user-key");
    assert.ok(Array.isArray(payload.ciphers));
    const cipher = payload.ciphers.find((item) => item.id === cipherId);
    assert.equal(cipher?.edit, false);
    assert.equal(cipher?.attachments[0]?.id, attachmentId);
    // Change the grant and vault together immediately before the snapshot read.
    const executeBatch = D1Dialect.prototype.batch;
    let rotated = false;
    const batch = vi
      .spyOn(D1Dialect.prototype, "batch")
      .mockImplementation(async function (this: D1Dialect, queries) {
        const first = queries[0];
        const statement = first && ("sql" in first ? first : first.compile());
        if (
          !rotated &&
          statement?.sql.startsWith('select "access"."key_encrypted"')
        ) {
          rotated = true;
          await context.database.batch([
            context.database
              .prepare(
                "UPDATE emergency_access SET key_encrypted = ?, updated_at = updated_at + 1 WHERE id = ?",
              )
              .bind("4.rotated-user-key", id),
            context.database
              .prepare("UPDATE ciphers SET name = ? WHERE id = ?")
              .bind("rotated-note", cipherId),
            context.database
              .prepare("UPDATE attachments SET file_name = ? WHERE id = ?")
              .bind("2.rotated-file-name", attachmentId),
          ]);
        }
        return executeBatch.call(this, queries);
      });
    try {
      const rotatedView = await readView(await view());
      assert.ok(rotated);
      assert.equal(rotatedView.keyEncrypted, "4.rotated-user-key");
      const updated = rotatedView.ciphers.find((item) => item.id === cipherId);
      assert.equal(updated?.name, "rotated-note");
      assert.equal(updated?.attachments[0]?.fileName, "2.rotated-file-name");
    } finally {
      batch.mockRestore();
    }
    assert.equal(
      (await context.request(attachmentPath, { headers: grantorAuth })).status,
      403,
    );
    const download = await context.request(attachmentPath, {
      headers: granteeAuth,
    });
    assert.equal(download.status, 200, await download.clone().text());
    const fileUrl = new URL((await download.json<{ url: string }>()).url);
    const filePath = `${fileUrl.pathname}${fileUrl.search}`;
    const file = await context.request(filePath);
    assert.equal(file.status, 200);
    assert.deepEqual(new Uint8Array(await file.arrayBuffer()), encryptedBytes);
    const setGrantorStatus = (status: "active" | "banned") =>
      context.database
        .prepare(
          "UPDATE users SET status = ? WHERE id = (SELECT grantor_id FROM emergency_access WHERE id = ?)",
        )
        .bind(status, id)
        .run();
    await setGrantorStatus("banned");
    try {
      assert.equal((await view()).status, 403);
      assert.equal(
        (await context.request(attachmentPath, { headers: granteeAuth }))
          .status,
        403,
      );
      assert.equal((await context.request(filePath)).status, 403);
    } finally {
      await setGrantorStatus("active");
    }
    const missingAttachment = await context.request(
      `/api/emergency-access/${id}/${crypto.randomUUID()}/attachment/${crypto.randomUUID()}`,
      { headers: granteeAuth },
    );
    assert.equal(missingAttachment.status, 404);
    const decision = (
      operation: "approve" | "reject" | "initiate",
      headers: HeadersInit,
    ) =>
      context.request(`/api/emergency-access/${id}/${operation}`, {
        method: "POST",
        headers,
      });
    assert.equal((await decision("reject", granteeAuth)).status, 409);
    const revoked = await decision("reject", grantorAuth);
    assert.equal(revoked.status, 200, await revoked.clone().text());
    assert.deepEqual(
      await revoked
        .json<{ status: number; recoveryInitiatedDate: string | null }>()
        .then(({ status, recoveryInitiatedDate }) => ({
          status,
          recoveryInitiatedDate,
        })),
      { status: 2, recoveryInitiatedDate: null },
    );
    assert.equal((await context.request(filePath)).status, 403);
    assert.equal(
      (await context.request(attachmentPath, { headers: granteeAuth })).status,
      403,
    );
    assert.equal((await decision("initiate", granteeAuth)).status, 200);
    assert.equal(
      await context.database
        .prepare(
          "SELECT recovery_reminded_at FROM emergency_access WHERE id = ?",
        )
        .bind(id)
        .first("recovery_reminded_at"),
      null,
    );
    assert.equal((await decision("approve", grantorAuth)).status, 200);
    assert.equal((await context.request(filePath)).status, 403);
    assert.equal((await decision("reject", grantorAuth)).status, 200);
    assert.equal((await decision("initiate", granteeAuth)).status, 200);
    await context.database
      .prepare(
        "UPDATE emergency_access SET recovery_initiated_at = ? WHERE id = ?",
      )
      .bind(deadline - 3 * 86_400, id)
      .run();
    const opened = await context.request(`/api/emergency-access/${id}`, {
      headers: grantorAuth,
    });
    assert.equal(opened.status, 200);
    assert.equal((await opened.json<{ status: number }>()).status, 4);
    const newDownload = await context.request(attachmentPath, {
      headers: granteeAuth,
    });
    assert.equal(newDownload.status, 200, await newDownload.clone().text());
    const newFileUrl = new URL((await newDownload.json<{ url: string }>()).url);
    const newFilePath = `${newFileUrl.pathname}${newFileUrl.search}`;
    assert.equal((await context.request(newFilePath)).status, 200);
    const beforeRemoval = await revisions();
    const remove = await context.request(`/api/emergency-access/${id}`, {
      method: "DELETE",
      headers: grantorAuth,
    });
    assert.equal(remove.status, 200, await remove.text());
    const afterRemoval = await revisions();
    assert.ok(afterRemoval[0] > beforeRemoval[0]);
    assert.ok(afterRemoval[1] > beforeRemoval[1]);
    assert.equal((await context.request(newFilePath)).status, 403);
    assert.equal(
      (
        await context.request(`/api/ciphers/${cipherId}`, {
          method: "DELETE",
          headers: grantorAuth,
        })
      ).status,
      200,
    );
  });
  test("keeps the current key and clears login challenges during V2 emergency takeover", async () => {
    const grantor = crypto.randomUUID();
    const email = `emergency-${grantor}@example.com`;
    const id = crypto.randomUUID();
    const keyId = crypto.randomUUID().replaceAll("-", "");
    const oldStamp = crypto.randomUUID();
    const oldDevice = crypto.randomUUID();
    const openRequest = crypto.randomUUID();
    const usedRequest = crypto.randomUUID();
    const db = context.database;
    const timestamp = Math.floor(Date.now() / 1000);
    await db.batch([
      db
        .prepare(`INSERT INTO users (
          id, email, master_password_hash, key, user_key_id, master_password_salt,
          security_stamp, kdf_type, kdf_iterations, kdf_memory, kdf_parallelism,
          verify_devices, two_factor_email, created_at, updated_at
        ) VALUES (?, ?, 'unused', '2.old', ?, 'recovery-salt', ?, 1, 3, 64, 4, 1, ?, ?, ?)`)
        .bind(grantor, email, keyId, oldStamp, email, timestamp, timestamp),
      db
        .prepare(`INSERT INTO emergency_access (
          id, grantor_id, grantee_id, type, status, wait_time_days, key_encrypted,
          recovery_initiated_at, created_at, updated_at
        ) SELECT ?, ?, id, 1, 4, 1, '4.fixture', ?, ?, ? FROM users WHERE email = ?`)
        .bind(
          id,
          grantor,
          timestamp,
          timestamp,
          timestamp,
          context.memberEmail,
        ),
      db
        .prepare(`INSERT INTO devices (
          id, user_id, device_identifier, name, type, created_at, updated_at
        ) VALUES (?, ?, ?, 'Original device', 0, ?, ?)`)
        .bind(crypto.randomUUID(), grantor, oldDevice, timestamp, timestamp),
      db
        .prepare(`INSERT INTO refresh_tokens (token, user_id, expires_at)
          VALUES (?, ?, ?)`)
        .bind(crypto.randomUUID(), grantor, timestamp + 3_600),
      db
        .prepare(`INSERT INTO device_trust_tokens
          (token, user_id, device_identifier, expires_at) VALUES (?, ?, ?, ?)`)
        .bind(crypto.randomUUID(), grantor, oldDevice, timestamp + 3_600),
      ...[openRequest, usedRequest].map((requestId) =>
        db
          .prepare(`INSERT INTO auth_requests (
            id, user_id, type, request_device_identifier, request_device_type,
            access_code_hash, public_key, approved, creation_date,
            response_date, authentication_date
          ) VALUES (?, ?, 0, ?, 0, 'fixture-proof', 'fixture-public-key',
                    1, ?, ?, ?)`)
          .bind(
            requestId,
            grantor,
            oldDevice,
            timestamp,
            timestamp,
            requestId === usedRequest ? timestamp : null,
          ),
      ),
      db
        .prepare(`INSERT INTO webauthn_challenges (
          challenge_hash, scope, user_id, expires_at, created_at
        ) VALUES (?, 'login', ?, ?, ?)`)
        .bind(crypto.randomUUID(), grantor, timestamp + 3_600, timestamp),
      db
        .prepare(`INSERT INTO login_email_codes (
          user_id, purpose, scope, recipient, security_stamp, proof, expires_at, resend_at
        ) VALUES (?, 'new-device', ?, ?, ?, 'fixture-proof', ?, ?)`)
        .bind(
          grantor,
          oldDevice,
          email,
          oldStamp,
          timestamp + 3_600,
          timestamp,
        ),
    ]);

    const request = (
      action: string,
      data?: unknown,
      token = context.memberAccessToken,
    ) =>
      context.request(`/api/emergency-access/${id}/${action}`, {
        method: "POST",
        headers: {
          authorization: `Bearer ${token}`,
          "content-type": "application/json",
        },
        body: data === undefined ? undefined : JSON.stringify(data),
      });
    try {
      const response = await request("takeover");
      assert.equal(response.status, 200, await response.clone().text());
      const { salt } = await response.json<{ salt: string }>();
      assert.equal(salt, "recovery-salt");
      const kdf = { kdfType: 1, iterations: 3, memory: 64, parallelism: 4 };
      const authenticationData = {
        kdf,
        salt,
        masterPasswordAuthenticationHash: "new-client-hash",
      };
      const unlockData = {
        kdf,
        salt,
        masterKeyWrappedUserKey: "2.new",
        containedKeyId: keyId,
      };
      assert.equal(
        (
          await request("password", {
            newMasterPasswordHash: "legacy-hash",
            key: "2.legacy",
          })
        ).status,
        400,
      );
      assert.equal(
        (
          await request("password", {
            authenticationData,
            unlockData: { ...unlockData, containedKeyId: null },
          })
        ).status,
        400,
      );
      const pendingState = () =>
        Promise.all(
          [
            "refresh_tokens",
            "device_trust_tokens",
            "webauthn_challenges",
            "login_email_codes",
          ].map((table) =>
            db
              .prepare(
                `SELECT COUNT(*) AS count FROM ${table} WHERE user_id = ?`,
              )
              .bind(grantor)
              .first<number>("count"),
          ),
        );
      assert.deepEqual(await pendingState(), [1, 1, 1, 1]);
      const deviceIdentifier = crypto.randomUUID();
      const login = await context.request("/identity/connect/token", {
        method: "POST",
        body: new URLSearchParams({
          grant_type: "password",
          username: context.memberEmail,
          password: context.masterPasswordHash,
          deviceIdentifier,
          deviceType: "0",
        }),
      });
      assert.equal(login.status, 200, await login.clone().text());
      const { access_token } = await login.json<{ access_token: string }>();
      const executeBatch = D1Dialect.prototype.batch;
      let revoked = false;
      const batch = vi
        .spyOn(D1Dialect.prototype, "batch")
        .mockImplementation(async function (this: D1Dialect, queries) {
          const first = queries[0];
          const statement = first && ("sql" in first ? first : first.compile());
          if (!revoked && statement?.sql.startsWith('update "users"')) {
            revoked = true;
            await db
              .prepare(
                "UPDATE devices SET session_stamp = ? WHERE device_identifier = ?",
              )
              .bind(crypto.randomUUID(), deviceIdentifier)
              .run();
          }
          return executeBatch.call(this, queries);
        });
      try {
        const rejected = await request(
          "password",
          { authenticationData, unlockData },
          access_token,
        );
        assert.ok(revoked, "Takeover did not reach the account write");
        assert.equal(rejected.status, 409, await rejected.text());
        assert.deepEqual(await pendingState(), [1, 1, 1, 1]);
      } finally {
        batch.mockRestore();
      }
      const changed = await request("password", {
        authenticationData,
        unlockData,
      });
      assert.equal(changed.status, 200, await changed.text());
      const account = await db
        .prepare(`SELECT key, user_key_id, security_stamp,
        verify_devices, two_factor_email FROM users WHERE id = ?`)
        .bind(grantor)
        .first();
      assert.equal(account?.key, "2.new");
      assert.equal(account?.user_key_id, keyId);
      assert.notEqual(account?.security_stamp, oldStamp);
      assert.equal(account?.verify_devices, 0);
      assert.equal(account?.two_factor_email, null);
      assert.deepEqual(await pendingState(), [0, 0, 0, 0]);
      const history = await db
        .prepare("SELECT id FROM auth_requests WHERE user_id = ?")
        .bind(grantor)
        .all<{ id: string }>();
      assert.deepEqual(history.results, [{ id: usedRequest }]);
    } finally {
      await db.prepare("DELETE FROM users WHERE id = ?").bind(grantor).run();
    }
  });

  test("mails, reissues and consumes an emergency invitation before access can be confirmed", async () => {
    const email = `emergency-${crypto.randomUUID()}@example.com`;
    const password = "synthetic-password-hash";
    const bindings = context.bindings as CloudflareBindings & {
      EMAIL_FROM?: string;
      EMAIL_PROVIDER?: string;
    };
    const original = {
      EMAIL: bindings.EMAIL,
      EMAIL_FROM: bindings.EMAIL_FROM,
      EMAIL_PROVIDER: bindings.EMAIL_PROVIDER,
    };
    const delivered: EmailMessageBuilder[] = [];
    Object.assign(bindings, {
      EMAIL: {
        async send(message: EmailMessageBuilder) {
          delivered.push(message);
          return { messageId: "emergency-invitation-test" };
        },
      },
      EMAIL_FROM: "vault@example.com",
      EMAIL_PROVIDER: "cloudflare",
    });
    const post = (path: string, body: unknown, token?: string) =>
      context.request(path, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          ...(token ? { authorization: `Bearer ${token}` } : {}),
        },
        body: JSON.stringify(body),
      });
    const register = (email: string, inviteCode: string) =>
      post("/api/edgewarden/accounts/register", {
        email,
        inviteCode,
        masterPasswordHash: password,
        key: "encrypted-account-key",
        kdf: 0,
        kdfIterations: 600_000,
      });
    const link = (index: number) => {
      const url = delivered[index]?.text?.match(/https?:\/\/\S+/)?.[0];
      assert.ok(url);
      const parsed = new URL(url);
      assert.equal(parsed.pathname, "/register");
      assert.equal(parsed.search, "");
      return new URLSearchParams(parsed.hash.slice(1));
    };
    let id: string | null = null;
    try {
      const invite = await post(
        "/api/emergency-access/invite",
        { email, type: 0, waitTimeDays: 1 },
        context.accessToken,
      );
      assert.equal(invite.status, 200, await invite.text());
      assert.equal(delivered[0]?.to, email);
      const first = link(0);
      id = first.get("emergencyAccess");
      const oldCode = first.get("invite");
      assert.ok(id && oldCode);
      const backup = await buildBackupArchive(context.database, new Date(), {
        includeAttachments: false,
      });
      const snapshot = parseBackupArchive(
        backup.bytes,
      ).payload.db.emergency_access_invitations?.find((row) => row.id === id);
      assert.equal(snapshot?.email, email);
      assert.equal(snapshot?.expires_at, 0);
      assert.equal(snapshot?.code, id);
      const path = `/api/emergency-access/${id}`;
      const edit = (token: string, type: number, waitTimeDays: number) =>
        context.request(path, {
          method: "PUT",
          headers: {
            authorization: `Bearer ${token}`,
            "content-type": "application/json",
          },
          body: JSON.stringify({ type, waitTimeDays }),
        });
      const detail = await context.request(path, {
        headers: { authorization: `Bearer ${context.accessToken}` },
      });
      assert.equal((await detail.json<{ status: number }>()).status, 0);
      assert.equal((await edit(context.memberAccessToken, 1, 4)).status, 404);
      const changed = await edit(context.accessToken, 1, 4);
      assert.equal(changed.status, 200, await changed.clone().text());
      const revised = await changed.json<{
        type: number;
        waitTimeDays: number;
      }>();
      assert.equal(revised.type, 1);
      assert.equal(revised.waitTimeDays, 4);
      assert.equal(delivered.length, 1);
      assert.equal(
        (await post(`${path}/confirm`, { key: "4.test" }, context.accessToken))
          .status,
        409,
      );
      assert.equal(
        (
          await post(
            `${path}/accept`,
            { token: oldCode },
            context.memberAccessToken,
          )
        ).status,
        404,
      );
      assert.equal((await register("wrong-" + email, oldCode)).status, 400);
      assert.equal(
        (await post(`${path}/reinvite`, {}, context.accessToken)).status,
        409,
      );
      await context.database
        .prepare(
          "UPDATE emergency_access_invitations SET sent_at = 0 WHERE id = ?",
        )
        .bind(id)
        .run();
      assert.equal(
        (await post(`${path}/reinvite`, {}, context.accessToken)).status,
        200,
      );
      const code = link(1).get("invite");
      assert.ok(code && code !== oldCode);
      assert.equal((await register(email, oldCode)).status, 400);
      const registerNative = (acceptEmergencyAccessId: string) =>
        post("/identity/accounts/register/finish", {
          email,
          acceptEmergencyAccessId,
          acceptEmergencyAccessInviteToken: code,
          masterPasswordHash: password,
          userSymmetricKey: "encrypted-account-key",
          userAsymmetricKeys: {
            publicKey: "encrypted-account-public-key",
            encryptedPrivateKey: "encrypted-account-private-key",
          },
          kdf: 0,
          kdfIterations: 600_000,
        });
      assert.equal((await registerNative(crypto.randomUUID())).status, 400);
      assert.ok(id);
      const registered = await registerNative(id);
      assert.equal(registered.status, 200, await registered.text());
      const bearer = await context.request("/identity/connect/token", {
        method: "POST",
        body: new URLSearchParams({
          grant_type: "password",
          username: email,
          password,
        }),
      });
      assert.equal(bearer.status, 200, await bearer.clone().text());
      const { access_token } = await bearer.json<{ access_token: string }>();
      const accept = () =>
        post(`${path}/accept`, { token: code }, access_token);
      const accepted = await accept();
      assert.equal(accepted.status, 200, await accepted.text());
      assert.deepEqual(
        await context.database
          .prepare(
            "SELECT type, wait_time_days, key_encrypted, status FROM emergency_access WHERE id = ?",
          )
          .bind(id)
          .first(),
        { type: 1, wait_time_days: 4, key_encrypted: null, status: 1 },
      );
      assert.equal((await accept()).status, 404);
      assert.equal((await edit(context.accessToken, 0, 3)).status, 200);
      assert.equal(
        (await post(`${path}/initiate`, {}, access_token)).status,
        409,
      );
      assert.equal(
        (
          await post(
            `${path}/confirm`,
            { key: "4.client-wrapped-key" },
            context.accessToken,
          )
        ).status,
        200,
      );
      assert.deepEqual(
        await context.database
          .prepare(
            "SELECT type, wait_time_days, key_encrypted, status FROM emergency_access WHERE id = ?",
          )
          .bind(id)
          .first(),
        {
          type: 0,
          wait_time_days: 3,
          key_encrypted: "4.client-wrapped-key",
          status: 2,
        },
      );
      assert.equal(
        (await post(`${path}/initiate`, {}, access_token)).status,
        200,
      );
    } finally {
      Object.assign(bindings, original);
      if (id)
        await context.database
          .prepare("DELETE FROM emergency_access_invitations WHERE id = ?")
          .bind(id)
          .run();
      await context.database
        .prepare("DELETE FROM users WHERE email = ?")
        .bind(email)
        .run();
    }
  });
}
