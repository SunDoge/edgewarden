import { afterAll, beforeAll, expect, test, vi } from "vitest";
import { createDatabase } from "./middleware/db";
import { generateAccessToken, hashPasswordServer } from "./services/auth";
import { D1Dialect } from "./services/db/d1-dialect";
import { runMaintenance } from "./services/maintenance";
import {
  createApiTestHarness,
  type ApiTestHarness,
} from "./test-support/api-harness";

const secret = "account-deletion-regression-secret-at-least-32-characters";
const hash = "account-deletion-client-hash";
let harness: ApiTestHarness;

beforeAll(async () => {
  harness = await createApiTestHarness({
    adminPassword: "account-deletion-bootstrap-password",
    jwtSecret: secret,
    dataEncryptionSecret:
      "account-deletion-encryption-secret-at-least-32-characters",
  });
});
afterAll(async () => harness?.dispose());

async function fixture() {
  const { db } = await createDatabase(harness.database);
  const timestamp = Math.floor(Date.now() / 1000);
  const ownerId = crypto.randomUUID();
  const memberId = crypto.randomUUID();
  const email = `${memberId}@example.test`;
  await db
    .insertInto("users")
    .values([
      {
        id: ownerId,
        email: `${ownerId}@example.test`,
        role: "admin",
        master_password_hash: await hashPasswordServer(hash),
        key: "owner-key",
        kdf_type: 0,
        kdf_iterations: 600000,
        security_stamp: crypto.randomUUID(),
        created_at: timestamp,
        updated_at: timestamp,
      },
      {
        id: memberId,
        email,
        role: "user",
        master_password_hash: await hashPasswordServer(hash),
        key: "member-key",
        kdf_type: 0,
        kdf_iterations: 600000,
        security_stamp: crypto.randomUUID(),
        created_at: timestamp,
        updated_at: timestamp,
      },
    ])
    .execute();
  const orgId = crypto.randomUUID();
  await db
    .insertInto("organizations")
    .values({
      id: orgId,
      name: "Main account organization",
      created_at: timestamp,
      updated_at: timestamp,
    })
    .execute();
  await db
    .insertInto("org_members")
    .values([
      {
        id: crypto.randomUUID(),
        org_id: orgId,
        user_id: ownerId,
        email: `${ownerId}@example.test`,
        role: "owner",
        status: "confirmed",
        key: "owner-org-key",
        created_at: timestamp,
        updated_at: timestamp,
      },
      {
        id: crypto.randomUUID(),
        org_id: orgId,
        user_id: memberId,
        email,
        role: "member",
        status: "confirmed",
        key: "member-org-key",
        created_at: timestamp,
        updated_at: timestamp,
      },
    ])
    .execute();
  const orgCipherId = crypto.randomUUID();
  await db
    .insertInto("ciphers")
    .values({
      id: orgCipherId,
      org_id: orgId,
      type: 1,
      name: "shared-encrypted-name",
      data: "{}",
      created_at: timestamp,
      updated_at: timestamp,
    })
    .execute();
  const owner = await db
    .selectFrom("users")
    .selectAll()
    .where("id", "=", ownerId)
    .executeTakeFirstOrThrow();
  const token = await generateAccessToken(owner, null, secret);
  const admin = harness.authenticated(token);
  const remove = () =>
    admin.json(
      `/api/admin/users/${memberId}`,
      { masterPasswordHash: hash },
      { method: "DELETE" },
    );
  const member = await db
    .selectFrom("users")
    .selectAll()
    .where("id", "=", memberId)
    .executeTakeFirstOrThrow();
  const memberToken = await generateAccessToken(member, null, secret);
  return {
    db,
    ownerId,
    memberId,
    memberToken,
    email,
    orgId,
    orgCipherId,
    admin,
    remove,
  };
}

async function addPushDevice(
  db: Awaited<ReturnType<typeof createDatabase>>["db"],
  userId: string,
) {
  const pushId = crypto.randomUUID();
  await db
    .insertInto("devices")
    .values({
      id: crypto.randomUUID(),
      user_id: userId,
      device_identifier: pushId,
      name: "Fixture phone",
      type: 0,
      push_uuid: pushId,
      push_token: "fixture-notification-token",
      created_at: 1,
      updated_at: 1,
    })
    .execute();
  return pushId;
}

function capturePushRelay() {
  const bindings = harness.bindings as CloudflareBindings & {
    PUSH_INSTALLATION_ID?: string;
    PUSH_INSTALLATION_KEY?: string;
  };
  const { PUSH_INSTALLATION_ID, PUSH_INSTALLATION_KEY } = bindings;
  Object.assign(bindings, {
    PUSH_INSTALLATION_ID: "test-push-installation",
    PUSH_INSTALLATION_KEY: "test-push-key",
  });
  vi.stubGlobal("caches", { default: null });
  const deliveries: { path: string; id?: string }[] = [];
  const mock = vi
    .spyOn(globalThis, "fetch")
    .mockImplementation(async (input, init) => {
      const url = new URL(String(input));
      if (url.hostname === "identity.bitwarden.com") {
        return Response.json({
          access_token: "fixture-relay-token",
          expires_in: 600,
        });
      }
      deliveries.push({
        path: url.pathname,
        id: JSON.parse(String(init?.body)).id,
      });
      return new Response(null, { status: 200 });
    });
  return {
    deliveries,
    restore() {
      mock.mockRestore();
      vi.unstubAllGlobals();
      Object.assign(bindings, { PUSH_INSTALLATION_ID, PUSH_INSTALLATION_KEY });
    },
  };
}

test("a former sole owner can delete their account after deleting the organization", async () => {
  const f = await fixture();
  const pushId = await addPushDevice(f.db, f.ownerId);
  const unrelated = await addPushDevice(f.db, f.memberId);
  const relay = capturePushRelay();
  try {
    const authorization = { masterPasswordHash: hash };
    const options = { method: "DELETE" };
    expect(
      (await f.admin.json("/api/accounts", authorization, options)).status,
    ).toBe(409);
    expect(relay.deliveries).toEqual([]);
    expect(
      (
        await f.admin.json(
          `/api/organizations/${f.orgId}`,
          authorization,
          options,
        )
      ).status,
    ).toBe(204);
    expect(
      (await f.admin.json("/api/accounts", authorization, options)).status,
    ).toBe(204);
    expect(relay.deliveries.slice(-2)).toEqual([
      { path: "/push/send", id: undefined },
      { path: "/push/delete", id: pushId },
    ]);
    expect((await f.admin.request("/api/accounts/profile")).status).toBe(401);
    expect(
      await f.db
        .selectFrom("devices")
        .select("push_uuid")
        .where("user_id", "=", f.ownerId)
        .execute(),
    ).toEqual([]);
    expect(
      await f.db
        .selectFrom("devices")
        .select("push_uuid")
        .where("user_id", "=", f.memberId)
        .execute(),
    ).toEqual([{ push_uuid: unrelated }]);
  } finally {
    relay.restore();
  }
});

test("removing all devices unregisters devices added before its deletion batch", async () => {
  const f = await fixture();
  const firstId = await addPushDevice(f.db, f.ownerId);
  const relay = capturePushRelay();
  const executeBatch = D1Dialect.prototype.batch;
  let lateId: string | undefined;
  const hook = vi
    .spyOn(D1Dialect.prototype, "batch")
    .mockImplementation(async function (this: D1Dialect, queries) {
      const first = queries[0];
      const statement = first && ("sql" in first ? first : first.compile());
      if (
        !lateId &&
        statement &&
        /^update "?users"?/i.test(statement.sql.trim())
      ) {
        lateId = await addPushDevice(f.db, f.ownerId);
      }
      return executeBatch.call(this, queries);
    });
  try {
    expect(
      (
        await f.admin.json(
          "/api/edgewarden/devices",
          { masterPasswordHash: hash },
          { method: "DELETE" },
        )
      ).status,
    ).toBe(200);
    expect(lateId).toBeTruthy();
    expect(
      relay.deliveries
        .filter(({ path }) => path === "/push/delete")
        .map(({ id }) => id)
        .sort(),
    ).toEqual([firstId, lateId].sort());
  } finally {
    hook.mockRestore();
    relay.restore();
  }
});

test("deleting a regular member preserves the main account's organization and hides the user", async () => {
  const f = await fixture();
  expect((await f.remove()).status).toBe(204);
  expect(
    await f.db
      .selectFrom("organizations")
      .select("deletion_requested_at")
      .where("id", "=", f.orgId)
      .executeTakeFirstOrThrow(),
  ).toEqual({ deletion_requested_at: null });
  expect(
    await f.db
      .selectFrom("ciphers")
      .select("deleted_at")
      .where("id", "=", f.orgCipherId)
      .executeTakeFirstOrThrow(),
  ).toEqual({ deleted_at: null });
  expect(
    await f.db
      .selectFrom("org_members")
      .select("id")
      .where("user_id", "=", f.memberId)
      .execute(),
  ).toEqual([]);
  const users = await (await f.admin.request("/api/admin/users")).json<{
    data: { id: string }[];
  }>();
  expect(users.data.some((user) => user.id === f.memberId)).toBe(false);
  const retained = await f.db
    .selectFrom("users")
    .selectAll()
    .where("id", "=", f.memberId)
    .executeTakeFirstOrThrow();
  expect(retained.deleted_email).toBe(f.email);
  expect(retained.email).not.toBe(f.email);
  expect(retained.master_password_salt).toBe(f.email);
  expect(retained.key).toBe("member-key");
  expect(
    (
      await harness
        .authenticated(f.memberToken)
        .request("/api/accounts/profile")
    ).status,
  ).toBe(401);
});

test.each(["current deletion", "legacy tombstone"])(
  "clears emergency grants and invitations for a %s",
  async (mode) => {
    const f = await fixture();
    const timestamp = Math.floor(Date.now() / 1000) - 1;
    const other = await fixture();
    const memberships = [
      { grantor_id: f.ownerId, grantee_id: f.memberId },
      { grantor_id: f.memberId, grantee_id: f.ownerId },
      { grantor_id: other.ownerId, grantee_id: other.memberId },
    ];
    const insert = memberships.map((pair) => ({
      ...pair,
      id: crypto.randomUUID(),
      key_encrypted: "encrypted-emergency-key",
      type: 0,
      status: 4,
      wait_time_days: 1,
      recovery_initiated_at: timestamp,
      created_at: timestamp,
      updated_at: timestamp,
    }));
    await f.db.insertInto("emergency_access").values(insert).execute();
    const invitations = [
      { grantor_id: f.memberId, recipient_id: null, email: "new@example.test" },
      { grantor_id: f.ownerId, recipient_id: f.memberId, email: f.email },
      { grantor_id: other.ownerId, recipient_id: null, email: f.email },
      {
        grantor_id: other.ownerId,
        recipient_id: null,
        email: "other@example.test",
      },
    ].map((invitation) => ({
      ...invitation,
      id: crypto.randomUUID(),
      code: crypto.randomUUID(),
      type: 0,
      wait_time_days: 1,
      created_at: timestamp,
      sent_at: timestamp,
      expires_at: timestamp + 3600,
    }));
    await f.db
      .insertInto("emergency_access_invitations")
      .values(invitations)
      .execute();
    const revision = async (id: string) =>
      (
        await f.db
          .selectFrom("user_revisions")
          .select("revision_date")
          .where("user_id", "=", id)
          .executeTakeFirst()
      )?.revision_date ?? 0;
    const ownerRevision = await revision(f.ownerId);
    const otherRevision = await revision(other.ownerId);
    const preservedInvitations = invitations.slice(-1).map(({ id }) => id);
    if (mode === "current deletion") {
      expect((await f.remove()).status).toBe(204);
    } else {
      await f.db
        .updateTable("users")
        .set({
          deletion_requested_at: timestamp + 1,
          email: `deleted-${f.memberId}@deleted.invalid`,
          deleted_email: f.email,
          status: "banned",
        })
        .where("id", "=", f.memberId)
        .execute();
      const freshId = crypto.randomUUID();
      await f.db
        .insertInto("emergency_access_invitations")
        .values({
          id: freshId,
          grantor_id: other.memberId,
          recipient_id: null,
          email: f.email,
          code: crypto.randomUUID(),
          type: 0,
          wait_time_days: 1,
          created_at: timestamp + 1,
          sent_at: timestamp + 1,
          expires_at: timestamp + 3600,
        })
        .execute();
      preservedInvitations.push(freshId);
      await runMaintenance(f.db, harness.bindings, timestamp + 2);
    }
    expect(await revision(f.ownerId)).toBeGreaterThan(ownerRevision);
    expect(await revision(other.ownerId)).toBeGreaterThan(otherRevision);
    expect(
      await f.db
        .selectFrom("emergency_access")
        .select("id")
        .where(
          "id",
          "in",
          insert.map(({ id }) => id),
        )
        .execute(),
    ).toEqual([{ id: insert[2]?.id }]);
    const remainingInvitations = await f.db
      .selectFrom("emergency_access_invitations")
      .select("id")
      .where("grantor_id", "in", [
        f.ownerId,
        f.memberId,
        other.ownerId,
        other.memberId,
      ])
      .execute();
    expect(remainingInvitations.map(({ id }) => id).sort()).toEqual(
      preservedInvitations.sort(),
    );
  },
);

test("an emergency grant cannot be created while its recipient is being deleted", async () => {
  const f = await fixture();
  const executeBatch = D1Dialect.prototype.batch;
  const deleteBeforeInsert = vi
    .spyOn(D1Dialect.prototype, "batch")
    .mockImplementationOnce(async function (this: D1Dialect, queries) {
      expect((await f.remove()).status).toBe(204);
      return executeBatch.call(this, queries);
    });
  try {
    const invite = await f.admin.json("/api/emergency-access/invite", {
      email: f.email,
      type: 0,
      waitTimeDays: 1,
    });
    expect(invite.status).toBe(409);
    expect(deleteBeforeInsert).toHaveBeenCalled();
    expect(
      await f.db
        .selectFrom("emergency_access")
        .select("id")
        .where("grantee_id", "=", f.memberId)
        .execute(),
    ).toEqual([]);
  } finally {
    deleteBeforeInsert.mockRestore();
  }
});

test("retrying deletion does not falsely report organization ownership", async () => {
  const f = await fixture();
  const pushId = await addPushDevice(f.db, f.memberId);
  const relay = capturePushRelay();
  try {
    expect((await f.remove()).status).toBe(204);
    const retry = await f.remove();
    expect(retry.status, await retry.text()).toBe(204);
    expect(relay.deliveries).toEqual([
      { path: "/push/send", id: undefined },
      { path: "/push/delete", id: pushId },
    ]);
  } finally {
    relay.restore();
  }
  expect(
    await f.db
      .selectFrom("audit_logs")
      .select("id")
      .where("action", "=", "admin.user.delete")
      .where("target_id", "=", f.memberId)
      .execute(),
  ).toHaveLength(1);
});

test("a deleted member's email can register a new account without inheriting memberships", async () => {
  const f = await fixture();
  expect((await f.remove()).status).toBe(204);
  const registration = await harness.json("/api/edgewarden/accounts/register", {
    email: f.email,
    name: "Replacement",
    masterPasswordHash: "new-client-hash",
    key: "new-encrypted-key",
    kdf: 0,
    kdfIterations: 600000,
  });
  expect(registration.status, await registration.text()).toBe(204);
  const replacement = await f.db
    .selectFrom("users")
    .selectAll()
    .where("email", "=", f.email)
    .executeTakeFirstOrThrow();
  expect(replacement.id).not.toBe(f.memberId);
  expect(
    await f.db
      .selectFrom("org_members")
      .select("id")
      .where("user_id", "=", replacement.id)
      .execute(),
  ).toEqual([]);
  expect(replacement.key).toBe("new-encrypted-key");
});

test("concurrent deletion is idempotent and records a single deletion event", async () => {
  const f = await fixture();
  const responses = await Promise.all([f.remove(), f.remove()]);
  expect(responses.map((response) => response.status)).toEqual([204, 204]);
  expect(
    await f.db
      .selectFrom("audit_logs")
      .select("id")
      .where("action", "=", "admin.user.delete")
      .where("target_id", "=", f.memberId)
      .execute(),
  ).toHaveLength(1);
});

test("a retry reconciles a tombstone written by the old Worker during rollout", async () => {
  const f = await fixture();
  await f.db
    .updateTable("users")
    .set({ status: "banned", deletion_requested_at: 1 })
    .where("id", "=", f.memberId)
    .execute();
  await f.db
    .deleteFrom("org_members")
    .where("user_id", "=", f.memberId)
    .execute();
  expect((await f.remove()).status).toBe(204);
  const archived = await f.db
    .selectFrom("users")
    .select(["email", "deleted_email", "master_password_salt"])
    .where("id", "=", f.memberId)
    .executeTakeFirstOrThrow();
  expect(archived.email).not.toBe(f.email);
  expect(archived.deleted_email).toBe(f.email);
  expect(archived.master_password_salt).toBe(f.email);
  expect(
    await f.db
      .selectFrom("audit_logs")
      .select("id")
      .where("action", "=", "admin.user.delete")
      .where("target_id", "=", f.memberId)
      .execute(),
  ).toHaveLength(0);
});

test("an actual organization owner is still protected from administrative deletion", async () => {
  const f = await fixture();
  await f.db
    .updateTable("users")
    .set({ role: "admin" })
    .where("id", "=", f.memberId)
    .execute();
  const response = await harness
    .authenticated(f.memberToken)
    .json(
      `/api/admin/users/${f.ownerId}`,
      { masterPasswordHash: hash },
      { method: "DELETE" },
    );
  expect(response.status).toBe(409);
  const owner = await f.db
    .selectFrom("users")
    .selectAll()
    .where("id", "=", f.ownerId)
    .executeTakeFirstOrThrow();
  expect(owner.deletion_requested_at).toBeNull();
  expect(owner.deleted_email).toBeNull();
  expect(owner.email).toBe(`${f.ownerId}@example.test`);
  expect(
    await f.db
      .selectFrom("org_members")
      .select("id")
      .where("org_id", "=", f.orgId)
      .execute(),
  ).toHaveLength(2);
});

test("a failed deletion audit rolls back email release and member removal", async () => {
  const f = await fixture();
  await harness.database
    .prepare(
      "CREATE TRIGGER reject_account_deletion_audit BEFORE INSERT ON audit_logs WHEN NEW.action = 'admin.user.delete' BEGIN SELECT RAISE(ABORT, 'test deletion audit failure'); END",
    )
    .run();
  try {
    expect((await f.remove()).status).toBe(500);
    const retained = await f.db
      .selectFrom("users")
      .selectAll()
      .where("id", "=", f.memberId)
      .executeTakeFirstOrThrow();
    expect(retained.email).toBe(f.email);
    expect(retained.deletion_requested_at).toBeNull();
    expect(retained.deleted_email).toBeNull();
    expect(
      await f.db
        .selectFrom("org_members")
        .select("id")
        .where("user_id", "=", f.memberId)
        .execute(),
    ).toHaveLength(1);
  } finally {
    await harness.database
      .prepare("DROP TRIGGER reject_account_deletion_audit")
      .run();
  }
});
