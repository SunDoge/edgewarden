import {
  afterAll,
  afterEach,
  beforeAll,
  beforeEach,
  expect,
  test,
  vi,
} from "vitest";
import {
  createCipheriv,
  createDecipheriv,
  createHmac,
  randomBytes,
} from "node:crypto";
import {
  createApiTestHarness,
  expectJson,
  type ApiTestHarness,
} from "./test-support/api-harness";
import { createBackupRestoreFixture } from "./test-support/backup-restore-fixture";
import {
  encryptCredential,
  hashCredential,
} from "./services/credential-protection";
import * as pushRelay from "./services/push-relay";
import * as ciphersDb from "./services/db/ciphers";
import { D1Dialect } from "./services/db/d1-dialect";
import { runMaintenance } from "./services/maintenance";
import { createDatabase } from "./middleware/db";

type Account = Awaited<ReturnType<typeof createBackupRestoreFixture>>;
type Cipher = {
  id: string;
  edit: boolean;
  viewPassword: boolean;
  folderId: string | null;
  revisionDate: string;
  archivedDate: string | null;
  collectionIds: string[];
  attachments: { id: string; key: string; fileName: string }[];
};
let h: ApiTestHarness;
let owner: Account;
let manager: Account;
let target: Account;
let org: string;
let allowed: string;
let hidden: string;
let managerMember: string;
let shared: string;
const email = (account: Account) =>
  `backup-restore-${account.userId}@example.com`;
const run = (statement: string, ...args: (string | number | null)[]) =>
  h.database
    .prepare(statement)
    .bind(...args)
    .run();
const memberPath = () => `/api/edgewarden/organizations/${org}/members`;
const itemBody = () => ({
  type: 1,
  name: "encrypted-edited-name",
  organizationId: org,
});
const inviteBody = () => ({
  email: email(target),
  role: "member",
  accessAll: true,
  key: "encrypted-org-key",
});
beforeAll(async () => {
  h = await createApiTestHarness({
    adminPassword: "sharing-bootstrap",
    jwtSecret: "sharing-secret-at-least-thirty-two-characters",
    dataEncryptionSecret:
      "sharing-encryption-secret-at-least-thirty-two-characters",
  });
});
beforeEach(async () => {
  const fixture = () =>
    createBackupRestoreFixture({
      database: h.database,
      request: h.request,
      masterPasswordHash: "sharing-password-hash",
    });
  owner = await fixture();
  manager = await fixture();
  target = await fixture();
  [org, allowed, hidden, managerMember, shared] = Array.from(
    { length: 5 },
    () => crypto.randomUUID(),
  );
  await run(
    "UPDATE users SET public_key = 'test-public-key', private_key = 'test-private-key' WHERE id IN (?,?,?)",
    owner.userId,
    manager.userId,
    target.userId,
  );
  await run(
    "INSERT INTO organizations (id,name,created_at,updated_at) VALUES (?, 'test-org', 1, 1)",
    org,
  );
  for (const [user, role, all, id] of [
    [owner, "owner", 1, crypto.randomUUID()],
    [manager, "manager", 0, managerMember],
  ] as const) {
    await run(
      "INSERT INTO org_members (id,org_id,user_id,email,key,role,status,access_all,created_at,updated_at) VALUES (?,?,?,?,'test-key',?,'confirmed',?,1,1)",
      id,
      org,
      user.userId,
      email(user),
      role,
      all,
    );
  }
  for (const id of [allowed, hidden])
    await run(
      "INSERT INTO collections (id,org_id,name,created_at,updated_at) VALUES (?,?,'encrypted-name',1,1)",
      id,
      org,
    );
  await run(
    "INSERT INTO collection_members (collection_id,org_member_id,org_id,read_only,hide_passwords) VALUES (?,?,?,1,1)",
    allowed,
    managerMember,
    org,
  );
  await run(
    "INSERT INTO ciphers (id,org_id,type,name,data,created_at,updated_at) VALUES (?,?,1,'encrypted-name','{}',1,1)",
    shared,
    org,
  );
  await run(
    "INSERT INTO cipher_collections (cipher_id,collection_id,org_id) VALUES (?,?,?)",
    shared,
    allowed,
    org,
  );
});
afterEach(() => vi.restoreAllMocks());
afterAll(async () => {
  await h?.dispose();
});

test("publishes trash expiration once to the personal and shared vaults that could see the items", async () => {
  const deadline = Math.floor(Date.now() / 1000) + 5;
  const clock = vi.spyOn(Date, "now").mockReturnValue((deadline - 1) * 1000);
  await run(
    "UPDATE ciphers SET deleted_at=?, purge_after=? WHERE id IN (?, ?)",
    deadline - 30 * 86400,
    deadline,
    owner.cipherId,
    shared,
  );
  await run(
    "INSERT INTO org_members (id,org_id,user_id,email,key,role,status,access_all,created_at,updated_at) VALUES (?,?,?,?,'test-key','member','confirmed',0,1,1)",
    crypto.randomUUID(),
    org,
    target.userId,
    email(target),
  );
  const clients = [owner, manager, target].map((account) =>
    h.authenticated(account.accessToken),
  );
  const revision = (client: (typeof clients)[number]) =>
    client.request("/api/accounts/revision-date").then(expectJson<number>);
  const visibleTrash = (client: (typeof clients)[number]) =>
    client
      .request("/api/sync")
      .then(expectJson<{ ciphers: Cipher[] }>)
      .then(({ ciphers }) =>
        ciphers
          .filter(({ id }) => id === shared || id === owner.cipherId)
          .map(({ id }) => id)
          .sort(),
      );
  expect(await Promise.all(clients.map(visibleTrash))).toEqual([
    [owner.cipherId, shared].sort(),
    [shared],
    [],
  ]);
  const before = await Promise.all(clients.map(revision));
  clock.mockReturnValue(deadline * 1000);
  const { db } = await createDatabase(h.database);
  try {
    await runMaintenance(db, h.bindings, deadline);
    const after = await Promise.all(clients.map(revision));
    expect(after[0]).toBeGreaterThan(before[0]);
    expect(after[1]).toBeGreaterThan(before[1]);
    expect(after[2]).toBe(before[2]);
    expect(await Promise.all(clients.map(visibleTrash))).toEqual([[], [], []]);
    await runMaintenance(db, h.bindings, deadline);
    expect(await Promise.all(clients.map(revision))).toEqual(after);
  } finally {
    await db.destroy();
  }
});

test("persists archive dates sent with native cipher writes without changing other members' views", async () => {
  const ownerClient = h.authenticated(owner.accessToken);
  const memberClient = h.authenticated(manager.accessToken);
  const archivedDate = "2026-09-15T11:22:33.000Z";
  const personalBody = { type: 2, name: "encrypted-note" };
  const personal = await expectJson<Cipher>(
    await ownerClient.json("/api/ciphers", { ...personalBody, archivedDate }),
  );
  expect(personal.archivedDate).toBe(archivedDate);

  const editPersonal = (date: string | null | undefined) =>
    ownerClient
      .json(
        `/api/ciphers/${personal.id}`,
        { ...personalBody, archivedDate: date },
        { method: "PUT" },
      )
      .then(expectJson<Cipher>);
  expect((await editPersonal(undefined)).archivedDate).toBe(archivedDate);
  expect((await editPersonal(null)).archivedDate).toBeNull();
  expect((await editPersonal(archivedDate)).archivedDate).toBe(archivedDate);

  const created = await expectJson<Cipher>(
    await ownerClient.json("/api/ciphers/create", {
      cipher: { ...itemBody(), archivedDate },
      collectionIds: [allowed],
    }),
  );
  expect(created.archivedDate).toBe(archivedDate);
  const read = (client: typeof ownerClient, id: string) =>
    client.request(`/api/ciphers/${id}`).then(expectJson<Cipher>);
  expect((await read(memberClient, created.id)).archivedDate).toBeNull();

  const transferred = await expectJson<Cipher>(
    await ownerClient.json(
      `/api/ciphers/${personal.id}/share`,
      {
        cipher: { ...personalBody, organizationId: org },
        collectionIds: [allowed],
      },
      { method: "PUT" },
    ),
  );
  expect(transferred.archivedDate).toBe(archivedDate);
  const unarchived = await expectJson<Cipher>(
    await ownerClient.json(
      `/api/ciphers/${transferred.id}`,
      { ...personalBody, organizationId: org, archivedDate: null },
      { method: "PUT" },
    ),
  );
  expect(unarchived.archivedDate).toBeNull();

  const bulk = await expectJson<{ data: Cipher[] }>(
    await ownerClient.json(
      "/api/ciphers/share",
      {
        ciphers: [
          { ...personalBody, id: owner.cipherId, organizationId: org, archivedDate },
        ],
        collectionIds: [allowed],
      },
      { method: "PUT" },
    ),
  );
  expect(bulk.data[0].archivedDate).toBe(archivedDate);
  expect((await read(memberClient, owner.cipherId)).archivedDate).toBeNull();
});

test("shares a vault batch larger than D1's per-statement parameter limit", async () => {
  const ownerClient = h.authenticated(owner.accessToken);
  const memberClient = h.authenticated(manager.accessToken);
  const ids = Array.from({ length: 120 }, () => crypto.randomUUID());
  await run(
    "INSERT INTO ciphers (id,user_id,type,name,data,created_at,updated_at) SELECT value,?,2,'encrypted-note','{}',1,1 FROM json_each(?)",
    owner.userId,
    JSON.stringify(ids),
  );
  const share = () =>
    ownerClient.json(
      "/api/ciphers/share",
      {
        collectionIds: [allowed, hidden],
        ciphers: ids.map((id) => ({ ...itemBody(), id, type: 2 })),
      },
      { method: "PUT" },
    );

  const attachmentPath = `/api/ciphers/${ids.at(-1)}/attachment`;
  const pending = await expectJson<{ attachmentId: string }>(
    await ownerClient.json(`${attachmentPath}/v2`, {
      fileName: "encrypted-file-name",
      key: "encrypted-file-key",
      fileSize: 3,
    }),
  );
  expect((await share()).status).toBe(409);
  expect(
    await h.database
      .prepare(
        "SELECT COUNT(*) AS count FROM ciphers WHERE user_id = ? AND id IN (SELECT value FROM json_each(?))",
      )
      .bind(owner.userId, JSON.stringify(ids))
      .first<number>("count"),
  ).toBe(ids.length);
  expect(
    (
      await ownerClient.request(`${attachmentPath}/${pending.attachmentId}`, {
        method: "DELETE",
      })
    ).status,
  ).toBe(200);

  const result = await expectJson<{ data: Cipher[] }>(await share());
  expect(result.data.map(({ id }) => id)).toEqual(ids);
  expect(
    result.data.every(
      ({ collectionIds }) =>
        collectionIds.length === 2 &&
        collectionIds.includes(allowed) &&
        collectionIds.includes(hidden),
    ),
  ).toBe(true);
  const { ciphers } = await expectJson<{ ciphers: Cipher[] }>(
    await memberClient.request("/api/sync"),
  );
  for (const id of ids) {
    expect(ciphers.find((cipher) => cipher.id === id)?.collectionIds).toEqual([
      allowed,
    ]);
  }
});

test("updates large collection assignments with one link read and refreshes members' vaults", async () => {
  await run(
    "UPDATE collection_members SET read_only=0, hide_passwords=0 WHERE org_member_id=?",
    managerMember,
  );
  await run(
    "INSERT INTO collection_members (collection_id,org_member_id,org_id,read_only,hide_passwords) VALUES (?,?,?,0,0)",
    hidden,
    managerMember,
    org,
  );
  const targetMember = crypto.randomUUID();
  await run(
    "INSERT INTO org_members (id,org_id,user_id,email,key,role,status,access_all,created_at,updated_at) VALUES (?,?,?,?,'test-key','member','confirmed',0,1,1)",
    targetMember,
    org,
    target.userId,
    email(target),
  );
  await run(
    "INSERT INTO collection_members (collection_id,org_member_id,org_id,read_only,hide_passwords) VALUES (?,?,?,1,0)",
    allowed,
    targetMember,
    org,
  );
  const ids = Array.from({ length: 120 }, () => crypto.randomUUID());
  await run(
    "INSERT INTO ciphers (id,org_id,type,name,data,created_at,updated_at) SELECT value,?,2,'encrypted-note','{}',1,1 FROM json_each(?)",
    org,
    JSON.stringify(ids),
  );
  await run(
    "INSERT INTO cipher_collections (cipher_id,collection_id,org_id) SELECT value,?,? FROM json_each(?)",
    allowed,
    org,
    JSON.stringify(ids),
  );
  const editor = h.authenticated(manager.accessToken);
  const reader = h.authenticated(target.accessToken);
  const edit = (collectionId: string, removeCollections: boolean) =>
    editor.json("/api/ciphers/bulk-collections", {
      organizationId: org,
      cipherIds: ids,
      collectionIds: [collectionId],
      removeCollections,
    });
  const database = h.bindings.DB;
  const prepare = vi.fn((query: string) => database.prepare(query));
  h.bindings.DB = new Proxy(database, {
    get(target, property) {
      if (property === "prepare") return prepare;
      const value = Reflect.get(target, property, target);
      return typeof value === "function" ? value.bind(target) : value;
    },
  });
  try {
    expect((await edit(hidden, false)).status).toBe(200);
  } finally {
    h.bindings.DB = database;
  }
  expect(prepare).toHaveBeenCalled();
  expect(
    prepare.mock.calls.filter(([query]) =>
      /^select .* from "cipher_collections"/i.test(query),
    ).length,
  ).toBeLessThanOrEqual(1);
  const selected = new Set(ids);
  const read = (client: typeof reader) =>
    client
      .request("/api/sync")
      .then(expectJson<{ ciphers: Cipher[] }>)
      .then(({ ciphers }) => ciphers.filter(({ id }) => selected.has(id)));
  expect(await read(reader)).toHaveLength(ids.length);
  const previousRevision = await expectJson<number>(
    await reader.request("/api/accounts/revision-date"),
  );
  expect((await edit(allowed, true)).status).toBe(200);
  expect(await read(reader)).toEqual([]);
  expect(await read(editor)).toHaveLength(ids.length);
  expect(
    await expectJson<number>(await reader.request("/api/accounts/revision-date")),
  ).toBeGreaterThan(previousRevision);
});

test("moves personal and shared items in one transaction without changing item revisions", async () => {
  const memberClient = h.authenticated(manager.accessToken);
  const ownerClient = h.authenticated(owner.accessToken);
  const { id: folderId } = await expectJson<{ id: string }>(
    await memberClient.json("/api/folders", { name: "member-folder" }),
  );
  const revision = async (client: typeof memberClient) =>
    expectJson<number>(await client.request("/api/accounts/revision-date"));
  const read = async (client: typeof memberClient, id: string) =>
    expectJson<Cipher>(await client.request(`/api/ciphers/${id}`));
  const move = (ids: string[], destination: string | null) =>
    memberClient.json(
      "/api/ciphers/move",
      { ids, folderId: destination },
      { method: "PUT" },
    );
  const ownerBefore = await revision(ownerClient);
  const startingRevision = Math.floor(Date.now() / 1000) + 3600;
  await run(
    "UPDATE user_revisions SET revision_date=? WHERE user_id=?",
    startingRevision,
    manager.userId,
  );
  const before = await revision(memberClient);
  const personal = await read(memberClient, manager.cipherId);
  const originalShared = await read(memberClient, shared);

  expect((await move([shared, owner.cipherId], folderId)).status).toBe(200);
  expect(await revision(memberClient)).toBe(before + 1000);
  expect(await read(memberClient, shared)).toMatchObject({
    folderId,
    revisionDate: originalShared.revisionDate,
  });
  expect((await read(ownerClient, shared)).folderId).toBeNull();
  expect((await read(ownerClient, owner.cipherId)).folderId).toBeNull();
  expect(await revision(ownerClient)).toBe(ownerBefore);

  expect((await move([shared], folderId)).status).toBe(200);
  expect(await revision(memberClient)).toBe(before + 1000);

  const ids = [shared, manager.cipherId];
  expect((await move([shared], null)).status).toBe(200);
  const beforeMixed = await revision(memberClient);
  await run(`CREATE TRIGGER test_reject_folder_move_revision
    BEFORE UPDATE ON user_revisions
    BEGIN SELECT RAISE(ABORT, 'forced folder move revision failure'); END`);
  try {
    expect((await move(ids, folderId)).status).toBe(500);
    expect((await read(memberClient, shared)).folderId).toBeNull();
    expect((await read(memberClient, manager.cipherId)).folderId).toBeNull();
    expect(await revision(memberClient)).toBe(beforeMixed);
  } finally {
    await run("DROP TRIGGER IF EXISTS test_reject_folder_move_revision");
  }
  expect((await move(ids, folderId)).status).toBe(200);
  expect(await revision(memberClient)).toBe(beforeMixed + 1000);
  expect(await read(memberClient, manager.cipherId)).toMatchObject({
    folderId,
    revisionDate: personal.revisionDate,
  });
  expect((await read(memberClient, shared)).folderId).toBe(folderId);
});

test.each([
  "create",
  "rename",
  "delete one",
  "delete selected",
  "delete all",
  "move items",
  "archive one item",
  "archive items",
  "edit a personal item's view",
  "edit a shared item's view",
] as const)(
  "rolls back %s when the device is revoked before committing",
  async (operation) => {
    const client = h.authenticated(manager.accessToken);
    const { id: folderId } = await expectJson<{ id: string }>(
      await client.json("/api/folders", { name: "original-folder" }),
    );
    const ids = [manager.cipherId, shared];
    expect(
      (
        await client.json(
          "/api/ciphers/move",
          { ids, folderId },
          { method: "PUT" },
        )
      ).status,
    ).toBe(200);
    const snapshot = () =>
      h.database
        .prepare(`SELECT
      (SELECT COUNT(*) FROM folders WHERE user_id=?) AS folder_count,
      (SELECT json_array(name, updated_at, mutation_token) FROM folders WHERE id=?) AS folder,
      (SELECT json_array(folder_id, favorite, archived_at, updated_at, mutation_token) FROM ciphers WHERE id=?) AS personal,
      (SELECT json_array(folder_id, favorite, archived_at, updated_at) FROM cipher_user_settings WHERE cipher_id=? AND user_id=?) AS shared_view,
      (SELECT revision_date FROM user_revisions WHERE user_id=?) AS revision,
      (SELECT COUNT(*) FROM audit_logs WHERE actor_user_id=?) AS audit_count`)
        .bind(
          manager.userId,
          folderId,
          manager.cipherId,
          shared,
          manager.userId,
          manager.userId,
          manager.userId,
        )
        .first();
    const before = await snapshot();
    const executeBatch = D1Dialect.prototype.batch;
    let revoked = false;
    vi.spyOn(D1Dialect.prototype, "batch").mockImplementation(async function (
      this: D1Dialect,
      queries,
    ) {
      const writesRevision = queries.some((query) =>
        /insert into "?user_revisions"?\b/i.test(
          ("sql" in query ? query : query.compile()).sql,
        ),
      );
      if (!revoked && writesRevision) {
        revoked = true;
        await run(
          "UPDATE devices SET session_stamp=? WHERE user_id=?",
          crypto.randomUUID(),
          manager.userId,
        );
      }
      return executeBatch.call(this, queries);
    });

    const requests = {
      create: () => client.json("/api/folders", { name: "new-folder" }),
      rename: () =>
        client.json(
          `/api/folders/${folderId}`,
          { name: "renamed-folder" },
          { method: "PUT" },
        ),
      "delete one": () =>
        client.request(`/api/folders/${folderId}`, { method: "DELETE" }),
      "delete selected": () =>
        client.json("/api/folders", { ids: [folderId] }, { method: "DELETE" }),
      "delete all": () =>
        client.request("/api/folders/all", { method: "DELETE" }),
      "move items": () =>
        client.json(
          "/api/ciphers/move",
          { ids, folderId: null },
          { method: "PUT" },
        ),
      "archive one item": () =>
        client.request(`/api/ciphers/${shared}/archive`, { method: "PUT" }),
      "archive items": () =>
        client.json("/api/ciphers/archive", { ids }, { method: "PUT" }),
      "edit a personal item's view": () =>
        client.json(
          `/api/ciphers/${manager.cipherId}/partial`,
          { folderId: null, favorite: true },
          { method: "PUT" },
        ),
      "edit a shared item's view": () =>
        client.json(
          `/api/ciphers/${shared}/partial`,
          { folderId: null, favorite: true },
          { method: "PUT" },
        ),
    };
    const response = await requests[operation]();
    expect(revoked).toBe(true);
    expect(response.status, await response.text()).toBe(401);
    expect(await snapshot()).toEqual(before);
  },
);

test("bulk archive responses include the changed items with the current member's permissions", async () => {
  const client = h.authenticated(manager.accessToken);
  const ownerClient = h.authenticated(owner.accessToken);
  const ids = [manager.cipherId, shared, owner.cipherId];
  const apply = (operation: "archive" | "unarchive", selection = ids) =>
    client.json(
      `/api/ciphers/${operation}`,
      { ids: selection },
      { method: "PUT" },
    );
  const archive = async (operation: "archive" | "unarchive") =>
    expectJson<{ data: Cipher[]; object: string; continuationToken: null }>(
      await apply(operation),
    );
  const revision = async () =>
    expectJson<number>(await client.request("/api/accounts/revision-date"));

  const archived = await archive("archive");
  expect(archived).toMatchObject({ object: "list", continuationToken: null });
  expect(archived.data.map(({ id }) => id).sort()).toEqual(
    [manager.cipherId, shared].sort(),
  );
  expect(archived.data.every(({ archivedDate }) => archivedDate !== null)).toBe(
    true,
  );
  expect(archived.data.find(({ id }) => id === shared)).toMatchObject({
    collectionIds: [allowed],
    edit: false,
    viewPassword: false,
  });
  const ownerView = await expectJson<Cipher>(
    await ownerClient.request(`/api/ciphers/${shared}`),
  );
  expect(ownerView.archivedDate).toBeNull();
  const afterArchive = await revision();
  expect((await apply("archive")).status).toBe(400);
  expect(await revision()).toBe(afterArchive);

  const unarchived = await archive("unarchive");
  expect(unarchived.data.map(({ id }) => id).sort()).toEqual(
    [manager.cipherId, shared].sort(),
  );
  expect(
    unarchived.data.every(({ archivedDate }) => archivedDate === null),
  ).toBe(true);
  expect(await revision()).toBeGreaterThan(afterArchive);
  const afterUnarchive = await revision();
  expect((await apply("unarchive")).status).toBe(400);
  expect((await apply("archive", [owner.cipherId])).status).toBe(400);
  expect(await revision()).toBe(afterUnarchive);
});

test("single-item archive and unarchive preserve the member's other view settings", async () => {
  const client = h.authenticated(manager.accessToken);
  const ownerClient = h.authenticated(owner.accessToken);
  const { id: folderId } = await expectJson<{ id: string }>(
    await client.json("/api/folders", { name: "personal-folder" }),
  );
  const path = `/api/ciphers/${shared}`;
  expect(
    (
      await client.json(
        `${path}/partial`,
        { favorite: true, folderId },
        { method: "PUT" },
      )
    ).status,
  ).toBe(200);

  for (const operation of ["archive", "unarchive"] as const) {
    const item = await expectJson<Cipher & { favorite: boolean }>(
      await client.request(`${path}/${operation}`, { method: "PUT" }),
    );
    expect(item).toMatchObject({
      object: "cipher",
      folderId,
      favorite: true,
      edit: false,
    });
    expect(item.archivedDate === null).toBe(operation === "unarchive");
    expect(
      (await client.request(`${path}/${operation}`, { method: "PUT" })).status,
    ).toBe(400);
    const ownerItem = await expectJson<Cipher>(await ownerClient.request(path));
    expect(ownerItem).toMatchObject({ archivedDate: null, folderId: null });
  }
  expect((await client.request(path, { method: "DELETE" })).status).toBe(403);
});

test("archive changes the view of recoverable trash without restoring it", async () => {
  const client = h.authenticated(owner.accessToken);
  const member = h.authenticated(manager.accessToken);
  const ids = [shared, owner.cipherId];
  expect(
    (await client.json("/api/ciphers/delete", { ids }, { method: "PUT" }))
      .status,
  ).toBe(200);
  const path = `/api/ciphers/${owner.cipherId}`;
  const archived = await expectJson<{
    data: (Cipher & { deletedDate: string | null })[];
  }>(await client.json("/api/ciphers/archive", { ids }, { method: "PUT" }));
  expect(archived.data.map(({ id }) => id).sort()).toEqual([...ids].sort());
  for (const cipher of archived.data) {
    expect(cipher.archivedDate).not.toBeNull();
    expect(cipher.deletedDate).not.toBeNull();
  }
  expect(
    await expectJson(await member.request(`/api/ciphers/${shared}`)),
  ).toMatchObject({
    archivedDate: null,
    deletedDate: expect.any(String),
  });

  expect(
    await expectJson(
      await client.request(`${path}/unarchive`, { method: "PUT" }),
    ),
  ).toMatchObject({
    object: "cipher",
    archivedDate: null,
    deletedDate: expect.any(String),
  });
  await run(
    "UPDATE ciphers SET purge_after = deleted_at WHERE id IN (?, ?)",
    ...ids,
  );
  expect(
    (await client.request(`${path}/archive`, { method: "PUT" })).status,
  ).toBe(404);
  expect(
    (await client.json("/api/ciphers/unarchive", { ids }, { method: "PUT" }))
      .status,
  ).toBe(400);
});

test("archive rechecks a revoked session even when the item is already archived", async () => {
  const client = h.authenticated(owner.accessToken);
  const archive = () =>
    client.request(`/api/ciphers/${owner.cipherId}/archive`, { method: "PUT" });
  expect((await archive()).status).toBe(200);
  const batch = D1Dialect.prototype.batch;
  let revoked = false;
  vi.spyOn(D1Dialect.prototype, "batch").mockImplementation(async function (
    this: D1Dialect,
    queries,
  ) {
    const first = queries[0];
    const statement = first && ("sql" in first ? first : first.compile());
    if (!revoked && statement && /^update "ciphers"/i.test(statement.sql)) {
      revoked = true;
      await run("DELETE FROM devices WHERE user_id = ?", owner.userId);
    }
    return batch.call(this, queries);
  });
  const response = await archive();
  expect(revoked).toBe(true);
  expect(response.status).toBe(401);
});

test("bulk lifecycle operations include writable shared items and return restored revisions", async () => {
  const client = h.authenticated(manager.accessToken);
  const ownerClient = h.authenticated(owner.accessToken);
  const readOnly = crypto.randomUUID();
  await run(
    "INSERT INTO collection_members (collection_id,org_member_id,org_id,read_only,hide_passwords) VALUES (?,?,?,1,1)",
    hidden,
    managerMember,
    org,
  );
  await run(
    "INSERT INTO ciphers (id,org_id,type,name,data,created_at,updated_at) VALUES (?,?,1,'encrypted-read-only','{}',1,1)",
    readOnly,
    org,
  );
  await run(
    "INSERT INTO cipher_collections (cipher_id,collection_id,org_id) VALUES (?,?,?)",
    readOnly,
    hidden,
    org,
  );
  const ids = [manager.cipherId, shared, owner.cipherId, readOnly];
  const read = async (actor: typeof client, id: string) =>
    expectJson<{
      id: string;
      deletedDate: string | null;
      revisionDate: string;
    }>(await actor.request(`/api/ciphers/${id}`));
  const trash = () =>
    client.json("/api/ciphers/delete", { ids }, { method: "PUT" });
  const ownerRevision = async () =>
    expectJson<number>(
      await ownerClient.request("/api/accounts/revision-date"),
    );
  const push = vi
    .spyOn(pushRelay, "publishUserVaultPushes")
    .mockResolvedValue(undefined);
  const before = await ownerRevision();

  expect((await trash()).status).toBe(200);
  expect((await read(client, manager.cipherId)).deletedDate).not.toBeNull();
  expect((await read(ownerClient, shared)).deletedDate).toBeNull();
  expect(await ownerRevision()).toBe(before);

  await run(
    "UPDATE collection_members SET read_only=0 WHERE org_member_id=? AND collection_id=?",
    managerMember,
    allowed,
  );
  expect((await trash()).status).toBe(200);
  expect((await read(ownerClient, shared)).deletedDate).not.toBeNull();
  expect(await ownerRevision()).toBeGreaterThan(before);
  expect(push).toHaveBeenCalledWith(
    expect.anything(),
    expect.arrayContaining([
      expect.objectContaining({ userId: owner.userId }),
      expect.objectContaining({ userId: manager.userId }),
    ]),
  );
  const trashedRevision = (await read(ownerClient, shared)).revisionDate;
  const personal = await expectJson<Cipher>(
    await client.request(`/api/ciphers/${manager.cipherId}/restore`, {
      method: "PUT",
    }),
  );
  const restore = async (selection = ids) =>
    expectJson<{
      object: string;
      continuationToken: null;
      data: {
        id: string;
        object: string;
        revisionDate: string;
        deletedDate: string | null;
      }[];
    }>(
      await client.json(
        "/api/ciphers/restore",
        { ids: selection },
        { method: "PUT" },
      ),
    );
  const restored = await restore();
  expect(restored).toMatchObject({ object: "list", continuationToken: null });
  expect(restored.data.map(({ id }) => id).sort()).toEqual(
    [manager.cipherId, shared].sort(),
  );
  const sharedRestored = await read(ownerClient, shared);
  expect(sharedRestored.deletedDate).toBeNull();
  expect(sharedRestored.revisionDate).not.toBe(trashedRevision);
  expect(restored.data.find(({ id }) => id === shared)).toMatchObject({
    object: "cipherMini",
    deletedDate: null,
    revisionDate: sharedRestored.revisionDate,
  });
  expect(restored.data.find(({ id }) => id === manager.cipherId)).toMatchObject(
    {
      deletedDate: null,
      revisionDate: personal.revisionDate,
    },
  );
  const restoredRevision = await ownerRevision();
  const actorRevision = async () =>
    expectJson<number>(await client.request("/api/accounts/revision-date"));
  const restoredActorRevision = await actorRevision();
  push.mockClear();
  expect((await restore()).data).toEqual(restored.data);
  expect(await restore([])).toEqual({
    data: [],
    object: "list",
    continuationToken: null,
  });
  expect(await ownerRevision()).toBe(restoredRevision);
  expect(await actorRevision()).toBe(restoredActorRevision);
  expect(push).not.toHaveBeenCalled();

  expect(
    (await client.json("/api/ciphers", { ids }, { method: "DELETE" })).status,
  ).toBe(200);
  expect((await ownerClient.request(`/api/ciphers/${shared}`)).status).toBe(
    404,
  );
  expect((await read(ownerClient, owner.cipherId)).deletedDate).toBeNull();
  expect((await read(client, readOnly)).deletedDate).toBeNull();
  expect((await restore()).data).toEqual([]);
  const retained = await h.database
    .prepare("SELECT deleted_at, purge_after FROM ciphers WHERE id=?")
    .bind(shared)
    .first<{ deleted_at: number; purge_after: number }>();
  expect(retained?.deleted_at).toBeGreaterThan(0);
  expect(retained?.purge_after).toBe(retained?.deleted_at);
});

test("retrying a single restore returns the current item without changing its revision", async () => {
  const client = h.authenticated(owner.accessToken);
  const readRevision = async () =>
    expectJson<number>(await client.request("/api/accounts/revision-date"));
  const paths = [
    { id: owner.cipherId, suffix: "", object: "cipherDetails" },
    { id: shared, suffix: "-admin", object: "cipherMini" },
  ];
  for (const { id, suffix, object } of paths) {
    const path = `/api/ciphers/${id}`;
    const put = (action: string) =>
      client.request(`${path}/${action}${suffix}`, { method: "PUT" });
    expect((await put("delete")).status).toBe(200);
    const first = await expectJson<Cipher>(await put("restore"));
    const revision = await readRevision();
    const retried = await expectJson<Cipher>(await put("restore"));
    expect(retried).toMatchObject({
      id,
      object,
      deletedDate: null,
      revisionDate: first.revisionDate,
    });
    expect(await readRevision()).toBe(revision);
  }
});

test.each([
  ["single personal", "trash"],
  ["single personal", "restore"],
  ["single personal", "delete"],
  ["mixed bulk", "trash"],
  ["mixed bulk", "restore"],
  ["mixed bulk", "delete"],
  ["admin bulk", "trash"],
  ["admin bulk", "restore"],
  ["admin bulk", "delete"],
] as const)(
  "rechecks the requesting device before %s %s",
  async (scope, operation) => {
    const client = h.authenticated(owner.accessToken);
    const individual = scope === "single personal";
    const admin = scope === "admin bulk";
    const ids = individual
      ? [owner.cipherId]
      : admin
        ? [shared]
        : [owner.cipherId, shared];
    const path = individual ? `/api/ciphers/${owner.cipherId}` : "/api/ciphers";
    const suffix = admin ? "-admin" : "";
    const body = admin ? { ids, organizationId: org } : { ids };
    const change = (subpath: string, method: string) =>
      individual
        ? client.request(`${path}${subpath}`, { method })
        : client.json(`${path}${subpath}`, body, { method });
    if (operation === "restore")
      expect((await change(`/delete${suffix}`, "PUT")).status).toBe(200);
    const snapshot = () =>
      h.database
        .prepare(`SELECT ciphers.id, deleted_at, purge_after, updated_at, mutation_token,
        (SELECT revision_date FROM user_revisions WHERE user_id = ?) AS owner_revision,
        (SELECT revision_date FROM user_revisions WHERE user_id = ?) AS member_revision
        FROM ciphers WHERE id IN (?, ?) ORDER BY id`)
        .bind(owner.userId, manager.userId, owner.cipherId, shared)
        .all();
    const before = (await snapshot()).results;
    const emitPush = vi.spyOn(pushRelay, "publishUserVaultPushes");
    const batch = D1Dialect.prototype.batch;
    let revoked = false;
    vi.spyOn(D1Dialect.prototype, "batch").mockImplementation(async function (
      this: D1Dialect,
      queries,
    ) {
      const first = queries[0];
      const statement = first && ("sql" in first ? first : first.compile());
      if (!revoked && statement && /^update "ciphers"/i.test(statement.sql)) {
        revoked = true;
        await run("DELETE FROM devices WHERE user_id = ?", owner.userId);
      }
      return batch.call(this, queries);
    });

    const response =
      operation === "delete"
        ? await change(admin ? "/admin" : "", "DELETE")
        : await change(
            `/${operation === "trash" ? "delete" : "restore"}${suffix}`,
            "PUT",
          );
    expect(revoked).toBe(true);
    expect(response.status, await response.text()).toBe(401);
    expect((await snapshot()).results).toEqual(before);
    expect(emitPush).not.toHaveBeenCalled();
  },
);

test("separates organization collection administration from personal vault access", async () => {
  const actor = h.authenticated(manager.accessToken);
  const catalog = `/api/organizations/${org}/collections`;
  const list = async (path: string) =>
    (
      await expectJson<{ data: { id: string; manage?: boolean }[] }>(
        await actor.request(path),
      )
    ).data;
  const sync = async () =>
    expectJson<{
      profile: {
        organizations: { allowAdminAccessToAllCollectionItems: boolean }[];
      };
      collections: { id: string; manage: boolean }[];
    }>(await actor.request("/api/sync"));

  // A stored per-collection Manage bit is not an effective grant in Edgewarden.
  await run(
    "UPDATE collection_members SET manage = 1 WHERE org_member_id = ?",
    managerMember,
  );
  expect((await list(catalog)).map(({ id }) => id)).toEqual([allowed]);
  expect((await sync()).collections).toMatchObject([
    { id: allowed, manage: false },
  ]);
  const hiddenCipher = crypto.randomUUID();
  await run(
    "INSERT INTO ciphers (id,org_id,type,name,data,created_at,updated_at) VALUES (?,?,1,'hidden-item','{}',1,1)",
    hiddenCipher,
    org,
  );
  await run(
    "INSERT INTO cipher_collections (cipher_id,collection_id,org_id) VALUES (?,?,?)",
    hiddenCipher,
    hidden,
    org,
  );
  await run(
    "UPDATE org_members SET role = 'admin' WHERE id = ?",
    managerMember,
  );

  const adminCatalog = await list(catalog);
  expect(adminCatalog).toHaveLength(2);
  expect(adminCatalog.find(({ id }) => id === hidden)).toMatchObject({
    object: "collection",
  });
  expect(adminCatalog.find(({ id }) => id === hidden)).not.toHaveProperty(
    "manage",
  );
  expect(await list("/api/collections")).toMatchObject([
    { id: allowed, readOnly: true, hidePasswords: true, manage: false },
  ]);
  const restrictedSync = await sync();
  expect(
    restrictedSync.profile.organizations[0]
      .allowAdminAccessToAllCollectionItems,
  ).toBe(false);
  expect(restrictedSync.collections).toMatchObject([
    { id: allowed, manage: false },
  ]);
  expect((await actor.request(`/api/ciphers/${hiddenCipher}`)).status).toBe(
    404,
  );
  expect(
    await expectJson(await actor.request(`${catalog}/${hidden}/details`)),
  ).toMatchObject({ id: hidden, manage: true });

  await run(
    "UPDATE org_members SET role = 'manager', access_all = 1 WHERE id = ?",
    managerMember,
  );
  const writableCollections = [allowed, hidden].map((id) =>
    expect.objectContaining({
      id,
      readOnly: false,
      hidePasswords: false,
      manage: true,
    }),
  );
  expect(await list(catalog)).toEqual(
    expect.arrayContaining(writableCollections),
  );
  expect(await list("/api/collections")).toEqual(
    expect.arrayContaining(writableCollections),
  );
  expect((await sync()).collections).toEqual(
    expect.arrayContaining(writableCollections),
  );
});

test("collection lists and attachment access follow organization deletion", async () => {
  const ownerClient = h.authenticated(owner.accessToken);
  const memberClient = h.authenticated(manager.accessToken);
  await run(
    `INSERT INTO collection_members (collection_id, org_member_id, org_id, read_only, hide_passwords)
     SELECT ?, id, org_id, 1, 1 FROM org_members WHERE org_id=? AND user_id=?`,
    allowed,
    org,
    owner.userId,
  );
  type Collection = { id: string; readOnly: boolean; hidePasswords: boolean };
  const listCollections = async (actor: typeof ownerClient) =>
    (await expectJson<{ data: Collection[] }>(
      await actor.request("/api/collections"),
    )).data;
  expect(
    (await listCollections(ownerClient)).find(({ id }) => id === allowed),
  ).toMatchObject({ readOnly: false, hidePasswords: false });
  expect(await listCollections(memberClient)).toMatchObject([
    { id: allowed, readOnly: true, hidePasswords: true },
  ]);

  const attachmentId = crypto.randomUUID();
  const objectKey = `attachments/${shared}/${attachmentId}.test`;
  h.r2Values.set(objectKey, new Uint8Array([1, 2, 3]));
  await run(
    "INSERT INTO attachments (id,cipher_id,file_name,size,size_name,storage_key,created_at) VALUES (?,?,?,3,'3 B',?,1)",
    attachmentId,
    shared,
    "encrypted-file-name",
    objectKey,
  );
  const path = `/api/ciphers/${shared}/attachment/${attachmentId}`;
  const { url } = await expectJson<{ url: string }>(
    await memberClient.request(path),
  );
  expect((await h.request(url)).status).toBe(200);
  const deleted = await ownerClient.json(
    `/api/organizations/${org}`,
    { masterPasswordHash: "sharing-password-hash" },
    { method: "DELETE" },
  );
  expect(deleted.status).toBe(204);

  for (const [actor, account] of [
    [ownerClient, owner],
    [memberClient, manager],
  ] as const) {
    expect(await listCollections(actor)).toEqual([]);
    const sync = await expectJson<{
      profile: { organizations: { id: string }[] };
      collections: Collection[];
      ciphers: { id: string }[];
    }>(await actor.request("/api/sync"));
    expect(sync.profile.organizations).toEqual([]);
    expect(sync.collections).toEqual([]);
    expect(sync.ciphers.map(({ id }) => id)).toEqual([account.cipherId]);
    expect((await actor.request(`/api/ciphers/${shared}/details`)).status).toBe(
      404,
    );
    expect((await actor.request(path)).status).toBe(404);
  }
  expect((await h.request(url)).status).toBe(404);
  expect(h.r2Values.has(objectKey)).toBe(true);
});

test("an owner can delete an organization using the official email verification request", async () => {
  const client = h.authenticated(owner.accessToken);
  const memberClient = h.authenticated(manager.accessToken);
  const bindings = h.bindings as CloudflareBindings & {
    EMAIL_FROM?: string;
    EMAIL_PROVIDER?: string;
  };
  const { EMAIL, EMAIL_FROM, EMAIL_PROVIDER } = bindings;
  let code: string | undefined;
  Object.assign(bindings, {
    EMAIL_FROM: "vault@example.com",
    EMAIL_PROVIDER: "cloudflare",
    EMAIL: {
      async send(message: EmailMessageBuilder) {
        if (message.to === email(owner))
          code = message.text?.match(/\b\d{6}\b/)?.[0];
        return { messageId: "organization-delete-otp" };
      },
    },
  });
  try {
    expect(
      (await client.request("/api/accounts/request-otp", { method: "POST" }))
        .status,
    ).toBe(200);
    expect(code).toMatch(/^\d{6}$/);
    const path = `/api/organizations/${org}`;
    expect(
      (await memberClient.json(path, { OTP: code }, { method: "DELETE" })).status,
    ).toBe(403);
    expect(
      (await client.json(path, { OTP: code }, { method: "DELETE" })).status,
    ).toBe(204);
    expect((await memberClient.request(`/api/ciphers/${shared}`)).status).toBe(
      404,
    );
    expect(
      (await client.json("/api/accounts/verify-otp", { OTP: code })).status,
    ).toBe(400);
  } finally {
    Object.assign(bindings, { EMAIL, EMAIL_FROM, EMAIL_PROVIDER });
  }
});

test("an organization rename is returned to the owner and advances member sync", async () => {
  const client = h.authenticated(owner.accessToken);
  const member = h.authenticated(manager.accessToken);
  const revision = () =>
    member.request("/api/accounts/revision-date").then(expectJson<number>);
  const previousRevision = await revision();
  const name = "Renamed by the owner";
  const updated = await expectJson(
    await client.json(`/api/organizations/${org}`, { name }, { method: "PUT" }),
  );
  expect(updated).toMatchObject({ id: org, name });
  expect(await revision()).toBeGreaterThan(previousRevision);
  const sync = await expectJson<{
    profile: { organizations: { id: string; name: string }[] };
  }>(await member.request("/api/sync"));
  expect(sync.profile.organizations).toContainEqual(
    expect.objectContaining({ id: org, name }),
  );
});

test.each(["create", "rename"] as const)(
  "organization %s stops when the requesting device is revoked before commit",
  async (operation) => {
    const client = h.authenticated(owner.accessToken);
    const member = h.authenticated(manager.accessToken);
    const revision = (account: typeof client) =>
      account.request("/api/accounts/revision-date").then(expectJson<number>);
    const previousRevision = await revision(member);
    const executeBatch = D1Dialect.prototype.batch;
    const revoke = vi
      .spyOn(D1Dialect.prototype, "batch")
      .mockImplementationOnce(async function (this: D1Dialect, queries) {
        await run("DELETE FROM devices WHERE user_id=?", owner.userId);
        return executeBatch.call(this, queries);
      });
    const path = "/api/organizations";
    const response =
      operation === "create"
        ? await client.json(path, {
            name: "Revoked device organization",
            collectionName: "encrypted-fixture-name",
            key: "encrypted-fixture-key",
          })
        : await client.json(
            `${path}/${org}`,
            { name: "Revoked device rename" },
            { method: "PUT" },
          );
    expect(revoke).toHaveBeenCalledTimes(1);
    expect(response.status, await response.text()).toBe(409);
    expect(await expectJson(await member.request(`${path}/${org}`))).toMatchObject({
      name: "test-org",
    });
    expect(await revision(member)).toBe(previousRevision);
    const created = await h.database
      .prepare("SELECT id FROM organizations WHERE name=?")
      .bind("Revoked device organization")
      .first();
    expect(created).toBeNull();
  },
);

test.each(["device session", "ownership"] as const)(
  "organization deletion stops when %s changes before commit",
  async (change) => {
    const ownerClient = h.authenticated(owner.accessToken);
    const memberClient = h.authenticated(manager.accessToken);
    const executeBatch = D1Dialect.prototype.batch;
    let changed = false;
    vi.spyOn(D1Dialect.prototype, "batch").mockImplementation(async function (
      this: D1Dialect,
      queries,
    ) {
      const first = queries[0];
      const statement = first && ("sql" in first ? first : first.compile());
      if (!changed && statement && /^update "organizations"/i.test(statement.sql)) {
        changed = true;
        if (change === "device session") {
          await run(
            "UPDATE devices SET session_stamp = ? WHERE user_id = ? AND device_identifier = ?",
            crypto.randomUUID(),
            owner.userId,
            `backup-${owner.userId}`,
          );
        } else {
          await run(
            "UPDATE org_members SET role = CASE WHEN user_id = ? THEN 'member' ELSE 'owner' END WHERE org_id = ? AND user_id IN (?,?)",
            owner.userId,
            org,
            owner.userId,
            manager.userId,
          );
        }
      }
      return executeBatch.call(this, queries);
    });
    const deleted = await ownerClient.json(
      `/api/organizations/${org}`,
      { masterPasswordHash: "sharing-password-hash" },
      { method: "DELETE" },
    );
    expect(changed).toBe(true);
    expect(deleted.status).toBe(change === "device session" ? 401 : 409);
    expect((await memberClient.request(`/api/ciphers/${shared}`)).status).toBe(
      200,
    );
  },
);

test("the official member list includes collection grants only when requested", async () => {
  const client = h.authenticated(owner.accessToken);
  const path = `/api/organizations/${org}/users`;
  const read = async (query: string) => {
    const { data } = await expectJson<{
      data: { id: string; collections: { id: string }[] }[];
    }>(await client.request(path + query));
    return data.find((member) => member.id === managerMember)?.collections;
  };
  expect(await read("")).toEqual([]);
  expect(await read("?includeCollections=false")).toEqual([]);
  expect(await read("?includeCollections=true")).toMatchObject([
    { id: allowed },
  ]);
  const detail = await expectJson<{ collections: { id: string }[] }>(
    await client.request(`${path}/${managerMember}`),
  );
  expect(detail.collections).toMatchObject([{ id: allowed }]);
});

test.each(["create", "update", "grant", "delete", "bulk delete"] as const)(
  "collection %s rechecks the requesting device before committing",
  async (operation) => {
    const path = `/api/organizations/${org}/collections`;
    const client = h.authenticated(owner.accessToken);
    const grant = { id: managerMember, readOnly: false, hidePasswords: false };
    const writes = {
      create: () =>
        client.json(path, { name: "new-collection", users: [grant] }),
      update: () =>
        client.json(
          `${path}/${allowed}`,
          { name: "new-name", users: [grant] },
          { method: "PUT" },
        ),
      grant: () =>
        client.json(`${path}/bulk-access`, {
          collectionIds: [allowed, hidden],
          users: [grant],
        }),
      delete: () => client.request(`${path}/${hidden}`, { method: "DELETE" }),
      "bulk delete": () =>
        client.json(path, { ids: [hidden] }, { method: "DELETE" }),
    };
    const snapshot = () =>
      h.database
        .batch([
          h.database
            .prepare("SELECT * FROM collections WHERE org_id=? ORDER BY id")
            .bind(org),
          h.database
            .prepare(
              "SELECT * FROM collection_members WHERE org_id=? ORDER BY collection_id, org_member_id",
            )
            .bind(org),
          h.database
            .prepare(
              "SELECT * FROM user_revisions WHERE user_id IN (?,?) ORDER BY user_id",
            )
            .bind(owner.userId, manager.userId),
        ])
        .then((results) => results.map(({ results }) => results));
    const before = await snapshot();
    const executeBatch = D1Dialect.prototype.batch;
    const revoke = vi
      .spyOn(D1Dialect.prototype, "batch")
      .mockImplementationOnce(async function (this: D1Dialect, queries) {
        await run("DELETE FROM devices WHERE user_id=?", owner.userId);
        return executeBatch.call(this, queries);
      });
    const response = await writes[operation]();
    expect(revoke).toHaveBeenCalled();
    expect(response.status, await response.text()).toBe(409);
    expect(await snapshot()).toEqual(before);
  },
);

test("an explicit collection save detects a grant changed by the member editor", async () => {
  const client = h.authenticated(owner.accessToken);
  const executeBatch = D1Dialect.prototype.batch;
  const updateGrant = vi
    .spyOn(D1Dialect.prototype, "batch")
    .mockImplementationOnce(async function (this: D1Dialect, queries) {
      await run(
        "UPDATE collection_members SET read_only=0 WHERE collection_id=? AND org_member_id=?",
        allowed,
        managerMember,
      );
      return executeBatch.call(this, queries);
    });
  const path = `/api/organizations/${org}/collections/${allowed}`;
  const update = await client.json(
    path,
    {
      name: "collection-with-stale-grants",
      users: [
        {
          id: managerMember,
          readOnly: true,
          hidePasswords: true,
          manage: false,
        },
      ],
    },
    { method: "PUT" },
  );
  expect(updateGrant).toHaveBeenCalled();
  expect(update.status, await update.text()).toBe(409);
  expect(
    await expectJson<{ name: string }>(await client.request(path)),
  ).toMatchObject({
    name: "encrypted-name",
  });
  expect(await expectJson(await client.request(`${path}/users`))).toMatchObject(
    [{ id: managerMember, readOnly: false }],
  );
});

test("collection details read names and grants with current device authorization", async () => {
  const client = h.authenticated(owner.accessToken);
  const executeBatch = D1Dialect.prototype.batch;
  const duringRead = vi
    .spyOn(D1Dialect.prototype, "batch")
    .mockImplementationOnce(async function (this: D1Dialect, queries) {
      await h.database.batch([
        h.database
          .prepare("UPDATE collections SET name=? WHERE id=?")
          .bind("renamed-collection", allowed),
        h.database
          .prepare(
            "UPDATE collection_members SET read_only=0 WHERE collection_id=?",
          )
          .bind(allowed),
      ]);
      return executeBatch.call(this, queries);
    });
  const path = `/api/organizations/${org}/collections/${allowed}`;
  const details = await expectJson(await client.request(`${path}/details`));
  expect(duringRead).toHaveBeenCalled();
  expect(details).toMatchObject({
    name: "renamed-collection",
    users: [{ id: managerMember, readOnly: false }],
  });

  duringRead.mockImplementationOnce(async function (this: D1Dialect, queries) {
    await run("DELETE FROM devices WHERE user_id=?", owner.userId);
    return executeBatch.call(this, queries);
  });
  const denied = await client.request(`${path}/users`);
  expect(denied.status).toBe(404);
  expect(await denied.text()).not.toContain(managerMember);
});

test("reads member and collection grants from the same D1 snapshot", async () => {
  const client = h.authenticated(owner.accessToken);
  const executeBatch = D1Dialect.prototype.batch;
  const duringRead = vi
    .spyOn(D1Dialect.prototype, "batch")
    .mockImplementationOnce(async function (this: D1Dialect, queries) {
      await h.database.batch([
        h.database
          .prepare("UPDATE org_members SET role='member' WHERE id=?")
          .bind(managerMember),
        h.database
          .prepare(
            "UPDATE collection_members SET collection_id=? WHERE org_member_id=?",
          )
          .bind(hidden, managerMember),
      ]);
      return executeBatch.call(this, queries);
    });
  const edited = await expectJson<{
    type: number;
    collections: { id: string }[];
  }>(await client.request(`/api/organizations/${org}/users/${managerMember}`));
  expect(duringRead).toHaveBeenCalledTimes(1);
  const statements = duringRead.mock.calls[0]?.[0].map((query) =>
    "sql" in query ? query.sql : query.compile().sql,
  );
  expect(statements).toEqual(
    expect.arrayContaining([
      expect.stringContaining('from "org_members"'),
      expect.stringContaining('from "collection_members"'),
    ]),
  );
  expect(edited).toMatchObject({ type: 2, collections: [{ id: hidden }] });
});

test("rechecks authorization when reading organization member details", async () => {
  const client = h.authenticated(owner.accessToken);
  const executeBatch = D1Dialect.prototype.batch;
  const revoke = vi
    .spyOn(D1Dialect.prototype, "batch")
    .mockImplementationOnce(async function (this: D1Dialect, queries) {
      await run("DELETE FROM devices WHERE user_id=?", owner.userId);
      return executeBatch.call(this, queries);
    });
  const response = await client.request(
    `/api/organizations/${org}/users/${managerMember}`,
  );
  expect(revoke).toHaveBeenCalled();
  expect(response.status).toBe(404);
  expect(await response.text()).not.toContain(managerMember);
});

test("native member details report account security status without revealing credentials", async () => {
  const admin = h.authenticated(owner.accessToken);
  const listPath = `/api/organizations/${org}/users`;
  expect(
    (await h.authenticated(manager.accessToken).request(listPath)).status,
  ).toBe(403);
  const readMember = async () => {
    const { data } = await expectJson<{ data: Record<string, unknown>[] }>(
      await admin.request(listPath),
    );
    return data.find((member) => member.id === managerMember);
  };
  const credential = crypto.randomUUID();
  await run(
    "INSERT INTO webauthn_credentials (id,user_id,name,public_key,credential_id,created_at,updated_at,purpose,supports_prf) VALUES (?,?,'Login passkey','test-key',?,1,1,'login',1)",
    credential,
    manager.userId,
    crypto.randomUUID(),
  );
  await run(
    "UPDATE users SET avatar_color=? WHERE id=?",
    "#a08fef",
    manager.userId,
  );
  expect(await readMember()).toMatchObject({
    hasMasterPassword: true,
    twoFactorEnabled: false,
    avatarColor: "#a08fef",
  });

  const emptyYubikey = JSON.stringify({ keys: [], nfc: false });
  const totpSecret = await encryptCredential(
    "JBSWY3DPEHPK3PXP",
    h.bindings.DATA_ENCRYPTION_SECRET,
    "totp-secret",
  );
  for (const [totp, emailAddress, yubikey] of [
    [totpSecret, null, emptyYubikey],
    [null, "second-factor@example.com", emptyYubikey],
    [null, null, JSON.stringify({ keys: ["cccccccccccc"], nfc: false })],
  ]) {
    await run(
      "UPDATE users SET totp_secret=?, two_factor_email=?, yubikey_config=? WHERE id=?",
      totp,
      emailAddress,
      yubikey,
      manager.userId,
    );
    expect(await readMember()).toMatchObject({ twoFactorEnabled: true });
  }

  await run(
    "UPDATE users SET yubikey_config=? WHERE id=?",
    emptyYubikey,
    manager.userId,
  );
  await run(
    "UPDATE webauthn_credentials SET purpose='twoFactor', supports_prf=0, provider_key_id=0 WHERE id=?",
    credential,
  );
  const member = await readMember();
  expect(member).toMatchObject({ twoFactorEnabled: true });
  for (const field of [
    "masterPasswordHash",
    "totpSecret",
    "twoFactorEmail",
    "yubikeyConfig",
  ])
    expect(member).not.toHaveProperty(field);
  expect(
    await expectJson(await admin.request(`${listPath}/${managerMember}`)),
  ).toMatchObject({ hasMasterPassword: true });

  const invitedId = crypto.randomUUID();
  await run(
    "INSERT INTO org_members (id,org_id,email,role,status,created_at,updated_at) VALUES (?,?,'invite@example.com','member','invited',1,1)",
    invitedId,
    org,
  );
  expect(
    await expectJson(await admin.request(`${listPath}/${invitedId}`)),
  ).toMatchObject({ hasMasterPassword: false });
});

test.each(["accept", "confirm"] as const)(
  "invitation %s leaves the membership pending when the device session ends before commit",
  async (operation) => {
    const accepting = operation === "accept";
    const account = accepting ? target : owner;
    const status = accepting ? "invited" : "accepted";
    const memberId = crypto.randomUUID();
    const token = Buffer.from(crypto.getRandomValues(new Uint8Array(32))).toString(
      "hex",
    );
    await run(
      "INSERT INTO org_members (id,org_id,user_id,email,role,status,created_at,updated_at) VALUES (?,?,?,?,'member',?,1,1)",
      memberId,
      org,
      accepting ? null : target.userId,
      email(target),
      status,
    );
    if (accepting) {
      const timestamp = Math.floor(Date.now() / 1000);
      await run(
        "INSERT INTO organization_invitations (member_id,code,created_at,expires_at) VALUES (?,?,?,?)",
        memberId,
        await hashCredential(token),
        timestamp,
        timestamp + 300,
      );
    }
    const executeBatch = D1Dialect.prototype.batch;
    let revoked = false;
    vi.spyOn(D1Dialect.prototype, "batch").mockImplementation(async function (
      this: D1Dialect,
      queries,
    ) {
      const first = queries[0];
      const statement = first && ("sql" in first ? first : first.compile());
      if (
        !revoked &&
        statement &&
        /^update "org_members"/i.test(statement.sql)
      ) {
        revoked = true;
        await run(
          "UPDATE devices SET session_stamp = ? WHERE user_id = ? AND device_identifier = ?",
          crypto.randomUUID(),
          account.userId,
          `backup-${account.userId}`,
        );
      }
      return executeBatch.call(this, queries);
    });
    const path = `/api/organizations/${org}/users/${memberId}/${operation}`;
    const body = accepting ? { token } : { key: "encrypted-organization-key" };
    const response = await h.authenticated(account.accessToken).json(path, body);
    expect(revoked).toBe(true);
    expect(response.status).toBe(accepting ? 404 : 409);
    const pending = await h.database
      .prepare("SELECT status, user_id, key FROM org_members WHERE id = ?")
      .bind(memberId)
      .first();
    expect(pending).toEqual({
      status,
      user_id: accepting ? null : target.userId,
      key: null,
    });
    if (accepting) {
      expect(
        await h.database
          .prepare(
            "SELECT member_id FROM organization_invitations WHERE member_id = ?",
          )
          .bind(memberId)
          .first<string>("member_id"),
      ).toBe(memberId);
    }
    const loggedIn = await expectJson<{ access_token: string }>(
      await h.request("/identity/connect/token", {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          grant_type: "password",
          username: email(account),
          password: "sharing-password-hash",
          deviceIdentifier: `backup-${account.userId}`,
          deviceName: "Backup Restore Test",
          deviceType: "0",
        }),
      }),
    );
    expect(
      (await h.authenticated(loggedIn.access_token).json(path, body)).status,
    ).toBe(200);
    expect(
      await h.database
        .prepare("SELECT status FROM org_members WHERE id = ?")
        .bind(memberId)
        .first<string>("status"),
    ).toBe(accepting ? "accepted" : "confirmed");
  },
);

test("mobile push registration reconciles organization membership changes during relay delivery", async () => {
  const actor = h.authenticated(owner.accessToken);
  await run(
    "UPDATE org_members SET role='owner', access_all=1 WHERE id=?",
    managerMember,
  );
  const deletedOrg = crypto.randomUUID();
  await run(
    "INSERT INTO organizations (id,name,created_at,updated_at,deletion_requested_at) VALUES (?,'deleted-organization',1,2,2)",
    deletedOrg,
  );
  await run(
    "INSERT INTO org_members (id,org_id,user_id,email,key,role,status,access_all,created_at,updated_at) VALUES (?,?,?,?,'test-key','owner','confirmed',1,1,1)",
    crypto.randomUUID(),
    deletedOrg,
    owner.userId,
    email(owner),
  );
  const bindings = h.bindings as CloudflareBindings & {
    PUSH_INSTALLATION_ID?: string;
    PUSH_INSTALLATION_KEY?: string;
  };
  const { PUSH_INSTALLATION_ID, PUSH_INSTALLATION_KEY } = bindings;
  Object.assign(bindings, {
    PUSH_INSTALLATION_ID: "test-push-installation",
    PUSH_INSTALLATION_KEY: "test-push-key",
  });
  vi.stubGlobal("caches", { default: null });
  const started = Promise.withResolvers<void>();
  const resume = Promise.withResolvers<void>();
  const registrations: { deviceId: string; organizationIds: string[] }[] = [];
  vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
    switch (String(input)) {
      case "https://identity.bitwarden.com/connect/token":
        return Response.json({ access_token: "relay-token", expires_in: 600 });
      case "https://push.bitwarden.com/push/register":
        registrations.push(JSON.parse(String(init?.body)));
        if (registrations.length === 1) {
          started.resolve();
          await resume.promise;
        }
        return new Response(null, { status: 200 });
      case "https://push.bitwarden.com/push/send":
      case "https://push.bitwarden.com/push/delete-organization":
        return new Response(null, { status: 200 });
      default:
        throw new Error(`Unexpected fetch in push registration test: ${input}`);
    }
  });
  const register = actor.json(
    `/api/devices/identifier/backup-${owner.userId}/token`,
    { pushToken: "fixture-mobile-token" },
    { method: "PUT" },
  );
  try {
    await Promise.race([
      started.promise,
      register.then((response) => {
        throw new Error(
          `Push registration returned ${response.status} before calling the relay`,
        );
      }),
    ]);
    expect(
      (await actor.request(`/api/organizations/${org}/leave`, { method: "POST" }))
        .status,
    ).toBe(200);
    resume.resolve();
    expect((await register).status).toBe(200);
    expect(registrations.map(({ organizationIds }) => organizationIds)).toEqual([
      [org],
      [],
    ]);
    expect(new Set(registrations.map(({ deviceId }) => deviceId)).size).toBe(1);
  } finally {
    resume.resolve();
    await register;
    Object.assign(bindings, { PUSH_INSTALLATION_ID, PUSH_INSTALLATION_KEY });
    vi.unstubAllGlobals();
  }
});

test("updates registered mobile device subscriptions when organization membership changes", async () => {
  const registrations = [owner, manager, target].map(() => crypto.randomUUID());
  for (const [index, account] of [owner, manager, target].entries()) {
    await run(
      "UPDATE devices SET push_uuid=?, push_token=? WHERE user_id=?",
      registrations[index],
      `fixture-push-token-${index}`,
      account.userId,
    );
  }
  const bindings = h.bindings as CloudflareBindings & {
    PUSH_INSTALLATION_ID?: string;
    PUSH_INSTALLATION_KEY?: string;
  };
  const { PUSH_INSTALLATION_ID, PUSH_INSTALLATION_KEY } = bindings;
  Object.assign(bindings, {
    PUSH_INSTALLATION_ID: "test-push-installation",
    PUSH_INSTALLATION_KEY: "test-push-key",
  });
  vi.stubGlobal("caches", { default: null });
  const updates: {
    path: string;
    method: string | undefined;
    organizationId: string;
    devices: { id: string }[];
  }[] = [];
  const restoreStarted = Promise.withResolvers<void>();
  const finishRestore = Promise.withResolvers<void>();
  vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
    const url = new URL(String(input));
    if (url.hostname === "identity.bitwarden.com") {
      return Response.json({ access_token: "relay-token", expires_in: 600 });
    }
    if (url.pathname === "/push/send") return new Response(null, { status: 200 });
    const update = {
      path: url.pathname,
      method: init?.method,
      ...JSON.parse(String(init?.body)),
    };
    updates.push(update);
    if (update.path === "/push/add-organization" && update.organizationId === org) {
      restoreStarted.resolve();
      await finishRestore.promise;
    }
    return new Response(null, { status: 200 });
  });
  const client = h.authenticated(owner.accessToken);
  const organizationPath = `/api/organizations/${org}`;
  const memberPath = `${organizationPath}/users/${managerMember}`;
  let restoring: Promise<Response> | undefined;
  try {
    expect(
      (await client.request(`${memberPath}/revoke`, { method: "PUT" })).status,
    ).toBe(204);
    restoring = client.json(`${memberPath}/restore/vnext`, {}, { method: "PUT" });
    await Promise.race([
      restoreStarted.promise,
      restoring.then((response) => {
        throw new Error(`Restore returned ${response.status} before updating the relay`);
      }),
    ]);
    expect((await client.request(memberPath, { method: "DELETE" })).status).toBe(
      204,
    );
    finishRestore.resolve();
    expect((await restoring).status).toBe(204);
    expect(
      (await client.json(
        organizationPath,
        { masterPasswordHash: "sharing-password-hash" },
        { method: "DELETE" },
      )).status,
    ).toBe(204);
    const created = await expectJson<{ id: string }>(
      await client.json("/api/organizations", {
        name: "New organization",
        key: "encrypted-organization-key",
        collectionName: "encrypted-collection-name",
      }),
      201,
    );
    const relayUpdate = (action: "add" | "delete", orgId: string, id: string) => ({
      path: `/push/${action}-organization`,
      method: "PUT",
      organizationId: orgId,
      devices: [{ id }],
    });
    expect(updates).toEqual([
      relayUpdate("delete", org, registrations[1]),
      relayUpdate("add", org, registrations[1]),
      relayUpdate("delete", org, registrations[1]),
      relayUpdate("delete", org, registrations[1]),
      relayUpdate("delete", org, registrations[0]),
      relayUpdate("add", created.id, registrations[0]),
    ]);
  } finally {
    finishRestore.resolve();
    await restoring;
    Object.assign(bindings, { PUSH_INSTALLATION_ID, PUSH_INSTALLATION_KEY });
    vi.unstubAllGlobals();
  }
});

test("a member can leave and immediately lose shared vault access", async () => {
  const client = h.authenticated(manager.accessToken);
  const nonMember = h.authenticated(target.accessToken);
  const path = `/api/organizations/${org}/leave`;
  const revisionPath = "/api/accounts/revision-date";
  const before = await expectJson<number>(await client.request(revisionPath));
  const push = vi
    .spyOn(pushRelay, "publishPushOrganizationKeys")
    .mockResolvedValue(true);

  expect((await client.request(`/api/ciphers/${shared}`)).status).toBe(200);
  expect((await nonMember.request(path, { method: "POST" })).status).toBe(404);
  expect((await client.request(path, { method: "POST" })).status).toBe(200);
  expect((await client.request(path, { method: "POST" })).status).toBe(404);
  expect((await client.request(`/api/ciphers/${shared}`)).status).toBe(404);
  expect((await client.request(`/api/ciphers/${manager.cipherId}`)).status).toBe(
    200,
  );
  expect(
    await expectJson<number>(await client.request(revisionPath)),
  ).toBeGreaterThan(before);
  expect(push).toHaveBeenCalledWith(expect.anything(), manager.userId);
  const grant = await h.database
    .prepare("SELECT org_member_id FROM collection_members WHERE org_member_id=?")
    .bind(managerMember)
    .first();
  expect(grant).toBeNull();
});

test("favorite updates preserve item revisions and stay scoped to the current member", async () => {
  const client = h.authenticated(manager.accessToken);
  const ownerClient = h.authenticated(owner.accessToken);
  type View = {
    favorite: boolean;
    folderId: string | null;
    revisionDate: string;
  };
  const read = async (actor: typeof client, id: string) =>
    expectJson<View>(await actor.request(`/api/ciphers/${id}`));
  const { id: folderId } = await expectJson<{ id: string }>(
    await client.json("/api/folders", { name: "personal-folder" }),
  );
  const { revisionDate: personalVersion } = await read(client, manager.cipherId);
  const { revisionDate: sharedVersion } = await read(client, shared);
  const revisionPath = "/api/accounts/revision-date";
  const memberBefore = await expectJson<number>(
    await client.request(revisionPath),
  );
  const ownerBefore = await expectJson<number>(
    await ownerClient.request(revisionPath),
  );

  for (const [id, revisionDate] of [
    [manager.cipherId, personalVersion],
    [shared, sharedVersion],
  ]) {
    const updated = await expectJson<View>(
      await client.json(
        `/api/ciphers/${id}/partial`,
        { folderId, favorite: true },
        { method: "PUT" },
      ),
    );
    expect(updated).toMatchObject({ favorite: true, folderId, revisionDate });
  }
  expect(await read(ownerClient, shared)).toMatchObject({
    favorite: false,
    folderId: null,
    revisionDate: sharedVersion,
  });
  expect(
    await expectJson<number>(await client.request(revisionPath)),
  ).toBeGreaterThan(memberBefore);
  expect(await expectJson<number>(await ownerClient.request(revisionPath))).toBe(
    ownerBefore,
  );
});

test.each(["collection grant", "destination folder"] as const)(
  "rejects a shared favorite update when its %s is removed before the write",
  async (removed) => {
    const client = h.authenticated(manager.accessToken);
    const { id: folderId } = await expectJson<{ id: string }>(
      await client.json("/api/folders", { name: "destination" }),
    );
    const revision = async () =>
      expectJson<number>(await client.request("/api/accounts/revision-date"));
    const before = await revision();
    const executeBatch = D1Dialect.prototype.batch;
    let changed = false;
    vi.spyOn(D1Dialect.prototype, "batch").mockImplementation(async function (
      this: D1Dialect,
      queries,
    ) {
      const first = queries[0];
      const statement = first && ("sql" in first ? first : first.compile());
      if (
        !changed &&
        statement?.sql.startsWith('insert into "cipher_user_settings"')
      ) {
        changed = true;
        if (removed === "collection grant")
          await run(
            "DELETE FROM collection_members WHERE org_member_id=?",
            managerMember,
          );
        else await run("DELETE FROM folders WHERE id=?", folderId);
      }
      return executeBatch.call(this, queries);
    });

    const response = await client.json(
      `/api/ciphers/${shared}/partial`,
      { favorite: true, folderId },
      { method: "PUT" },
    );
    expect(changed).toBe(true);
    expect(response.status, await response.text()).toBe(409);
    expect(await revision()).toBe(before);
    expect(
      await h.database
        .prepare(
          "SELECT favorite FROM cipher_user_settings WHERE cipher_id=? AND user_id=?",
        )
        .bind(shared, manager.userId)
        .first(),
    ).toBeNull();
  },
);

test.each(["single", "bulk"])(
  "an owner can remove a confirmed co-owner through the %s API",
  async (mode) => {
    await run(
      "UPDATE org_members SET role='owner', access_all=1 WHERE id=?",
      managerMember,
    );
    const adminId = crypto.randomUUID();
    await run(
      "INSERT INTO org_members (id,org_id,user_id,email,key,role,status,access_all,created_at,updated_at) VALUES (?,?,?,?,'test-key','admin','confirmed',1,1,1)",
      adminId,
      org,
      target.userId,
      email(target),
    );
    const path = `/api/organizations/${org}/users`;
    const remove = (client: ReturnType<typeof h.authenticated>) =>
      mode === "single"
        ? client.request(`${path}/${managerMember}`, { method: "DELETE" })
        : client.json(
            path,
            { ids: [managerMember, adminId] },
            { method: "DELETE" },
          );
    const admin = h.authenticated(target.accessToken);
    const blocked = await remove(admin);
    if (mode === "single") {
      expect(blocked.status).toBe(404);
    } else {
      expect(await expectJson(blocked)).toMatchObject({
        data: [
          { id: managerMember, error: "Member not found" },
          { id: adminId, error: "Member not found" },
        ],
      });
    }
    const coOwner = h.authenticated(manager.accessToken);
    const before = await expectJson<number>(
      await coOwner.request("/api/accounts/revision-date"),
    );
    const push = vi
      .spyOn(pushRelay, "publishPushOrganizationKeys")
      .mockResolvedValue(true);
    const removed = await remove(h.authenticated(owner.accessToken));
    if (mode === "single") {
      expect(removed.status).toBe(204);
    } else {
      expect(await expectJson(removed)).toMatchObject({
        data: [
          { id: managerMember, error: "" },
          { id: adminId, error: "" },
        ],
      });
    }
    expect((await coOwner.request(`/api/ciphers/${shared}`)).status).toBe(404);
    expect((await coOwner.request(`/api/ciphers/${manager.cipherId}`)).status).toBe(
      200,
    );
    expect(
      await expectJson<number>(
        await coOwner.request("/api/accounts/revision-date"),
      ),
    ).toBeGreaterThan(before);
    expect(push).toHaveBeenCalledWith(expect.anything(), manager.userId);
  },
);

test("concurrent co-owner removals leave one active owner", async () => {
  await run(
    "UPDATE org_members SET role='owner', access_all=1 WHERE id=?",
    managerMember,
  );
  const ownerMember = await h.database
    .prepare("SELECT id FROM org_members WHERE org_id=? AND user_id=?")
    .bind(org, owner.userId)
    .first<string>("id");
  expect(ownerMember).toBeTruthy();
  const executeBatch = D1Dialect.prototype.batch;
  const bothReady = Promise.withResolvers<void>();
  let ready = 0;
  vi.spyOn(D1Dialect.prototype, "batch").mockImplementation(async function (
    this: D1Dialect,
    queries,
  ) {
    const first = queries[0];
    const statement = first && ("sql" in first ? first : first.compile());
    if (statement && /^update "org_members"/i.test(statement.sql)) {
      ready += 1;
      if (ready === 2) bothReady.resolve();
      await bothReady.promise;
    }
    return executeBatch.call(this, queries);
  });
  const path = `/api/organizations/${org}/users`;
  const responses = await Promise.all([
    h.authenticated(owner.accessToken).request(`${path}/${managerMember}`, {
      method: "DELETE",
    }),
    h.authenticated(manager.accessToken).request(`${path}/${ownerMember}`, {
      method: "DELETE",
    }),
  ]);
  expect(ready).toBe(2);
  expect(responses.map(({ status }) => status).sort()).toEqual([204, 409]);
  const { results } = await h.database
    .prepare(
      "SELECT user_id FROM org_members WHERE org_id=? AND role='owner' AND status='confirmed'",
    )
    .bind(org)
    .all<{ user_id: string }>();
  expect(results).toEqual([
    { user_id: responses[0].ok ? owner.userId : manager.userId },
  ]);
});

test("concurrent departures leave at least one active owner", async () => {
  const ownerClient = h.authenticated(owner.accessToken);
  const otherClient = h.authenticated(manager.accessToken);
  const path = `/api/organizations/${org}/leave`;
  const leave = (client: typeof ownerClient) =>
    client.request(path, { method: "POST" });

  expect((await leave(ownerClient)).status).toBe(400);
  await run(
    "UPDATE org_members SET role='owner', access_all=1 WHERE id=?",
    managerMember,
  );
  const result = await Promise.all([leave(ownerClient), leave(otherClient)]);
  expect(result.map(({ status }) => status).sort()).toEqual([200, 400]);
  const { results: remaining } = await h.database
    .prepare(
      "SELECT user_id FROM org_members WHERE org_id=? AND role='owner' AND status='confirmed'",
    )
    .bind(org)
    .all<{ user_id: string }>();
  expect(remaining).toEqual([
    { user_id: result[0].ok ? manager.userId : owner.userId },
  ]);
});

test("lists organization ciphers with the official response shape and scoped grants", async () => {
  const hiddenCipher = crypto.randomUUID();
  const unassigned = crypto.randomUUID();
  const trashCipher = crypto.randomUUID();
  const attachment = crypto.randomUUID();
  for (const id of [hiddenCipher, unassigned, trashCipher]) {
    await run(
      "INSERT INTO ciphers (id,org_id,type,name,data,created_at,updated_at) VALUES (?,?,1,'encrypted-name','{}',1,1)",
      id,
      org,
    );
  }
  await run("UPDATE ciphers SET deleted_at = 2 WHERE id = ?", trashCipher);
  for (const id of [shared, hiddenCipher]) {
    await run(
      "INSERT INTO cipher_collections (cipher_id,collection_id,org_id) VALUES (?,?,?)",
      id,
      hidden,
      org,
    );
  }
  await run(
    "INSERT INTO attachments (id,cipher_id,file_name,size,size_name,created_at) VALUES (?,?,?,3,'3 B',1)",
    attachment,
    shared,
    "encrypted-file-name",
  );
  await run(
    "INSERT INTO cipher_user_settings (cipher_id,user_id,favorite,archived_at,updated_at) VALUES (?,?,1,3,3)",
    shared,
    manager.userId,
  );
  const list = (account: Account, assigned = false, organizationId = org) =>
    h
      .authenticated(account.accessToken)
      .request(
        `/api/ciphers/organization-details${assigned ? "/assigned" : ""}?organizationId=${organizationId}`,
      );
  type CipherList = {
    data: (Cipher & { object: string; deletedDate: string | null })[];
    object: string;
    continuationToken: null;
  };

  const response = await list(owner);
  expect(response.headers.get("cache-control")).toBe("private, no-store");
  const all = await expectJson<CipherList>(response);
  expect(all).toMatchObject({ object: "list", continuationToken: null });
  expect(all.data.map((cipher) => cipher.id).sort()).toEqual(
    [shared, hiddenCipher, unassigned, trashCipher].sort(),
  );
  expect(all.data.find((cipher) => cipher.id === shared)).toMatchObject({
    object: "cipherMiniDetails",
    collectionIds: expect.arrayContaining([allowed, hidden]),
    favorite: false,
    archivedDate: null,
    attachments: [
      { id: attachment, fileName: "encrypted-file-name", size: "3" },
    ],
  });
  expect(
    all.data.find((cipher) => cipher.id === trashCipher)?.deletedDate,
  ).toBeTruthy();
  expect((await list(manager)).status).toBe(404);
  expect((await list(target, true)).status).toBe(404);
  expect((await list(owner, true, crypto.randomUUID())).status).toBe(404);

  const assigned = await expectJson<CipherList>(await list(manager, true));
  expect(assigned.data).toEqual([
    expect.objectContaining({
      id: shared,
      object: "cipherDetails",
      collectionIds: [allowed],
      edit: false,
      viewPassword: false,
      favorite: true,
      archivedDate: "1970-01-01T00:00:03.000Z",
    }),
  ]);
  await run(
    "INSERT INTO collection_members (collection_id,org_member_id,org_id,read_only,hide_passwords) VALUES (?,?,?,0,0)",
    hidden,
    managerMember,
    org,
  );
  const expanded = await expectJson<CipherList>(await list(manager, true));
  expect(expanded.data.map((cipher) => cipher.id).sort()).toEqual(
    [shared, hiddenCipher].sort(),
  );
  expect(expanded.data.find((cipher) => cipher.id === shared)).toMatchObject({
    edit: true,
    viewPassword: true,
  });
  await run(
    "UPDATE org_members SET status = 'accepted' WHERE id = ?",
    managerMember,
  );
  expect((await list(manager, true)).status).toBe(404);
});

test("runs official organization admin item operations without crossing vault boundaries", async () => {
  const admin = h.authenticated(owner.accessToken);
  const member = h.authenticated(manager.accessToken);
  const item = (id: string, action = "admin") => `/api/ciphers/${id}/${action}`;
  const createBody = { cipher: itemBody(), collectionIds: [] };
  await run(
    "UPDATE org_members SET access_all = 1 WHERE id = ?",
    managerMember,
  );
  expect((await member.request(item(shared))).status).toBe(404);
  expect((await member.json("/api/ciphers/admin", createBody)).status).toBe(
    404,
  );
  expect(
    (await member.request(item(shared, "delete-admin"), { method: "PUT" }))
      .status,
  ).toBe(404);
  expect(
    (
      await admin.json("/api/ciphers/admin", {
        ...createBody,
        cipher: { ...createBody.cipher, encryptedFor: manager.userId },
      })
    ).status,
  ).toBe(400);

  const created = await expectJson<Cipher>(
    await admin.json("/api/ciphers/admin", createBody),
  );
  expect(created).toMatchObject({ object: "cipherMini", collectionIds: [] });
  const assigned = await expectJson<Cipher>(
    await admin.json(
      item(created.id, "collections-admin"),
      { collectionIds: [allowed] },
      { method: "PUT" },
    ),
  );
  expect(assigned).toMatchObject({
    object: "cipherMiniDetails",
    collectionIds: [allowed],
  });
  const edited = await expectJson<Cipher>(
    await admin.json(
      item(created.id),
      { ...itemBody(), name: "encrypted-change" },
      { method: "PUT" },
    ),
  );
  expect(edited).toMatchObject({
    object: "cipherMini",
    name: "encrypted-change",
    collectionIds: [allowed],
  });
  const details = await expectJson<Cipher>(
    await admin.request(item(created.id)),
  );
  expect(details).toMatchObject({
    object: "cipherMiniDetails",
    collectionIds: [allowed],
  });

  const attachment = crypto.randomUUID();
  await run(
    "INSERT INTO attachments (id,cipher_id,file_name,size,size_name,storage_key,created_at) VALUES (?,?,?,3,'3 B',?,1)",
    attachment,
    created.id,
    "encrypted-name",
    "test-attachment-object",
  );
  const attachmentPath = item(created.id, `attachment/${attachment}/admin`);
  expect((await member.request(attachmentPath)).status).toBe(404);
  const download = await expectJson<{ url: string }>(
    await admin.request(attachmentPath),
  );
  expect(new URL(download.url).pathname).toBe(
    "/api/ciphers/attachment/download",
  );
  expect(
    await expectJson<{ cipher: Cipher }>(
      await admin.request(attachmentPath, { method: "DELETE" }),
    ),
  ).toMatchObject({
    object: "deleteAttachment",
    cipher: { id: created.id, attachments: [] },
  });

  expect(
    (await admin.request(item(created.id, "delete-admin"), { method: "PUT" }))
      .status,
  ).toBe(200);
  expect(
    await expectJson<Cipher>(
      await admin.request(item(created.id, "restore-admin"), { method: "PUT" }),
    ),
  ).toMatchObject({ object: "cipherMini", deletedDate: null });

  const privateCipher = await expectJson<Cipher>(
    await admin.json("/api/ciphers", { type: 1, name: "private" }),
  );
  expect((await admin.request(item(privateCipher.id))).status).toBe(404);
  const batch = (action: string, ids: string[], method = "PUT") =>
    admin.json(
      `/api/ciphers/${action}`,
      { organizationId: org, ids },
      { method },
    );
  expect(
    (await batch("delete-admin", [created.id, privateCipher.id])).status,
  ).toBe(404);
  expect(
    await expectJson<Cipher>(await admin.request(item(created.id))),
  ).toMatchObject({ deletedDate: null });
  const ids = [created.id, shared];
  expect((await batch("delete-admin", ids)).status).toBe(200);
  const restored = await expectJson<{ data: Cipher[] }>(
    await batch("restore-admin", ids),
  );
  expect(restored.data.map((cipher) => cipher.id).sort()).toEqual(
    [...ids].sort(),
  );
  expect(
    restored.data.every(
      (cipher) =>
        (cipher as Cipher & { deletedDate: unknown }).deletedDate === null,
    ),
  ).toBe(true);
  expect((await batch("admin", ids, "DELETE")).status).toBe(200);
  expect((await admin.request(item(created.id))).status).toBe(404);
  expect((await admin.request(item(shared))).status).toBe(404);
  expect((await admin.request(`/api/ciphers/${privateCipher.id}`)).status).toBe(
    200,
  );
});

test("organization bulk restore returns every selected item and its committed revision", async () => {
  const admin = h.authenticated(owner.accessToken);
  const member = h.authenticated(manager.accessToken);
  const item = (id: string) => `/api/ciphers/${id}`;
  const restore = (ids: string[]) =>
    admin.json(
      "/api/ciphers/restore-admin",
      { ids, organizationId: org },
      { method: "PUT" },
    );
  const revision = async () =>
    expectJson<number>(await member.request("/api/accounts/revision-date"));
  const active = await expectJson<Cipher>(
    await admin.json("/api/ciphers/admin", {
      cipher: itemBody(),
      collectionIds: [allowed],
    }),
  );
  const attachment = crypto.randomUUID();
  await run(
    "INSERT INTO attachments (id,cipher_id,file_name,size,size_name,storage_key,created_at) VALUES (?,?,?,3,'3 B',?,1)",
    attachment,
    active.id,
    "encrypted-filename",
    "fixture-attachment",
  );
  expect(
    (await admin.request(`${item(shared)}/delete-admin`, { method: "PUT" }))
      .status,
  ).toBe(200);
  const trashed = await expectJson<Cipher>(await member.request(item(shared)));
  const before = await revision();
  const ids = [active.id, shared, active.id];

  expect((await restore([...ids, owner.cipherId])).status).toBe(404);
  expect(await revision()).toBe(before);
  expect(await expectJson<Cipher>(await member.request(item(shared)))).toEqual(
    trashed,
  );

  const result = await expectJson<{ data: Cipher[] }>(await restore(ids));
  expect(result).toMatchObject({ object: "list", continuationToken: null });
  expect(result.data.map(({ id }) => id).sort()).toEqual(
    [active.id, shared].sort(),
  );
  expect(result.data.find(({ id }) => id === active.id)).toMatchObject({
    object: "cipherMini",
    attachments: [expect.objectContaining({ id: attachment })],
    deletedDate: null,
  });
  for (const previous of [active, trashed]) {
    const visible = await expectJson<Cipher>(
      await member.request(item(previous.id)),
    );
    expect(Date.parse(visible.revisionDate)).toBeGreaterThan(
      Date.parse(previous.revisionDate),
    );
    expect(result.data.find(({ id }) => id === previous.id)).toMatchObject({
      id: previous.id,
      deletedDate: null,
      revisionDate: visible.revisionDate,
    });
  }
  const changed = await revision();
  expect(changed).toBeGreaterThan(before);

  const retry = await expectJson<{ data: Cipher[] }>(await restore(ids));
  expect(retry.data.map(({ id }) => id).sort()).toEqual(
    [active.id, shared].sort(),
  );
  expect(await revision()).toBeGreaterThan(changed);
});

test("organization bulk restore accepts an empty selection for an authorized administrator", async () => {
  const admin = h.authenticated(owner.accessToken);
  const member = h.authenticated(manager.accessToken);
  const request = (actor: typeof admin) =>
    actor.json(
      "/api/ciphers/restore-admin",
      { ids: [], organizationId: org },
      { method: "PUT" },
    );
  const revision = async () =>
    expectJson<number>(await admin.request("/api/accounts/revision-date"));
  const before = await revision();
  expect(await expectJson(await request(admin))).toEqual({
    data: [],
    object: "list",
    continuationToken: null,
  });
  expect((await request(member)).status).toBe(404);
  expect(await revision()).toBe(before);
});

test("publishes organization attachments only for the reserving member with a current writable grant", async () => {
  const editor = h.authenticated(manager.accessToken);
  const admin = h.authenticated(owner.accessToken);
  await run(
    "UPDATE org_members SET role = 'member' WHERE id = ?",
    managerMember,
  );
  await run(
    "UPDATE collection_members SET read_only = 0 WHERE org_member_id = ?",
    managerMember,
  );
  await run(
    "INSERT INTO cipher_collections (cipher_id, collection_id, org_id) VALUES (?, ?, ?)",
    shared,
    hidden,
    org,
  );
  const path = `/api/ciphers/${shared}/attachment`;
  const reserve = () =>
    editor
      .json(`${path}/v2`, {
        fileName: "encrypted-file-name",
        key: "encrypted-file-key",
        fileSize: 3,
      })
      .then((response) =>
        expectJson<{ attachmentId: string; url: string }>(response),
      );
  const upload = (url: string) =>
    h.request(url, { method: "POST", body: new Uint8Array([1, 2, 3]) });
  const reservation = await reserve();
  expect(
    (await admin.request(`${path}/${reservation.attachmentId}/renew`)).status,
  ).toBe(404);
  expect(
    (
      await admin.request(`${path}/${reservation.attachmentId}`, {
        method: "POST",
        body: new Uint8Array([1, 2, 3]),
      })
    ).status,
  ).toBe(409);
  expect((await upload(reservation.url)).status).toBe(201);
  expect((await upload(reservation.url)).status).toBe(201);

  const second = await reserve();
  const put = h.bindings.ATTACHMENTS_R2.put.bind(h.bindings.ATTACHMENTS_R2);
  vi.spyOn(h.bindings.ATTACHMENTS_R2, "put").mockImplementationOnce(
    async (...args) => {
      const object = await put(...args);
      await run(
        "UPDATE collection_members SET read_only = 1 WHERE org_member_id = ?",
        managerMember,
      );
      return object;
    },
  );
  expect((await upload(second.url)).status).toBe(409);
  const cleanup = await h.database
    .prepare(
      "SELECT object_key FROM blob_gc_queue WHERE instr(object_key, ?) = 1",
    )
    .bind(`attachments/${shared}/${second.attachmentId}.`)
    .first<{ object_key: string }>();
  expect(cleanup?.object_key).toBeTruthy();
  expect((await editor.request(`${path}/${second.attachmentId}`)).status).toBe(
    404,
  );
  expect((await upload(second.url)).status).toBe(404);
  await run(
    "UPDATE collection_members SET read_only = 0 WHERE org_member_id = ?",
    managerMember,
  );
  expect((await upload(second.url)).status).toBe(201);

  const third = await reserve();
  await run(
    "UPDATE users SET security_stamp = ? WHERE id = ?",
    crypto.randomUUID(),
    manager.userId,
  );
  expect((await upload(third.url)).status).toBe(404);
});

test.each(["upload", "delete"] as const)(
  "rejects an overlapping item edit after an attachment %s changes its revision",
  async (operation) => {
    const client = h.authenticated(owner.accessToken);
    const path = `/api/ciphers/${shared}`;
    const read = async () =>
      expectJson<Cipher & { name: string }>(await client.request(path));
    const edit = () => client.json(path, itemBody(), { method: "PUT" });
    // Keep competing mutations in the same revision window without relying
    // on how quickly the requests complete on the test machine.
    await run(
      "UPDATE ciphers SET updated_at=? WHERE id=?",
      Math.floor(Date.now() / 1000) + 3600,
      shared,
    );
    const reservation = await expectJson<{ attachmentId: string; url: string }>(
      await client.json(`${path}/attachment/v2`, {
        fileName: "encrypted-file-name",
        key: "encrypted-file-key",
        fileSize: 3,
      }),
    );
    const upload = () =>
      h.request(reservation.url, {
        method: "POST",
        body: new Uint8Array([1, 2, 3]),
      });
    const remove = () =>
      client.request(`${path}/attachment/${reservation.attachmentId}`, {
        method: "DELETE",
      });
    if (operation === "delete") expect((await upload()).status).toBe(201);
    const before = await read();
    const executeBatch = D1Dialect.prototype.batch;
    let changed = false;
    vi.spyOn(D1Dialect.prototype, "batch").mockImplementation(async function (
      this: D1Dialect,
      queries,
    ) {
      const first = queries[0];
      const statement = first && ("sql" in first ? first : first.compile());
      if (
        !changed &&
        statement?.sql.startsWith('update "ciphers"') &&
        statement.parameters.includes(itemBody().name)
      ) {
        changed = true;
        const response =
          operation === "upload" ? await upload() : await remove();
        expect(response.status, await response.text()).toBe(
          operation === "upload" ? 201 : 200,
        );
      }
      return executeBatch.call(this, queries);
    });

    const staleEdit = await edit();
    expect(changed).toBe(true);
    expect(staleEdit.status, await staleEdit.text()).toBe(409);
    const after = await read();
    expect(after.name).toBe(before.name);
    expect(Date.parse(after.revisionDate)).toBe(
      Date.parse(before.revisionDate) + 1000,
    );
    const updated = await expectJson<Cipher & { name: string }>(await edit());
    expect(updated.name).toBe(itemBody().name);
    expect(Date.parse(updated.revisionDate)).toBe(
      Date.parse(after.revisionDate) + 1000,
    );
    expect(updated.attachments.map(({ id }) => id)).toEqual(
      operation === "upload" ? [reservation.attachmentId] : [],
    );
  },
);

test.each([
  {
    operation: "cancel a pending upload",
    organizationAdmin: false,
    publish: false,
  },
  {
    operation: "delete a published attachment",
    organizationAdmin: false,
    publish: true,
  },
  {
    operation: "delete an organization attachment as admin",
    organizationAdmin: true,
    publish: true,
  },
])(
  "cannot $operation when the device is revoked before commit",
  async ({ organizationAdmin, publish }) => {
    const client = h.authenticated(owner.accessToken);
    const cipherId = organizationAdmin ? shared : owner.cipherId;
    const path = `/api/ciphers/${cipherId}/attachment`;
    const { attachmentId, url } = await expectJson<{
      attachmentId: string;
      url: string;
    }>(
      await client.json(`${path}/v2`, {
        adminRequest: organizationAdmin,
        fileName: "encrypted-file-name",
        key: "encrypted-file-key",
        fileSize: 3,
      }),
    );
    if (publish) {
      const uploaded = await h.request(url, {
        method: "POST",
        body: new Uint8Array([1, 2, 3]),
      });
      expect(uploaded.status).toBe(201);
    }

    const snapshot = () =>
      h.database
        .prepare(`SELECT
      (SELECT id FROM attachment_uploads WHERE id=?) AS pending,
      (SELECT json_array(storage_key, deleted_at, deletion_token) FROM attachments WHERE id=?) AS attachment,
      (SELECT json_array(updated_at, mutation_token) FROM ciphers WHERE id=?) AS item_version,
      (SELECT revision_date FROM user_revisions WHERE user_id=?) AS sync_revision,
      (SELECT COUNT(*) FROM audit_logs WHERE target_id=? AND action='attachment.delete') AS audit_count`)
        .bind(attachmentId, attachmentId, cipherId, owner.userId, attachmentId)
        .first();
    const before = await snapshot();
    const executeBatch = D1Dialect.prototype.batch;
    let revoked = false;
    vi.spyOn(D1Dialect.prototype, "batch").mockImplementation(async function (
      this: D1Dialect,
      queries,
    ) {
      const first = queries[0];
      const statement = first && ("sql" in first ? first : first.compile());
      if (
        !revoked &&
        statement?.sql.startsWith('delete from "attachment_uploads"')
      ) {
        revoked = true;
        await run(
          "UPDATE devices SET session_stamp=? WHERE user_id=? AND device_identifier=?",
          crypto.randomUUID(),
          owner.userId,
          `backup-${owner.userId}`,
        );
      }
      return executeBatch.call(this, queries);
    });
    const response = await client.request(
      `${path}/${attachmentId}${organizationAdmin ? "/admin" : ""}`,
      { method: "DELETE" },
    );
    expect(revoked).toBe(true);
    expect(response.status, await response.text()).toBe(404);
    expect(await snapshot()).toEqual(before);
  },
);

test("keeps attachments decryptable when an organization item changes its key", async () => {
  const admin = h.authenticated(owner.accessToken);
  const path = `/api/ciphers/${shared}`;
  const orgKey = randomBytes(64);
  const itemKey = randomBytes(64);
  const fileKey = randomBytes(64);
  const fileName = Buffer.from("attachment.txt");
  const wrappedItemKey = encrypt(itemKey, orgKey);
  const pending = await expectJson<{ attachmentId: string; url: string }>(
    await admin.json(`${path}/attachment/v2`, {
      adminRequest: true,
      fileName: encrypt(fileName, orgKey),
      key: encrypt(fileKey, orgKey),
      fileSize: 3,
    }),
  );
  const edit = (body: Record<string, unknown> = {}) =>
    admin.json(`${path}/admin`, { ...itemBody(), ...body }, { method: "PUT" });
  expect((await edit()).status).toBe(200);
  expect((await edit({ key: wrappedItemKey })).status).toBe(409);

  const executeBatch = D1Dialect.prototype.batch;
  let published = false;
  const batch = vi
    .spyOn(D1Dialect.prototype, "batch")
    .mockImplementation(async function (this: D1Dialect, queries) {
      const first = queries[0];
      const statement = first && ("sql" in first ? first : first.compile());
      if (
        !published &&
        statement?.sql.startsWith('update "ciphers"') &&
        statement.parameters.includes(wrappedItemKey)
      ) {
        published = true;
        const result = await h.request(pending.url, {
          method: "POST",
          body: new Uint8Array([1, 2, 3]),
        });
        expect(result.status).toBe(201);
      }
      return executeBatch.call(this, queries);
    });
  try {
    expect((await edit({ key: wrappedItemKey })).status).toBe(409);
    expect(published).toBe(true);
  } finally {
    batch.mockRestore();
  }
  expect((await edit({ key: wrappedItemKey })).status).toBe(400);
  const rotated = await expectJson<Cipher & { key: string }>(
    await edit({
      key: wrappedItemKey,
      attachments2: {
        [pending.attachmentId]: {
          fileName: encrypt(fileName, itemKey),
          key: encrypt(fileKey, itemKey),
        },
      },
    }),
  );
  const storedItemKey = decrypt(rotated.key, orgKey);
  expect(storedItemKey).toEqual(itemKey);
  expect(rotated.attachments).toHaveLength(1);
  const [attachment] = rotated.attachments;
  expect(attachment.id).toBe(pending.attachmentId);
  expect(decrypt(attachment.fileName, storedItemKey)).toEqual(fileName);
  expect(decrypt(attachment.key, storedItemKey)).toEqual(fileKey);
});

test("rechecks collection, administrator and device permissions when downloading attachments", async () => {
  const attachmentId = crypto.randomUUID();
  const objectKey = `attachments/${shared}/${attachmentId}.test`;
  const contents = new Uint8Array([1, 2, 3]);
  h.r2Values.set(objectKey, contents);
  await run(
    "INSERT INTO attachments (id,cipher_id,file_name,size,size_name,storage_key,created_at) VALUES (?,?,?,3,'3 B',?,1)",
    attachmentId,
    shared,
    "encrypted-file-name",
    objectKey,
  );
  const path = `/api/ciphers/${shared}/attachment/${attachmentId}`;
  const ownerClient = h.authenticated(owner.accessToken);
  const memberClient = h.authenticated(manager.accessToken);
  const ownerUrl = await expectJson<{ url: string }>(
    await ownerClient.request(path),
  );
  const adminUrl = await expectJson<{ url: string }>(
    await ownerClient.request(`${path}/admin`),
  );
  const memberUrl = await expectJson<{ url: string }>(
    await memberClient.request(path),
  );
  for (const { url } of [ownerUrl, adminUrl, memberUrl]) {
    const response = await h.request(url);
    expect(response.status).toBe(200);
    expect(new Uint8Array(await response.arrayBuffer())).toEqual(contents);
  }
  // A read-only member can download until their last grant is removed.
  await run(
    "DELETE FROM collection_members WHERE collection_id = ? AND org_member_id = ?",
    allowed,
    managerMember,
  );
  expect((await h.request(memberUrl.url)).status).toBe(404);
  await run(
    "INSERT INTO collection_members (collection_id,org_member_id,org_id,read_only,hide_passwords) VALUES (?,?,?,1,1)",
    allowed,
    managerMember,
    org,
  );
  expect((await h.request(memberUrl.url)).status).toBe(200);
  const device = await h.database
    .prepare(
      "SELECT id FROM devices WHERE user_id = ? AND device_identifier = ?",
    )
    .bind(manager.userId, `backup-${manager.userId}`)
    .first<{ id: string }>();
  if (!device) throw new Error("The reader must have a registered device");
  expect(
    (
      await memberClient.request(`/api/devices/${device.id}`, {
        method: "DELETE",
      })
    ).status,
  ).toBe(200);
  expect((await h.request(memberUrl.url)).status).toBe(404);

  await run(
    "UPDATE org_members SET role = 'member' WHERE org_id = ? AND user_id = ?",
    org,
    owner.userId,
  );
  expect((await h.request(adminUrl.url)).status).toBe(404);
  expect((await h.request(ownerUrl.url)).status).toBe(200);
  await run(
    "UPDATE users SET security_stamp = ? WHERE id = ?",
    crypto.randomUUID(),
    owner.userId,
  );
  expect((await h.request(ownerUrl.url)).status).toBe(404);
});

test.each([false, true])(
  "rechecks the device when issuing attachment metadata (admin=%s)",
  async (admin) => {
    const attachmentId = crypto.randomUUID();
    await run(
      "INSERT INTO attachments (id,cipher_id,file_name,size,size_name,storage_key,created_at) VALUES (?,?,?,3,'3 B',?,1)",
      attachmentId,
      shared,
      "encrypted-file-name",
      `attachments/${shared}/${attachmentId}`,
    );
    const client = h.authenticated(owner.accessToken);
    const path = `/api/ciphers/${shared}/attachment/${attachmentId}${admin ? "/admin" : ""}`;
    expect((await client.request(path)).status).toBe(200);

    const getCipher = ciphersDb.getCipherById;
    const lookup = vi
      .spyOn(ciphersDb, "getCipherById")
      .mockImplementationOnce(async (...args) => {
        const cipher = await getCipher(...args);
        await run("DELETE FROM devices WHERE user_id = ?", owner.userId);
        return cipher;
      });
    const response = await client.request(path);
    expect(lookup).toHaveBeenCalledOnce();
    expect(response.status).toBe(404);
    expect(await response.json()).not.toHaveProperty("url");
  },
);

test.each([
  ["device", 404],
  ["collection", 404],
  ["item", 404],
  ["storage key", 404],
  ["expired link", 401],
] as const)(
  "does not return attachment bytes when %s changes during storage read",
  async (change, status) => {
    const attachmentId = crypto.randomUUID();
    const objectKey = `attachments/${shared}/${attachmentId}`;
    h.r2Values.set(objectKey, new Uint8Array([1, 2, 3]));
    await run(
      "INSERT INTO attachments (id,cipher_id,file_name,size,size_name,storage_key,created_at) VALUES (?,?,?,3,'3 B',?,1)",
      attachmentId,
      shared,
      "encrypted-file-name",
      objectKey,
    );
    const client = h.authenticated(manager.accessToken);
    const { url } = await expectJson<{ url: string }>(
      await client.request(`/api/ciphers/${shared}/attachment/${attachmentId}`),
    );
    const actions = {
      device: () =>
        run("DELETE FROM devices WHERE user_id = ?", manager.userId),
      collection: () =>
        run(
          "DELETE FROM collection_members WHERE collection_id = ? AND org_member_id = ?",
          allowed,
          managerMember,
        ),
      item: async () => {
        const ownerClient = h.authenticated(owner.accessToken);
        const deleted = await ownerClient.request(`/api/ciphers/${shared}`, {
          method: "DELETE",
        });
        expect(deleted.status).toBe(200);
      },
      "storage key": () =>
        run(
          "UPDATE attachments SET storage_key = ? WHERE id = ?",
          `${objectKey}.replacement`,
          attachmentId,
        ),
      "expired link": () => {
        const later = Date.now() + 24 * 60 * 60 * 1000;
        vi.spyOn(Date, "now").mockReturnValue(later);
      },
    };
    const storage = h.bindings.ATTACHMENTS_R2;
    const get = storage.get.bind(storage);
    let opened: ReadableStream | undefined;
    vi.spyOn(storage, "get").mockImplementationOnce(async (key, options) => {
      const object = await get(key, options);
      if (!object || !("body" in object))
        throw new Error("Fixture object missing");
      opened = object.body;
      vi.spyOn(opened, "cancel");
      await actions[change]();
      return object;
    });

    const response = await h.request(url);
    expect(opened).toBeDefined();
    expect(response.status).toBe(status);
    expect(opened?.cancel).toHaveBeenCalledOnce();
  },
);

test.each([{}, { folderId: "" }, { folderId: "  " }])(
  "clears folder assignments with the official move payload %j",
  async (destination) => {
    const client = h.authenticated(manager.accessToken);
    const { id: folderId } = await expectJson<{ id: string }>(
      await client.json("/api/folders", { name: "source-folder" }),
    );
    const ids = [manager.cipherId, shared];
    const move = (body: object) =>
      client.json("/api/ciphers/move", { ids, ...body }, { method: "PUT" });
    expect((await move({ folderId })).status).toBe(200);
    const cleared = await move(destination);
    expect(cleared.status, await cleared.text()).toBe(200);
    for (const id of ids) {
      const item = await expectJson<Cipher>(
        await client.request(`/api/ciphers/${id}`),
      );
      expect(item.folderId).toBeNull();
    }
  },
);

test("returns a missing destination when a folder is removed before a bulk move commits", async () => {
  const client = h.authenticated(manager.accessToken);
  const { id: folderId } = await expectJson<{ id: string }>(
    await client.json("/api/folders", { name: "destination-folder" }),
  );
  const revision = () =>
    client.request("/api/accounts/revision-date").then(expectJson<number>);
  const before = await revision();
  const executeBatch = D1Dialect.prototype.batch;
  const removeFolder = vi
    .spyOn(D1Dialect.prototype, "batch")
    .mockImplementationOnce(async function (this: D1Dialect, queries) {
      await run(
        "DELETE FROM folders WHERE id=? AND user_id=?",
        folderId,
        manager.userId,
      );
      return executeBatch.call(this, queries);
    });
  const ids = [manager.cipherId, shared];
  const response = await client.json(
    "/api/ciphers/move",
    { ids, folderId },
    { method: "PUT" },
  );
  expect(removeFolder).toHaveBeenCalled();
  expect(response.status, await response.text()).toBe(404);
  expect(await revision()).toEqual(before);
  for (const id of ids) {
    const item = await expectJson<Cipher>(
      await client.request(`/api/ciphers/${id}`),
    );
    expect(item.folderId).toBeNull();
  }
});

test("moves recoverable trashed items without changing the trash state", async () => {
  const client = h.authenticated(manager.accessToken);
  const { id: folderId } = await expectJson<{ id: string }>(
    await client.json("/api/folders", { name: "trash-destination" }),
  );
  const timestamp = Math.floor(Date.now() / 1000);
  await run(
    "UPDATE ciphers SET deleted_at=?,purge_after=? WHERE id IN (?,?)",
    timestamp,
    timestamp + 3_600,
    manager.cipherId,
    shared,
  );
  const response = await client.json(
    "/api/ciphers/move",
    { ids: [manager.cipherId, shared], folderId },
    { method: "PUT" },
  );
  expect(response.status, await response.text()).toBe(200);
  const snapshot = await expectJson<{ ciphers: Cipher[] }>(
    await client.request("/api/sync"),
  );
  for (const id of [manager.cipherId, shared]) {
    expect(snapshot.ciphers.find((item) => item.id === id)).toMatchObject({
      folderId,
      deletedDate: new Date(timestamp * 1_000).toISOString(),
    });
  }
  await run(
    "UPDATE ciphers SET purge_after=? WHERE id IN (?,?)",
    timestamp,
    manager.cipherId,
    shared,
  );
  expect(
    (
      await client.json(
        "/api/ciphers/move",
        { ids: [manager.cipherId, shared], folderId: null },
        { method: "PUT" },
      )
    ).status,
  ).toBe(200);
  const retained = await h.database
    .prepare(`SELECT folder_id FROM ciphers WHERE id=?
      UNION ALL
      SELECT folder_id FROM cipher_user_settings WHERE cipher_id=? AND user_id=?`)
    .bind(manager.cipherId, shared, manager.userId)
    .all();
  expect(retained.results).toEqual([
    { folder_id: folderId },
    { folder_id: folderId },
  ]);
});

test("requires a confirmed full-access administrator to purge an organization", async () => {
  const purge = (account: Account) =>
    h
      .authenticated(account.accessToken)
      .json(`/api/ciphers/purge?organizationId=${org}`, {
        masterPasswordHash: "sharing-password-hash",
      });
  await run(
    "UPDATE org_members SET access_all = 1 WHERE id = ?",
    managerMember,
  );
  expect((await purge(manager)).status).toBe(404);
  expect(
    (await h.authenticated(owner.accessToken).request(`/api/ciphers/${shared}`))
      .status,
  ).toBe(200);
  expect((await purge(owner)).status).toBe(200);
  expect(
    (await h.authenticated(owner.accessToken).request(`/api/ciphers/${shared}`))
      .status,
  ).toBe(404);
  expect(
    (
      await h
        .authenticated(owner.accessToken)
        .request(`/api/ciphers/${owner.cipherId}`)
    ).status,
  ).toBe(200);
});

test.each(["populated", "folders only"])(
  "clears the %s personal vault and preserves shared items",
  async (vault) => {
    const folderId = crypto.randomUUID();
    const otherFolderId = crypto.randomUUID();
    for (const [id, account] of [
      [folderId, owner],
      [otherFolderId, manager],
    ] as const) {
      await run(
        "INSERT INTO folders (id,user_id,name,created_at,updated_at) VALUES (?,?,?,1,1)",
        id,
        account.userId,
        "encrypted-folder",
      );
      await run(
        "INSERT INTO cipher_user_settings (cipher_id,user_id,folder_id,favorite,updated_at) VALUES (?,?,?,1,1)",
        shared,
        account.userId,
        id,
      );
    }
    if (vault === "folders only")
      await run("DELETE FROM ciphers WHERE id=?", owner.cipherId);
    else
      await run(
        "UPDATE ciphers SET folder_id=? WHERE id=?",
        folderId,
        owner.cipherId,
      );

    const client = h.authenticated(owner.accessToken);
    const revision = async () =>
      expectJson<number>(await client.request("/api/accounts/revision-date"));
    const before = await revision();
    const response = await client.json("/api/ciphers/purge", {
      masterPasswordHash: "sharing-password-hash",
    });
    expect(response.status, await response.text()).toBe(200);
    expect(await revision()).toBeGreaterThan(before);
    expect((await client.request(`/api/folders/${folderId}`)).status).toBe(404);
    expect((await client.request(`/api/ciphers/${owner.cipherId}`)).status).toBe(
      404,
    );
    const readShared = async (account: Account) =>
      expectJson<{ folderId: string | null; favorite: boolean }>(
        await h.authenticated(account.accessToken).request(`/api/ciphers/${shared}`),
      );
    expect(await readShared(owner)).toMatchObject({
      folderId: null,
      favorite: true,
    });
    expect(await readShared(manager)).toMatchObject({
      folderId: otherFolderId,
      favorite: true,
    });
  },
);

test.each(["personal", "organization"])(
  "rejects the %s vault purge if the device session is revoked before commit",
  async (scope) => {
    const isOrganization = scope === "organization";
    const before = await h.database
      .prepare("SELECT revision_date FROM user_revisions WHERE user_id=?")
      .bind(owner.userId)
      .first();
    const executeBatch = D1Dialect.prototype.batch;
    const revoke = vi
      .spyOn(D1Dialect.prototype, "batch")
      .mockImplementationOnce(async function (this: D1Dialect, queries) {
        await run("DELETE FROM devices WHERE user_id=?", owner.userId);
        return executeBatch.call(this, queries);
      });
    const response = await h.authenticated(owner.accessToken).json(
      isOrganization
        ? `/api/ciphers/purge?organizationId=${org}`
        : "/api/ciphers/purge",
      { masterPasswordHash: "sharing-password-hash" },
    );
    expect(revoke).toHaveBeenCalled();
    expect(response.status, await response.text()).toBe(409);
    expect(
      await h.database
        .prepare("SELECT deleted_at FROM ciphers WHERE id=?")
        .bind(isOrganization ? shared : owner.cipherId)
        .first(),
    ).toEqual({ deleted_at: null });
    expect(
      await h.database
        .prepare("SELECT revision_date FROM user_revisions WHERE user_id=?")
        .bind(owner.userId)
        .first(),
    ).toEqual(before);
  },
);

test.each([
  "device registration",
  "device session stamp",
  "membership",
  "collection grant",
] as const)(
  "rejects an organization import when the %s changes before commit",
  async (change) => {
    await run(
      "UPDATE collection_members SET read_only=0 WHERE org_member_id=?",
      managerMember,
    );
    const snapshot = () =>
      h.database
        .prepare(`SELECT
          (SELECT COUNT(*) FROM ciphers WHERE org_id=?) AS items,
          (SELECT COUNT(*) FROM folders WHERE user_id=?) AS folders,
          (SELECT revision_date FROM user_revisions WHERE user_id=?) AS owner_revision,
          (SELECT revision_date FROM user_revisions WHERE user_id=?) AS member_revision`)
        .bind(org, manager.userId, owner.userId, manager.userId)
        .first();
    const before = await snapshot();
    const changeAccess = {
      "device registration": () =>
        run("DELETE FROM devices WHERE user_id=?", manager.userId),
      "device session stamp": () =>
        run(
          "UPDATE devices SET session_stamp=? WHERE user_id=?",
          crypto.randomUUID(),
          manager.userId,
        ),
      membership: () =>
        run("UPDATE org_members SET status='revoked' WHERE id=?", managerMember),
      "collection grant": () =>
        run(
          "UPDATE collection_members SET read_only=1 WHERE org_member_id=?",
          managerMember,
        ),
    };
    const executeBatch = D1Dialect.prototype.batch;
    let changed = false;
    vi.spyOn(D1Dialect.prototype, "batch").mockImplementation(async function (
      this: D1Dialect,
      queries,
    ) {
      const first = queries[0];
      const statement = first && ("sql" in first ? first : first.compile());
      if (
        !changed &&
        statement &&
        statement.sql.startsWith('insert into "user_revisions"')
      ) {
        changed = true;
        await changeAccess[change]();
      }
      return executeBatch.call(this, queries);
    });

    const response = await h.authenticated(manager.accessToken).json(
      `/api/ciphers/import-organization?organizationId=${org}`,
      {
        collections: [{ id: allowed, name: "existing-collection" }],
        ciphers: [itemBody()],
        folders: [{ name: "private-imported-folder" }],
        folderRelationships: [{ key: 0, value: 0 }],
        collectionRelationships: [{ key: 0, value: 0 }],
      },
    );
    expect(changed).toBe(true);
    expect(response.status, await response.text()).toBe(409);
    expect(await snapshot()).toEqual(before);
  },
);

test("rechecks administrator authority in the same batch as a bulk mutation", async () => {
  const executeBatch = D1Dialect.prototype.batch;
  let revoked = false;
  vi.spyOn(D1Dialect.prototype, "batch").mockImplementation(async function (
    this: D1Dialect,
    queries,
  ) {
    const first = queries[0];
    const statement = first && ("sql" in first ? first : first.compile());
    if (!revoked && statement && /^update "ciphers"/i.test(statement.sql)) {
      revoked = true;
      await run(
        "UPDATE org_members SET access_all = 0 WHERE user_id = ? AND org_id = ?",
        owner.userId,
        org,
      );
    }
    return executeBatch.call(this, queries);
  });
  const admin = h.authenticated(owner.accessToken);
  const denied = await admin.json(
    "/api/ciphers/delete-admin",
    { organizationId: org, ids: [shared] },
    { method: "PUT" },
  );
  expect(revoked).toBe(true);
  expect(denied.status).toBe(409);
  const row = await h.database
    .prepare("SELECT deleted_at, mutation_token FROM ciphers WHERE id = ?")
    .bind(shared)
    .first();
  expect(row).toEqual({ deleted_at: null, mutation_token: null });
});

test.each(["edit", "trash", "restore", "delete"] as const)(
  "checks current collection write access before committing a shared item %s",
  async (operation) => {
    const client = h.authenticated(manager.accessToken);
    const path = `/api/ciphers/${shared}`;
    await run(
      "UPDATE collection_members SET read_only=0 WHERE org_member_id=?",
      managerMember,
    );
    if (operation === "restore") {
      await run(
        "UPDATE ciphers SET deleted_at=1, purge_after=? WHERE id=?",
        Math.floor(Date.now() / 1000) + 3600,
        shared,
      );
    }
    const readState = () =>
      h.database
        .prepare(
          "SELECT name, deleted_at, purge_after, updated_at FROM ciphers WHERE id=?",
        )
        .bind(shared)
        .first();
    const before = await readState();
    const revision = async () =>
      expectJson<number>(await client.request("/api/accounts/revision-date"));
    const beforeRevision = await revision();

    const executeBatch = D1Dialect.prototype.batch;
    let changedGrant = false;
    vi.spyOn(D1Dialect.prototype, "batch").mockImplementation(async function (
      this: D1Dialect,
      queries,
    ) {
      const first = queries[0];
      const statement = first && ("sql" in first ? first : first.compile());
      if (
        !changedGrant &&
        statement &&
        /^update "ciphers"/i.test(statement.sql)
      ) {
        changedGrant = true;
        await run(
          "UPDATE collection_members SET read_only=1 WHERE org_member_id=?",
          managerMember,
        );
      }
      return executeBatch.call(this, queries);
    });

    const mutation = {
      edit: () => client.json(path, itemBody(), { method: "PUT" }),
      trash: () => client.request(`${path}/delete`, { method: "PUT" }),
      restore: () => client.request(`${path}/restore`, { method: "PUT" }),
      delete: () => client.request(path, { method: "DELETE" }),
    };
    expect((await mutation[operation]()).status).toBe(409);
    expect(changedGrant).toBe(true);
    expect(await readState()).toEqual(before);
    expect(await revision()).toBe(beforeRevision);
  },
);

test.each([
  "personal-create",
  "organization-create",
  "admin-create",
  "personal-edit",
  "organization-edit",
  "admin-edit",
  "share",
  "share-many",
  "assign-collections",
  "assign-collections-v2",
  "assign-collections-admin",
  "assign-collections-bulk",
] as const)(
  "rechecks the device session before committing item %s",
  async (operation) => {
    const client = h.authenticated(owner.accessToken);
    const personalBody = { type: 1, name: "encrypted-personal-change" };
    const sharedIds = [owner.cipherId];
    if (operation === "share-many") {
      const second = await expectJson<Cipher>(
        await client.json("/api/ciphers", personalBody),
      );
      sharedIds.push(second.id);
    }
    const attachment = crypto.randomUUID();
    if (operation === "personal-edit") {
      await run(
        "INSERT INTO attachments (id,cipher_id,file_name,key,size,size_name,storage_key,created_at) VALUES (?,?,'original-file-name','original-key',3,'3 B',?,1)",
        attachment,
        owner.cipherId,
        `session-fixture-${attachment}`,
      );
    }
    const cipher = itemBody();
    const collectionIds = [allowed];
    const personalPath = `/api/ciphers/${owner.cipherId}`;
    const orgPath = `/api/ciphers/${shared}`;
    const assignment = { collectionIds: [hidden] };
    const put = (path: string, body: object) =>
      client.json(path, body, { method: "PUT" });
    const requests = {
      "personal-create": () => client.json("/api/ciphers", personalBody),
      "organization-create": () =>
        client.json("/api/ciphers/create", { cipher, collectionIds }),
      "admin-create": () =>
        client.json("/api/ciphers/admin", { cipher, collectionIds: [] }),
      "personal-edit": () =>
        put(personalPath, {
          ...personalBody,
          attachments2: {
            [attachment]: { fileName: "changed-name", key: "changed-key" },
          },
        }),
      "organization-edit": () => put(orgPath, cipher),
      "admin-edit": () => put(`${orgPath}/admin`, cipher),
      share: () => put(`${personalPath}/share`, { cipher, collectionIds }),
      "share-many": () =>
        put("/api/ciphers/share", {
          ciphers: sharedIds.map((id) => ({ ...cipher, id })),
          collectionIds,
        }),
      "assign-collections": () => put(`${orgPath}/collections`, assignment),
      "assign-collections-v2": () =>
        put(`${orgPath}/collections_v2`, assignment),
      "assign-collections-admin": () =>
        put(`${orgPath}/collections-admin`, assignment),
      "assign-collections-bulk": () =>
        client.json("/api/ciphers/bulk-collections", {
          ...assignment,
          organizationId: org,
          cipherIds: [shared],
        }),
    };
    const snapshot = async () =>
      await h.database
        .prepare(`SELECT
      (SELECT json_group_array(json_array(id, user_id, org_id, name, mutation_token, updated_at))
        FROM ciphers WHERE user_id = ? OR org_id = ?) AS items,
      (SELECT json_group_array(json_array(cipher_id, collection_id)) FROM cipher_collections
        WHERE org_id = ?) AS links,
      (SELECT json_group_array(json_array(cipher_id, user_id, archived_at)) FROM cipher_user_settings
        WHERE user_id = ?) AS views,
      (SELECT json_array(file_name, key) FROM attachments WHERE id = ?) AS attachment,
      (SELECT json_group_array(json_array(user_id, revision_date)) FROM user_revisions
        WHERE user_id IN (?, ?)) AS revisions`)
        .bind(
          owner.userId,
          org,
          org,
          owner.userId,
          attachment,
          owner.userId,
          manager.userId,
        )
        .first();
    const before = await snapshot();
    const publish = vi
      .spyOn(pushRelay, "publishUserVaultPushes")
      .mockResolvedValue(undefined);
    const batch = D1Dialect.prototype.batch;
    let revoked = false;
    vi.spyOn(D1Dialect.prototype, "batch").mockImplementation(async function (
      this: D1Dialect,
      queries,
    ) {
      const first = queries[0];
      const statement = first && ("sql" in first ? first : first.compile());
      if (
        !revoked &&
        statement &&
        /^(insert into|update) "ciphers"/i.test(statement.sql)
      ) {
        revoked = true;
        await run("DELETE FROM devices WHERE user_id = ?", owner.userId);
      }
      return batch.call(this, queries);
    });

    const response = await requests[operation]();
    expect(revoked).toBe(true);
    expect(response.status, await response.text()).toBe(401);
    expect(await snapshot()).toEqual(before);
    expect(publish).not.toHaveBeenCalled();
  },
);

test.each(["create", "share", "share-many"] as const)(
  "checks every destination collection before committing %s",
  async (operation) => {
    const client = h.authenticated(manager.accessToken);
    await run(
      "UPDATE collection_members SET read_only=0 WHERE org_member_id=?",
      managerMember,
    );
    await run(
      "INSERT INTO collection_members (collection_id, org_member_id, org_id, read_only, hide_passwords) VALUES (?, ?, ?, 0, 0)",
      hidden,
      managerMember,
      org,
    );
    const unrelated = crypto.randomUUID();
    await run(
      "INSERT INTO collections (id,org_id,name,created_at,updated_at) VALUES (?,?,'unrelated-collection',1,1)",
      unrelated,
      org,
    );
    await run(
      "INSERT INTO collection_members (collection_id,org_member_id,org_id,read_only,hide_passwords) VALUES (?,?,?,0,0)",
      unrelated,
      managerMember,
      org,
    );
    const ids = [manager.cipherId];
    if (operation === "share-many") {
      const second = await expectJson<{ id: string }>(
        await client.json("/api/ciphers", { type: 2, name: "second-personal-note" }),
      );
      ids.push(second.id);
    }
    const personalRows = () =>
      h.database.prepare(
        "SELECT id, user_id, org_id, name, mutation_token FROM ciphers WHERE user_id=? ORDER BY id",
      ).bind(manager.userId).all();
    const before = (await personalRows()).results;
    const accountRevision = async () => expectJson<number>(
      await client.request("/api/accounts/revision-date"),
    );
    const revision = await accountRevision();

    const executeBatch = D1Dialect.prototype.batch;
    let changedGrant = false;
    vi.spyOn(D1Dialect.prototype, "batch").mockImplementation(async function (
      this: D1Dialect,
      queries,
    ) {
      const first = queries[0];
      const statement = first && ("sql" in first ? first : first.compile());
      if (!changedGrant && statement && /^(update|insert into) "ciphers"/i.test(statement.sql)) {
        changedGrant = true;
        await run(
          "UPDATE collection_members SET read_only=1 WHERE org_member_id=? AND collection_id=?",
          managerMember,
          hidden,
        );
      }
      return executeBatch.call(this, queries);
    });

    const cipher = itemBody();
    const collectionIds = [allowed, hidden];
    const request = {
      create: () => client.json("/api/ciphers", { ...cipher, collectionIds }),
      share: () => client.json(
        `/api/ciphers/${ids[0]}/share`,
        { cipher, collectionIds },
        { method: "PUT" },
      ),
      "share-many": () => client.json(
        "/api/ciphers/share",
        { ciphers: ids.map((id) => ({ ...cipher, id })), collectionIds },
        { method: "PUT" },
      ),
    };
    expect((await request[operation]()).status).toBe(409);
    expect(changedGrant).toBe(true);
    expect((await personalRows()).results).toEqual(before);
    expect(await accountRevision()).toBe(revision);
    const shared = await h.database
      .prepare("SELECT COUNT(*) AS count FROM ciphers WHERE org_id=?")
      .bind(org)
      .first<{ count: number }>();
    expect(shared?.count).toBe(1);
  },
);

test.each([
  ["single", "source-read-only"],
  ["single", "destination-read-only"],
  ["bulk", "source-hidden"],
  ["bulk", "destination-removed"],
] as const)(
  "keeps the original collection links on a %s assignment when permissions change (%s)",
  async (mode, permissionChange) => {
    const client = h.authenticated(manager.accessToken);
    const bulk = mode === "bulk";
    const destination = crypto.randomUUID();
    await run(
      "INSERT INTO collections (id, org_id, name, created_at, updated_at) VALUES (?, ?, 'encrypted-destination', 1, 1)",
      destination,
      org,
    );
    await run(
      "UPDATE collection_members SET read_only=0, hide_passwords=0 WHERE org_member_id=?",
      managerMember,
    );
    await run(
      "INSERT INTO collection_members (collection_id, org_member_id, org_id, read_only, hide_passwords) VALUES (?, ?, ?, 0, 0)",
      destination,
      managerMember,
      org,
    );
    const ids = [shared];
    if (bulk) {
      const second = crypto.randomUUID();
      await run(
        "INSERT INTO ciphers (id,org_id,type,name,data,created_at,updated_at) VALUES (?,?,1,'encrypted-second','{}',1,1)",
        second,
        org,
      );
      await run(
        "INSERT INTO cipher_collections (cipher_id,collection_id,org_id) VALUES (?,?,?)",
        second,
        hidden,
        org,
      );
      await run(
        "INSERT INTO collection_members (collection_id,org_member_id,org_id,read_only,hide_passwords) VALUES (?,?,?,0,0)",
        hidden,
        managerMember,
        org,
      );
      ids.push(second);
    }
    const links = async () =>
      (await h.database
        .prepare(
          "SELECT cipher_id, collection_id FROM cipher_collections WHERE org_id=? ORDER BY cipher_id, collection_id",
        )
        .bind(org)
        .all()).results;
    const before = await links();

    const reviseAccess = {
      "source-read-only": () => run(
        "UPDATE collection_members SET read_only=1 WHERE org_member_id=? AND collection_id=?",
        managerMember,
        allowed,
      ),
      "destination-read-only": () => run(
        "UPDATE collection_members SET read_only=1 WHERE org_member_id=? AND collection_id=?",
        managerMember,
        destination,
      ),
      "source-hidden": () => run(
        "UPDATE collection_members SET hide_passwords=1 WHERE org_member_id=? AND collection_id=?",
        managerMember,
        hidden,
      ),
      "destination-removed": () => run("DELETE FROM collections WHERE id=?", destination),
    };
    const executeBatch = D1Dialect.prototype.batch;
    let changed = false;
    vi.spyOn(D1Dialect.prototype, "batch").mockImplementation(async function (
      this: D1Dialect,
      queries,
    ) {
      const first = queries[0];
      const statement = first && ("sql" in first ? first : first.compile());
      if (!changed && statement && /^update "ciphers"/i.test(statement.sql)) {
        changed = true;
        await reviseAccess[permissionChange]();
      }
      return executeBatch.call(this, queries);
    });

    const response = bulk
      ? await client.json("/api/ciphers/bulk-collections", {
          organizationId: org,
          cipherIds: ids,
          collectionIds: [destination],
          removeCollections: false,
        })
      : await client.json(`/api/ciphers/${shared}/collections_v2`, {
          collectionIds: [destination],
        }, { method: "PUT" });
    expect(response.status).toBe(409);
    expect(changed).toBe(true);
    expect(await links()).toEqual(before);
  },
);

test.each([0, 1])(
  "manager with accessAll=%i cannot administer members",
  async (accessAll) => {
    await run(
      "UPDATE org_members SET access_all=? WHERE id=?",
      accessAll,
      managerMember,
    );
    const client = h.authenticated(manager.accessToken);
    const publish = vi.spyOn(h.bindings.REALTIME, "getByName");
    for (const response of [
      await client.request(memberPath()),
      await client.request(
        `/api/edgewarden/organizations/${org}/invitee?email=${encodeURIComponent(email(target))}`,
      ),
      await client.json(memberPath(), inviteBody()),
      await client.json(
        `${memberPath()}/${managerMember}`,
        { role: "member", accessAll: true },
        { method: "PUT" },
      ),
      await client.request(`${memberPath()}/${managerMember}`, {
        method: "DELETE",
      }),
    ])
      expect(response.status).toBe(403);
    expect(publish).not.toHaveBeenCalled();
    expect(
      (
        await h
          .authenticated(target.accessToken)
          .request(`/api/organizations/${org}/collections`)
      ).status,
    ).toBe(404);
  },
);

test.each(["manager", "member", "admin"])(
  "restricted %s observes read-only grants on every item write path",
  async (role) => {
    await run("UPDATE org_members SET role=? WHERE id=?", role, managerMember);
    const client = h.authenticated(manager.accessToken);
    const sync = await expectJson<{ ciphers: Cipher[] }>(
      await client.request("/api/sync"),
    );
    expect(sync.ciphers.find((c) => c.id === shared)).toMatchObject({
      edit: false,
      viewPassword: false,
    });
    expect(
      await expectJson(await client.request(`/api/ciphers/${shared}`)),
    ).toMatchObject({ edit: false, viewPassword: false });
    for (const response of [
      await client.json(`/api/ciphers/${shared}`, itemBody(), {
        method: "PUT",
      }),
      await client.request(`/api/ciphers/${shared}`, { method: "DELETE" }),
      await client.json(
        `/api/ciphers/${shared}/collections`,
        { collectionIds: [hidden] },
        { method: "PUT" },
      ),
      await client.json("/api/ciphers", {
        ...itemBody(),
        collectionIds: [allowed],
      }),
      await client.json(
        `/api/ciphers/${manager.cipherId}/share`,
        { cipher: itemBody(), collectionIds: [allowed] },
        { method: "PUT" },
      ),
      await client.json("/api/ciphers/bulk-collections", {
        organizationId: org,
        cipherIds: [shared],
        collectionIds: [hidden],
        removeCollections: false,
      }),
    ])
      expect(response.status).toBe(403);
    expect(
      (await client.request(`/api/ciphers/${target.cipherId}`)).status,
    ).toBe(404);
  },
);

test.each(["collections", "collections_v2"])(
  "removing the last visible collection through %s reports success, not a conflict",
  async (endpoint) => {
    await run(
      "UPDATE collection_members SET read_only=0, hide_passwords=0 WHERE collection_id=? AND org_member_id=?",
      allowed,
      managerMember,
    );
    const client = h.authenticated(manager.accessToken);
    const response = await client.json(
      `/api/ciphers/${shared}/${endpoint}`,
      { collectionIds: [] },
      { method: "PUT" },
    );
    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({
      unavailable: true,
      cipher: null,
    });
    const links = await h.database
      .prepare("SELECT collection_id FROM cipher_collections WHERE cipher_id=?")
      .bind(shared)
      .all<{ collection_id: string }>();
    expect(links.results).toHaveLength(0);
    expect((await client.request(`/api/ciphers/${shared}`)).status).toBe(404);
  },
);

test("restricted managers cannot administer even assigned collection structure", async () => {
  const client = h.authenticated(manager.accessToken);
  expect(
    (
      await client.json(`/api/organizations/${org}/collections`, {
        name: "new-collection",
      })
    ).status,
  ).toBe(403);
  for (const id of [allowed, hidden]) {
    expect(
      (
        await client.json(
          `/api/organizations/${org}/collections/${id}`,
          { name: "renamed" },
          { method: "PUT" },
        )
      ).status,
    ).toBe(403);
    expect(
      (
        await client.request(`/api/organizations/${org}/collections/${id}`, {
          method: "DELETE",
        })
      ).status,
    ).toBe(403);
  }
});

test("unrestricted managers can manage collections and write items", async () => {
  await run("UPDATE org_members SET access_all=1 WHERE id=?", managerMember);
  const client = h.authenticated(manager.accessToken);
  expect(
    (
      await client.json(`/api/organizations/${org}/collections`, {
        name: "new-collection",
      })
    ).status,
  ).toBe(201);
  expect(
    (
      await client.json(
        `/api/organizations/${org}/collections/${hidden}`,
        { name: "renamed" },
        { method: "PUT" },
      )
    ).status,
  ).toBe(200);
  expect(
    (
      await client.request(`/api/organizations/${org}/collections/${hidden}`, {
        method: "DELETE",
      })
    ).status,
  ).toBe(204);
  expect(
    (await client.json(`/api/ciphers/${shared}`, itemBody(), { method: "PUT" }))
      .status,
  ).toBe(200);
});

test("hidden-password grants survive item mutation responses", async () => {
  await run("UPDATE org_members SET role='member' WHERE id=?", managerMember);
  await run(
    "UPDATE collection_members SET read_only=0 WHERE org_member_id=?",
    managerMember,
  );
  const client = h.authenticated(manager.accessToken);
  const check = async (response: Response) =>
    expect(await expectJson<Cipher>(response)).toMatchObject({
      edit: true,
      viewPassword: false,
    });
  await check(
    await client.json(`/api/ciphers/${shared}`, itemBody(), { method: "PUT" }),
  );
  await check(
    await client.json("/api/ciphers", {
      ...itemBody(),
      collectionIds: [allowed],
    }),
  );
  await check(
    await client.json(
      `/api/ciphers/${shared}/partial`,
      { folderId: null, favorite: true },
      { method: "PUT" },
    ),
  );
  for (const operation of ["archive", "unarchive"])
    await check(
      await client.request(`/api/ciphers/${shared}/${operation}`, {
        method: "PUT",
      }),
    );
  expect(
    (await client.request(`/api/ciphers/${shared}/delete`, { method: "PUT" }))
      .status,
  ).toBe(200);
  await check(
    await client.request(`/api/ciphers/${shared}/restore`, { method: "PUT" }),
  );
  await check(
    await client.json(
      `/api/ciphers/${manager.cipherId}/share`,
      { cipher: itemBody(), collectionIds: [allowed] },
      { method: "PUT" },
    ),
  );
});

async function attachment(
  cipherId = owner.cipherId,
  key: string | null = "old-personal-key",
  fileName = "old-personal-name",
) {
  const id = crypto.randomUUID();
  await run(
    "INSERT INTO attachments (id,cipher_id,file_name,size,size_name,key,created_at) VALUES (?,?,?,1,'1 B',?,1)",
    id,
    cipherId,
    fileName,
    key,
  );
  return id;
}
const metadata = { fileName: "org-encrypted-filename", key: "org-wrapped-key" };

test("an attachment upgrade only removes the original while its replacement is published", async () => {
  const original = await attachment(owner.cipherId, null);
  const replacement = await attachment();
  const foreign = await attachment(target.cipherId);
  await run(
    "UPDATE attachments SET storage_key = 'foreign-published' WHERE id = ?",
    foreign,
  );
  const client = h.authenticated(owner.accessToken);
  const finish = (replacementId: string) =>
    client.request(
      `/api/ciphers/${owner.cipherId}/attachment/${original}?replacementId=${replacementId}`,
      { method: "DELETE" },
    );
  for (const id of [crypto.randomUUID(), original, foreign, replacement]) {
    expect((await finish(id)).status).toBe(409);
    expect(
      await h.database
        .prepare("SELECT deleted_at FROM attachments WHERE id = ?")
        .bind(original)
        .first(),
    ).toEqual({ deleted_at: null });
  }

  await run(
    "UPDATE attachments SET storage_key = 'published' WHERE id = ?",
    replacement,
  );
  const result = await expectJson<{ cipher: Cipher }>(await finish(replacement));
  expect(result.cipher.attachments?.map(({ id }) => id)).toEqual([replacement]);
});

async function share(bulk: boolean, cipher: Record<string, unknown>) {
  const client = h.authenticated(owner.accessToken);
  return bulk
    ? client.json(
        "/api/ciphers/share",
        {
          ciphers: [{ ...cipher, id: owner.cipherId }],
          collectionIds: [allowed],
        },
        { method: "PUT" },
      )
    : client.json(
        `/api/ciphers/${owner.cipherId}/share`,
        { cipher, collectionIds: [allowed] },
        { method: "PUT" },
      );
}

test.each([false, true])(
  "pending attachment uploads block sharing until they expire (bulk=%s)",
  async (bulk) => {
    await run(
      "INSERT INTO attachment_uploads (id,cipher_id,file_name,size,key,created_at,expires_at) VALUES (?,?,'upload-name',1,'upload-key',1,9999999999999)",
      crypto.randomUUID(),
      owner.cipherId,
    );
    expect((await share(bulk, itemBody())).status).toBe(409);
    expect(
      await h.database
        .prepare("SELECT org_id FROM ciphers WHERE id=?")
        .bind(owner.cipherId)
        .first(),
    ).toMatchObject({ org_id: null });
    await run(
      "UPDATE attachment_uploads SET expires_at = 2 WHERE cipher_id = ?",
      owner.cipherId,
    );
    expect((await share(bulk, itemBody())).status).toBe(200);
  },
);

test.each([false, true])(
  "sharing (bulk=%s) requires upgrading attachments encrypted by the personal vault key",
  async (bulk) => {
    await run(
      "UPDATE ciphers SET key = ? WHERE id = ?",
      "wrapped-item-key",
      owner.cipherId,
    );
    const id = await attachment(owner.cipherId, null);
    const response = await share(bulk, {
      ...itemBody(),
      key: "rewrapped-item-key",
      attachments2: { [id]: metadata },
    });
    expect(response.status).toBe(400);
    expect(await response.text()).toContain("Upgrade legacy attachments");
    expect(
      await h.database
        .prepare("SELECT org_id FROM ciphers WHERE id = ?")
        .bind(owner.cipherId)
        .first(),
    ).toMatchObject({ org_id: null });
    expect(
      await h.database
        .prepare("SELECT key, file_name FROM attachments WHERE id = ?")
        .bind(id)
        .first(),
    ).toEqual({ key: null, file_name: "old-personal-name" });
  },
);

test.each([false, true])(
  "sharing (bulk=%s) persists attachment metadata without echoing request-only fields",
  async (bulk) => {
    const id = await attachment();
    await run(
      `INSERT INTO collection_members (collection_id,org_member_id,org_id,read_only,hide_passwords)
       SELECT ?, id, org_id, 0, 0 FROM org_members WHERE user_id=? AND org_id=?`,
      hidden,
      owner.userId,
      org,
    );
    expect(
      (await share(bulk, { ...itemBody(), attachments2: { [id]: metadata } }))
        .status,
    ).toBe(200);
    const saved = await expectJson<Cipher>(
      await h
        .authenticated(owner.accessToken)
        .request(`/api/ciphers/${owner.cipherId}`),
    );
    expect(saved.attachments).toContainEqual(
      expect.objectContaining({ id, ...metadata }),
    );
    expect(saved).not.toHaveProperty("attachments2");
  },
);

test.each([false, true])(
  "sharing (bulk=%s) refuses missing attachment rewraps and foreign attachment IDs",
  async (bulk) => {
    const id = await attachment();
    const foreign = await attachment(target.cipherId);
    for (const attachments2 of [
      undefined,
      { [foreign]: metadata },
      { [id]: metadata, [foreign]: metadata },
    ]) {
      expect((await share(bulk, { ...itemBody(), attachments2 })).status).toBe(
        400,
      );
      expect(
        await h.database
          .prepare("SELECT org_id FROM ciphers WHERE id=?")
          .bind(owner.cipherId)
          .first(),
      ).toMatchObject({ org_id: null });
    }
    expect(
      await h.database
        .prepare("SELECT key FROM attachments WHERE id=?")
        .bind(foreign)
        .first(),
    ).toMatchObject({ key: "old-personal-key" });
  },
);

test.each([false, true])(
  "attachment failure rolls back sharing (bulk=%s)",
  async (bulk) => {
    const id = await attachment();
    await h.database.exec(
      "CREATE TRIGGER fail_sharing_attachment BEFORE UPDATE ON attachments BEGIN SELECT RAISE(ABORT, 'test attachment failure'); END;",
    );
    try {
      expect(
        (await share(bulk, { ...itemBody(), attachments2: { [id]: metadata } }))
          .status,
      ).toBe(500);
      expect(
        await h.database
          .prepare("SELECT org_id FROM ciphers WHERE id=?")
          .bind(owner.cipherId)
          .first(),
      ).toMatchObject({ org_id: null });
      expect(
        await h.database
          .prepare("SELECT key FROM attachments WHERE id=?")
          .bind(id)
          .first(),
      ).toMatchObject({ key: "old-personal-key" });
      expect(
        await h.database
          .prepare("SELECT * FROM cipher_collections WHERE cipher_id=?")
          .bind(owner.cipherId)
          .first(),
      ).toBeNull();
    } finally {
      await h.database.exec("DROP TRIGGER fail_sharing_attachment");
    }
  },
);

// Real Bitwarden type-2 EncStrings: sharing must retain a decryptable attachment
// key and filename under the destination owner key, not just return HTTP 200.
function encrypt(bytes: Buffer, key: Buffer) {
  const iv = randomBytes(16);
  const cipher = createCipheriv("aes-256-cbc", key.subarray(0, 32), iv);
  const data = Buffer.concat([cipher.update(bytes), cipher.final()]);
  const mac = createHmac("sha256", key.subarray(32))
    .update(Buffer.concat([iv, data]))
    .digest();
  return `2.${iv.toString("base64")}|${data.toString("base64")}|${mac.toString("base64")}`;
}
function decrypt(value: string, key: Buffer) {
  const [iv, data, mac] = value
    .slice(2)
    .split("|")
    .map((part) => Buffer.from(part, "base64"));
  expect(
    createHmac("sha256", key.subarray(32))
      .update(Buffer.concat([iv, data]))
      .digest(),
  ).toEqual(mac);
  const cipher = createDecipheriv("aes-256-cbc", key.subarray(0, 32), iv);
  return Buffer.concat([cipher.update(data), cipher.final()]);
}
test("shared attachment metadata decrypts with the organization key", async () => {
  const personalKey = randomBytes(64),
    orgKey = randomBytes(64),
    fileKey = randomBytes(64);
  const fileName = Buffer.from("test.txt");
  const id = await attachment(
    owner.cipherId,
    encrypt(fileKey, personalKey),
    encrypt(fileName, personalKey),
  );
  const result = await expectJson<Cipher>(
    await share(false, {
      ...itemBody(),
      attachments2: {
        [id]: {
          key: encrypt(fileKey, orgKey),
          fileName: encrypt(fileName, orgKey),
        },
      },
    }),
  );
  expect(decrypt(result.attachments[0].key, orgKey)).toEqual(fileKey);
  expect(decrypt(result.attachments[0].fileName, orgKey)).toEqual(fileName);
});

test("membership changes notify the affected account including after removal", async () => {
  const publish = vi.spyOn(h.bindings.REALTIME, "getByName");
  const native = vi
    .spyOn(pushRelay, "publishPushOrganizationKeys")
    .mockResolvedValue(true);
  const client = h.authenticated(owner.accessToken);
  const added = await expectJson<{ id: string }>(
    await client.json(memberPath(), inviteBody()),
    201,
  );
  expect(publish).toHaveBeenCalledWith(target.userId);
  expect(native.mock.calls.map((call) => call[1])).toEqual([target.userId]);
  publish.mockClear();
  native.mockClear();
  expect(
    (
      await client.json(
        `${memberPath()}/${added.id}`,
        {
          role: "member",
          accessAll: false,
          collections: [{ id: allowed, readOnly: true, hidePasswords: true }],
        },
        { method: "PUT" },
      )
    ).status,
  ).toBe(200);
  expect(publish).toHaveBeenCalledWith(target.userId);
  expect(native.mock.calls.map((call) => call[1])).toEqual([target.userId]);
  publish.mockClear();
  native.mockClear();
  expect(
    (await client.request(`${memberPath()}/${added.id}`, { method: "DELETE" }))
      .status,
  ).toBe(204);
  expect(publish).toHaveBeenCalledWith(target.userId);
  expect(native.mock.calls.map((call) => call[1])).toEqual([target.userId]);
  const removed = h.authenticated(target.accessToken);
  expect((await removed.request(`/api/ciphers/${shared}`)).status).toBe(404);
  const sync = await expectJson<{
    profile: { organizations: { id: string }[] };
    ciphers: Cipher[];
  }>(await removed.request("/api/sync"));
  expect(sync.profile.organizations.some((item) => item.id === org)).toBe(
    false,
  );
  expect(sync.ciphers.some((item) => item.id === shared)).toBe(false);
  publish.mockClear();
  native.mockClear();
  expect(
    (await client.request(`${memberPath()}/${added.id}`, { method: "DELETE" }))
      .status,
  ).toBe(404);
  expect(publish).not.toHaveBeenCalled();
  expect(native).not.toHaveBeenCalled();
});
