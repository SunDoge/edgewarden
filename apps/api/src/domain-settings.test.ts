import { afterAll, beforeAll, expect, test, vi } from "vitest";
import { D1Dialect } from "./services/db/d1-dialect";
import {
  type ApiTestHarness,
  createApiTestHarness,
  expectJson,
} from "./test-support/api-harness";
import { createBackupRestoreFixture } from "./test-support/backup-restore-fixture";

type Domains = {
  equivalentDomains: string[][];
  globalEquivalentDomains: { type: number; excluded: boolean }[];
};

let harness: ApiTestHarness;
beforeAll(async () => {
  harness = await createApiTestHarness({
    adminPassword: "domain-settings-bootstrap-fixture",
    jwtSecret: "domain-settings-jwt-test-secret-at-least-32",
    dataEncryptionSecret: "domain-settings-encryption-test-secret-at-least-32",
  });
});
afterAll(async () => harness?.dispose());

async function fixture() {
  const account = await createBackupRestoreFixture({
    database: harness.database,
    request: harness.request,
    masterPasswordHash: "domain-settings-fixture-password",
  });
  const client = harness.authenticated(account.accessToken);
  const path = "/api/settings/domains";
  return {
    account,
    put: (body: object) => client.json(path, body, { method: "PUT" }),
    read: async () => expectJson<Domains>(await client.request(path)),
    sync: async () =>
      (
        await expectJson<{ domains: Domains }>(
          await client.request("/api/sync"),
        )
      ).domains,
  };
}

const equivalentDomains = [["example.com", "example.net"]];
const excludedTypes = (domains: Domains) =>
  domains.globalEquivalentDomains
    .filter(({ excluded }) => excluded)
    .map(({ type }) => type);

test("accepts null to clear either equivalent-domain setting", async () => {
  const { put, read } = await fixture();
  expect(
    (await put({ equivalentDomains, excludedGlobalEquivalentDomains: [1] }))
      .status,
  ).toBe(200);
  expect((await put({ equivalentDomains: null })).status).toBe(200);
  const cleared = await read();
  expect(cleared.equivalentDomains).toEqual([]);
  expect(excludedTypes(cleared)).toEqual([1]);
  expect((await put({ excludedGlobalEquivalentDomains: null })).status).toBe(
    200,
  );
  expect(excludedTypes(await read())).toEqual([]);
});

test("saving the official settings response cannot turn global domains into custom rules", async () => {
  const { put, read, sync } = await fixture();
  const custom = [
    ["apple.com", "example.net"],
    ["example.net", "example.org"],
  ];
  const globalType = 1;
  const saved = await expectJson<Domains>(
    await put({ equivalentDomains: custom }),
  );
  const settings = await read();
  const matchingBefore = await sync();
  expect(matchingBefore.equivalentDomains.flat()).toContain("icloud.com");

  // The official settings page resubmits its custom groups when disabling a global rule.
  await expectJson<Domains>(
    await put({
      equivalentDomains: settings.equivalentDomains,
      excludedGlobalEquivalentDomains: [globalType],
    }),
  );
  const matchingAfter = await sync();
  expect(matchingAfter.equivalentDomains.flat()).not.toContain("icloud.com");
  expect(
    matchingAfter.globalEquivalentDomains.some(
      ({ type }) => type === globalType,
    ),
  ).toBe(false);
  expect(saved.equivalentDomains).toEqual(custom);
  expect(settings.equivalentDomains).toEqual(custom);
  expect((await read()).equivalentDomains).toEqual(custom);
});

test("returns editable groups for rows saved without extended custom domain settings", async () => {
  const { account, read } = await fixture();
  const groups = [["apple.com", "example.net"]];
  await harness.database
    .prepare(
      "INSERT INTO domain_settings (user_id, equivalent_domains, updated_at) VALUES (?, ?, ?)",
    )
    .bind(account.userId, JSON.stringify(groups), Math.floor(Date.now() / 1000))
    .run();
  expect((await read()).equivalentDomains).toEqual(groups);
});

test("concurrent partial updates to distinct domain settings are both saved", async () => {
  const { put, read } = await fixture();
  const executeBatch = D1Dialect.prototype.batch;
  const updateFirst = vi
    .spyOn(D1Dialect.prototype, "batch")
    .mockImplementationOnce(async function (this: D1Dialect, queries) {
      expect((await put({ excludedGlobalEquivalentDomains: [1] })).status).toBe(
        200,
      );
      return executeBatch.call(this, queries);
    });
  try {
    const response = await expectJson<Domains>(
      await put({ equivalentDomains }),
    );
    expect(updateFirst).toHaveBeenCalled();
    expect(response.equivalentDomains).toEqual(equivalentDomains);
    expect(excludedTypes(response)).toEqual([1]);
    expect(await read()).toEqual(response);
  } finally {
    updateFirst.mockRestore();
  }
});

test("a device revoked before commit cannot change domain settings or the sync revision", async () => {
  const { account, put } = await fixture();
  const { userId } = account;
  expect((await put({ equivalentDomains })).status).toBe(200);
  const snapshot = () =>
    harness.database
      .prepare(`SELECT domain_settings.*, user_revisions.revision_date
        FROM domain_settings JOIN user_revisions USING (user_id) WHERE user_id = ?`)
      .bind(userId)
      .first();
  const before = await snapshot();
  expect(before).toBeTruthy();
  const executeBatch = D1Dialect.prototype.batch;
  const revokeDevice = vi
    .spyOn(D1Dialect.prototype, "batch")
    .mockImplementationOnce(async function (this: D1Dialect, queries) {
      await harness.database
        .prepare("DELETE FROM devices WHERE user_id = ?")
        .bind(userId)
        .run();
      return executeBatch.call(this, queries);
    });
  try {
    const rejected = await put({ excludedGlobalEquivalentDomains: [1] });
    expect(revokeDevice).toHaveBeenCalled();
    expect(rejected.status).toBe(401);
    expect(await snapshot()).toEqual(before);
  } finally {
    revokeDevice.mockRestore();
  }
});
