import { afterAll, afterEach, beforeAll, expect, test, vi } from "vitest";
import { toAccessId } from "./services/sends/presentation";
import {
  type ApiTestHarness,
  createApiTestHarness,
  expectJson,
} from "./test-support/api-harness";
import { createBackupRestoreFixture } from "./test-support/backup-restore-fixture";

let h: ApiTestHarness;
beforeAll(async () => {
  h = await createApiTestHarness({
    adminPassword: "send-download-bootstrap",
    jwtSecret: "send-download-jwt-fixture-at-least-32",
    dataEncryptionSecret: "send-download-encryption-at-least-32",
  });
});
afterEach(() => vi.restoreAllMocks());
afterAll(async () => h?.dispose());

test.each([
  ["disabled", 404],
  ["password changed", 404],
  ["deleted", 404],
  ["send expired", 404],
  ["link expired", 401],
  ["limit lowered", 200],
] as const)(
  "checks the file Send before streaming when it is %s",
  async (change, status) => {
    const account = await createBackupRestoreFixture({
      database: h.database,
      request: h.request,
      masterPasswordHash: "send-download-test-fixture",
    });
    const id = crypto.randomUUID();
    const fileId = crypto.randomUUID();
    const objectKey = `sends/${id}/${fileId}`;
    const bytes = new Uint8Array([14, 23, 39]);
    const data = {
      id: fileId,
      size: String(bytes.length),
      fileName: "encrypted-file-name",
      validated: true,
    };
    const timestamp = Math.floor(Date.now() / 1000);
    h.r2Values.set(objectKey, bytes);
    await h.database
      .prepare(
        "INSERT INTO sends (id,user_id,type,name,data,key,created_at,updated_at,deletion_date,storage_key) VALUES (?,?,1,'encrypted-name',?,'encrypted-send-key',?,?,?,?)",
      )
      .bind(
        id,
        account.userId,
        JSON.stringify(data),
        timestamp,
        timestamp,
        timestamp + 86400,
        objectKey,
      )
      .run();
    const { access_token: token } = await expectJson<{ access_token: string }>(
      await h.request("/identity/connect/token", {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          grant_type: "send_access",
          client_id: "send",
          scope: "api.send.access",
          send_id: toAccessId(id),
        }),
      }),
    );
    const { url } = await expectJson<{ url: string }>(
      await h.request(`/api/sends/access/file/${fileId}`, {
        method: "POST",
        headers: { authorization: `Bearer ${token}` },
      }),
    );
    const client = h.authenticated(account.accessToken);
    const ownerPath = `/api/sends/${id}`;
    const changeOwnerSettings = async (settings: object) => {
      expect(
        (await client.json(ownerPath, settings, { method: "PUT" })).status,
      ).toBe(200);
    };
    const actions = {
      disabled: () => changeOwnerSettings({ disabled: true }),
      "password changed": () =>
        changeOwnerSettings({ authType: 1, password: "new-password" }),
      deleted: async () =>
        expect(
          (await client.request(ownerPath, { method: "DELETE" })).status,
        ).toBe(200),
      "send expired": () =>
        h.database
          .prepare("UPDATE sends SET expiration_date = ? WHERE id = ?")
          .bind(timestamp, id)
          .run(),
      "link expired": () => {
        const later = Date.now() + 12 * 60 * 60 * 1000;
        vi.spyOn(Date, "now").mockReturnValue(later);
      },
      "limit lowered": () => changeOwnerSettings({ maxAccessCount: 0 }),
    };
    const storage = h.bindings.ATTACHMENTS_R2;
    const get = storage.get.bind(storage);
    let stream: ReadableStream | undefined;
    vi.spyOn(storage, "get").mockImplementationOnce(async (key, options) => {
      const object = await get(key, options);
      if (!object || !("body" in object))
        throw new Error("Fixture object missing");
      stream = object.body;
      vi.spyOn(stream, "cancel");
      await actions[change]();
      return object;
    });

    const response = await h.request(url);
    expect(stream).toBeDefined();
    expect(response.status).toBe(status);
    if (status === 200) {
      expect(new Uint8Array(await response.arrayBuffer())).toEqual(bytes);
      expect(response.headers.get("Cache-Control")).toBe("private, no-store");
      expect(stream?.cancel).not.toHaveBeenCalled();
    } else {
      expect(stream?.cancel).toHaveBeenCalledOnce();
    }
    const record = await h.database
      .prepare("SELECT access_count FROM sends WHERE id = ?")
      .bind(id)
      .first<{ access_count: number }>();
    expect(record?.access_count).toBe(1);
  },
);
