import type { D1Migration } from "@cloudflare/vitest-pool-workers";
import { env } from "cloudflare:workers";
import { applyD1Migrations, runInDurableObject, SELF } from "cloudflare:test";
import { beforeAll, describe, expect, it } from "vitest";
import { VaultRealtime } from "./durable-objects/vault-realtime";
import { createDatabase } from "./middleware/db";
import { issueIdentitySession } from "./services/identity-session";
import {
  publishAccountKeyUpgradeNotification,
  publishAccountSettingsChange,
  publishDeviceLogoutNotification,
  publishLogoutNotification,
  publishVaultChange,
  REALTIME_SESSION_HEADERS,
} from "./services/realtime";
import {
  SIGNALR_JSON_PING,
  SIGNALR_MESSAGEPACK_PING,
  SIGNALR_RECORD_SEPARATOR,
} from "./services/signalr";
import { createJWT } from "./utils/jwt";

declare global {
  namespace Cloudflare {
    interface Env {
      TEST_MIGRATIONS: D1Migration[];
    }
  }
}

beforeAll(async () => {
  await applyD1Migrations(env.DB, env.TEST_MIGRATIONS);
});

describe("production Worker bindings", () => {
  it("delivers an approved device-login request only to its anonymous SignalR room", async () => {
    const userId = crypto.randomUUID();
    const email = `${userId}@example.test`;
    const requestId = crypto.randomUUID();
    const deniedId = crypto.randomUUID();
    const timestamp = Math.floor(Date.now() / 1000);
    await env.DB.batch([
      env.DB.prepare(
        "INSERT INTO users (id,email,master_password_hash,key,kdf_type,kdf_iterations,security_stamp,created_at,updated_at) VALUES (?,?,?,?,0,600000,?,?,?)",
      ).bind(userId, email, "hash", "vault-key", "stamp", timestamp, timestamp),
      env.DB.prepare(
        "INSERT INTO devices (id,user_id,device_identifier,name,type,created_at,updated_at) VALUES (?,?,'approver','Test Device',0,?,?)",
      ).bind(crypto.randomUUID(), userId, timestamp, timestamp),
      ...[requestId, deniedId].map((id) =>
        env.DB.prepare(
          "INSERT INTO auth_requests (id,user_id,type,request_device_identifier,request_device_type,access_code_hash,public_key,creation_date) VALUES (?,?,0,?,0,?,?,?)",
        ).bind(id, userId, id, "access-code-hash", "public-key", timestamp),
      ),
    ]);
    const token = await createJWT(
      { sub: userId, email, name: null, sstamp: "stamp" },
      env.JWT_SECRET,
    );
    const decide = (id: string, approved: boolean) =>
      SELF.fetch(`https://example.test/api/auth-requests/${id}`, {
        method: "PUT",
        headers: {
          Authorization: `Bearer ${token}`,
          "content-type": "application/json",
        },
        body: JSON.stringify({
          requestApproved: approved,
          deviceIdentifier: "approver",
          key: "wrapped-key",
        }),
      });
    const connect = (id: string) =>
      SELF.fetch(
        `https://example.test/notifications/anonymous-hub?Token=${id}`,
        { headers: { Upgrade: "websocket", "CF-Connecting-IP": "192.0.2.15" } },
      );
    const nextMessage = (socket: WebSocket) =>
      new Promise<MessageEvent>((resolve) =>
        socket.addEventListener("message", resolve, { once: true }),
      );
    const opened: WebSocket[] = [];
    const open = async (id: string) => {
      const response = await connect(id);
      expect(response.status).toBe(101);
      if (!response.webSocket) throw new Error("Missing WebSocket");
      response.webSocket.binaryType = "arraybuffer";
      response.webSocket.accept();
      opened.push(response.webSocket);
      return response.webSocket;
    };
    const handshake = (socket: WebSocket, protocol: "json" | "messagepack") =>
      socket.send(
        `${JSON.stringify({ protocol, version: 1 })}${SIGNALR_RECORD_SEPARATOR}`,
      );
    expect((await connect(crypto.randomUUID())).status).toBe(404);
    try {
      const requester = await open(requestId);
      const denied = await open(deniedId);
      for (const socket of [requester, denied]) {
        const ack = nextMessage(socket);
        handshake(socket, "json");
        await ack;
      }
      const notification = nextMessage(requester);
      expect((await decide(requestId, true)).status).toBe(200);
      expect(
        JSON.parse(String((await notification).data).slice(0, -1)),
      ).toEqual({
        type: 1,
        target: "AuthRequestResponseRecieved",
        arguments: [
          {
            Type: 16,
            UserId: userId,
            Payload: { Id: requestId, UserId: userId },
          },
        ],
      });
      expect((await decide(deniedId, false)).status).toBe(200);
      const ping = nextMessage(denied);
      denied.send(SIGNALR_JSON_PING);
      expect((await ping).data).toBe(SIGNALR_JSON_PING);

      const late = await open(requestId);
      const handshakeAndApproval = new Promise<MessageEvent[]>((resolve) => {
        const messages: MessageEvent[] = [];
        late.addEventListener("message", (event) => {
          messages.push(event);
          if (messages.length === 2) resolve(messages);
        });
      });
      handshake(late, "messagepack");
      const [, approval] = await handshakeAndApproval;
      const frame = new TextDecoder().decode(approval.data as ArrayBuffer);
      expect(frame).toContain("AuthRequestResponseRecieved");
      expect(frame).toContain(requestId);
      expect(frame).not.toContain("wrapped-key");
      const binaryPing = nextMessage(late);
      late.send(SIGNALR_MESSAGEPACK_PING);
      expect(new Uint8Array((await binaryPing).data as ArrayBuffer)).toEqual(
        SIGNALR_MESSAGEPACK_PING,
      );
    } finally {
      for (const socket of opened) socket.close();
    }
  });

  it("applies the real D1 migrations", async () => {
    const schema = await env.DB.prepare("PRAGMA table_info(attachments)").all<{
      name: string;
    }>();
    expect(schema.results.some((column) => column.name === "storage_key")).toBe(
      true,
    );
  });

  it("reports a new device once when D1 commits concurrent logins", async () => {
    const userId = crypto.randomUUID();
    const timestamp = Math.floor(Date.now() / 1000);
    const { db, dialect } = await createDatabase(env.DB);
    try {
      const user = await db
        .insertInto("users")
        .values({
          id: userId,
          email: `${userId}@example.test`,
          master_password_hash: "synthetic-hash",
          key: "vault-key",
          kdf_type: 0,
          kdf_iterations: 600000,
          security_stamp: crypto.randomUUID(),
          created_at: timestamp,
          updated_at: timestamp,
        })
        .returningAll()
        .executeTakeFirstOrThrow();
      const device = {
        identifier: crypto.randomUUID(),
        name: "Test Device",
        type: 14,
      };
      const login = () =>
        issueIdentitySession({
          db,
          dialect,
          user,
          device,
          jwtSecret: env.JWT_SECRET,
        });
      const sessions = await Promise.all([login(), login()]);
      expect(sessions.filter((session) => session !== null)).toHaveLength(2);
      expect(
        sessions.filter((session) => session?.registeredDevice),
      ).toHaveLength(1);
      expect((await login())?.registeredDevice).toBe(false);
    } finally {
      await db.destroy();
    }
  });

  it("enforces structural ownership and device lifecycle constraints", async () => {
    const suffix = crypto.randomUUID();
    const userId = `user-${suffix}`;
    const orgA = `org-a-${suffix}`;
    const orgB = `org-b-${suffix}`;
    const memberA = `member-a-${suffix}`;
    const collectionA = `collection-a-${suffix}`;
    const collectionB = `collection-b-${suffix}`;
    const cipherA = `cipher-a-${suffix}`;
    const deviceId = `device-${suffix}`;
    const timestamp = Math.floor(Date.now() / 1000);
    await env.DB.batch([
      env.DB.prepare(
        "INSERT INTO users (id,email,master_password_hash,key,kdf_type,kdf_iterations,security_stamp,created_at,updated_at) VALUES (?,?,?,?,0,600000,?,?,?)",
      ).bind(
        userId,
        `${suffix}@example.test`,
        "hash",
        "key",
        "stamp",
        timestamp,
        timestamp,
      ),
      env.DB.prepare(
        "INSERT INTO organizations (id,name,created_at,updated_at) VALUES (?,?,?,?)",
      ).bind(orgA, "A", timestamp, timestamp),
      env.DB.prepare(
        "INSERT INTO organizations (id,name,created_at,updated_at) VALUES (?,?,?,?)",
      ).bind(orgB, "B", timestamp, timestamp),
    ]);
    await env.DB.batch([
      env.DB.prepare(
        "INSERT INTO org_members (id,org_id,email,created_at,updated_at) VALUES (?,?,?,?,?)",
      ).bind(memberA, orgA, `${suffix}@example.test`, timestamp, timestamp),
      env.DB.prepare(
        "INSERT INTO collections (id,org_id,name,created_at,updated_at) VALUES (?,?,?,?,?)",
      ).bind(collectionA, orgA, "A", timestamp, timestamp),
      env.DB.prepare(
        "INSERT INTO collections (id,org_id,name,created_at,updated_at) VALUES (?,?,?,?,?)",
      ).bind(collectionB, orgB, "B", timestamp, timestamp),
      env.DB.prepare(
        "INSERT INTO ciphers (id,org_id,type,name,data,created_at,updated_at) VALUES (?,?,1,?,'{}',?,?)",
      ).bind(cipherA, orgA, "cipher", timestamp, timestamp),
      env.DB.prepare(
        "INSERT INTO devices (id,user_id,device_identifier,name,type,created_at,updated_at) VALUES (?,?,?,?,0,?,?)",
      ).bind(
        crypto.randomUUID(),
        userId,
        deviceId,
        "device",
        timestamp,
        timestamp,
      ),
    ]);

    await expect(
      env.DB.prepare(
        "INSERT INTO collection_members (collection_id,org_member_id,org_id) VALUES (?,?,?)",
      )
        .bind(collectionB, memberA, orgB)
        .run(),
    ).rejects.toThrow();
    await expect(
      env.DB.prepare(
        "INSERT INTO cipher_collections (cipher_id,collection_id,org_id) VALUES (?,?,?)",
      )
        .bind(cipherA, collectionB, orgB)
        .run(),
    ).rejects.toThrow();
    await expect(
      env.DB.prepare(
        "INSERT INTO attachments (id,cipher_id,file_name,size,size_name,created_at) VALUES (?,?,?,?,?,?)",
      )
        .bind(`attachment-${suffix}`, cipherA, "file", -1, "-1 B", timestamp)
        .run(),
    ).rejects.toThrow();
    await expect(
      env.DB.prepare(
        "INSERT INTO invites (code,code_encrypted,email,created_by,expires_at,status,created_at,updated_at) VALUES (?,?,?,?,?,'active',?,?)",
      )
        .bind(
          `invite-${suffix}`,
          '{"v":1,"iv":"iv","data":"data"}',
          `UPPER-${suffix}@example.test`,
          userId,
          timestamp + 60,
          timestamp,
          timestamp,
        )
        .run(),
    ).rejects.toThrow();

    await env.DB.batch([
      env.DB.prepare(
        "INSERT INTO refresh_tokens (token,user_id,expires_at,device_identifier) VALUES (?,?,?,?)",
      ).bind(`refresh-${suffix}`, userId, timestamp + 60, deviceId),
      env.DB.prepare(
        "INSERT INTO device_trust_tokens (token,user_id,device_identifier,expires_at) VALUES (?,?,?,?)",
      ).bind(`trust-${suffix}`, userId, deviceId, timestamp + 60),
    ]);
    await env.DB.prepare(
      "DELETE FROM devices WHERE user_id = ? AND device_identifier = ?",
    )
      .bind(userId, deviceId)
      .run();
    const remainingTokens = await env.DB.prepare(
      "SELECT (SELECT COUNT(*) FROM refresh_tokens WHERE user_id = ?) + (SELECT COUNT(*) FROM device_trust_tokens WHERE user_id = ?) AS count",
    )
      .bind(userId, userId)
      .first<{ count: number }>();
    expect(remainingTokens?.count).toBe(0);
  });

  it("streams a signed attachment from R2 and denies it after device revocation", async () => {
    const userId = crypto.randomUUID();
    const cipherId = crypto.randomUUID();
    const attachmentId = crypto.randomUUID();
    const deviceId = crypto.randomUUID();
    const email = `${userId}@example.test`;
    const key = `platform-test/${crypto.randomUUID()}`;
    const expected = new Uint8Array([0, 1, 2, 253, 254, 255]);
    await env.DB.batch([
      env.DB.prepare(
        "INSERT INTO users (id,email,master_password_hash,key,kdf_type,kdf_iterations,security_stamp,created_at,updated_at) VALUES (?,?,?,?,0,600000,'account-stamp',1,1)",
      ).bind(userId, email, "hash", "vault-key"),
      env.DB.prepare(
        "INSERT INTO devices (id,user_id,device_identifier,name,type,session_stamp,created_at,updated_at) VALUES (?,?,?,'Test device',0,'device-stamp',1,1)",
      ).bind(deviceId, userId, deviceId),
      env.DB.prepare(
        "INSERT INTO ciphers (id,user_id,type,name,data,created_at,updated_at) VALUES (?,?,1,'encrypted-item','{}',1,1)",
      ).bind(cipherId, userId),
      env.DB.prepare(
        "INSERT INTO attachments (id,cipher_id,file_name,size,size_name,storage_key,created_at) VALUES (?,?,?,?,'6 B',?,1)",
      ).bind(
        attachmentId,
        cipherId,
        "encrypted-file-name",
        expected.length,
        key,
      ),
    ]);
    const token = await createJWT(
      {
        sub: userId,
        email,
        name: null,
        sstamp: "account-stamp",
        did: deviceId,
        dstamp: "device-stamp",
      },
      env.JWT_SECRET,
    );
    await env.ATTACHMENTS_R2.put(key, expected);
    try {
      const metadata = await SELF.fetch(
        `https://example.test/api/ciphers/${cipherId}/attachment/${attachmentId}`,
        { headers: { Authorization: `Bearer ${token}` } },
      );
      expect(metadata.status).toBe(200);
      const { url } = await metadata.json<{ url: string }>();
      const response = await SELF.fetch(url);
      expect(response.status).toBe(200);
      expect(response.headers.get("Cache-Control")).toBe("private, no-store");
      expect(new Uint8Array(await response.arrayBuffer())).toEqual(expected);

      await env.DB.prepare("DELETE FROM devices WHERE id = ?")
        .bind(deviceId)
        .run();
      expect((await SELF.fetch(url)).status).toBe(404);
      expect(await env.ATTACHMENTS_R2.head(key)).not.toBeNull();
    } finally {
      await env.ATTACHMENTS_R2.delete(key);
    }
  });

  it("instantiates the deployed Durable Object class", async () => {
    const stub = env.REALTIME.getByName(`platform-test-${crypto.randomUUID()}`);
    const isCurrentClass = await runInDurableObject(
      stub,
      (instance: VaultRealtime) => instance instanceof VaultRealtime,
    );
    expect(isCurrentClass).toBe(true);
  });

  it("closes only the removed device session and rejects it when it reconnects", async () => {
    const userId = crypto.randomUUID();
    const accountStamp = "account-stamp";
    const removedDevice = "removed-device";
    const otherDevice = "other-device";
    await env.DB.prepare(
      "INSERT INTO users (id,email,master_password_hash,key,kdf_type,kdf_iterations,security_stamp,created_at,updated_at) VALUES (?,?,?,?,0,600000,?,1,1)",
    )
      .bind(userId, `${userId}@example.test`, "hash", "key", accountStamp)
      .run();
    for (const identifier of [removedDevice, otherDevice]) {
      await env.DB.prepare(
        "INSERT INTO devices (id,user_id,device_identifier,name,type,session_stamp,created_at,updated_at) VALUES (?,?,?,?,0,'old-stamp',1,1)",
      )
        .bind(crypto.randomUUID(), userId, identifier, identifier)
        .run();
    }
    const stub = env.REALTIME.getByName(userId);
    const connect = (identifier: string, stamp: string, protocol = "native") =>
      stub.fetch(`https://realtime.internal/?edgewarden_protocol=${protocol}`, {
        headers: {
          Upgrade: "websocket",
          [REALTIME_SESSION_HEADERS.userId]: userId,
          [REALTIME_SESSION_HEADERS.securityStamp]: accountStamp,
          [REALTIME_SESSION_HEADERS.deviceIdentifier]: identifier,
          [REALTIME_SESSION_HEADERS.deviceStamp]: stamp,
        },
      });
    const open = async (
      identifier: string,
      stamp: string,
      protocol?: string,
    ) => {
      const response = await connect(identifier, stamp, protocol);
      expect(response.status).toBe(101);
      if (!response.webSocket) throw new Error("Missing WebSocket");
      response.webSocket.accept();
      return response.webSocket;
    };
    const nextMessage = (socket: WebSocket) =>
      new Promise<MessageEvent>((resolve) =>
        socket.addEventListener("message", resolve, { once: true }),
      );
    const removed = await open(removedDevice, "old-stamp");
    const signalr = await open(removedDevice, "old-stamp", "signalr");
    const handshake = nextMessage(signalr);
    signalr.send(`{"protocol":"json","version":1}${SIGNALR_RECORD_SEPARATOR}`);
    await handshake;
    const other = await open(otherDevice, "old-stamp");
    await env.DB.prepare(
      "UPDATE devices SET session_stamp = 'new-stamp' WHERE user_id = ? AND device_identifier = ?",
    )
      .bind(userId, removedDevice)
      .run();
    expect((await connect(removedDevice, "old-stamp")).status).toBe(401);
    const renewed = await open(removedDevice, "new-stamp");
    try {
      const closed = new Promise<CloseEvent>((resolve) =>
        removed.addEventListener("close", resolve, { once: true }),
      );
      const logout = nextMessage(removed);
      const signalrLogout = nextMessage(signalr);
      await publishDeviceLogoutNotification(env, userId, [
        { identifier: removedDevice, stamp: "old-stamp" },
      ]);
      expect(JSON.parse(String((await logout).data))).toEqual({
        type: "logout",
        contextId: null,
      });
      expect(
        JSON.parse(String((await signalrLogout).data).slice(0, -1)),
      ).toMatchObject({
        target: "ReceiveMessage",
        arguments: [{ ContextId: null, Type: 11, Payload: { UserId: userId } }],
      });
      expect((await closed).code).toBe(1000);
      const otherMessage = nextMessage(other);
      const renewedMessage = nextMessage(renewed);
      await publishVaultChange(env, [userId], 4321);
      for (const message of await Promise.all([otherMessage, renewedMessage])) {
        expect(JSON.parse(String(message.data))).toMatchObject({
          type: "vault-revision",
          revisionDate: 4321,
        });
      }
    } finally {
      other.close();
      renewed.close();
    }
  });

  it("logs out revoked native and SignalR sockets without notifying a freshly authenticated socket", async () => {
    const userId = crypto.randomUUID();
    const stub = env.REALTIME.getByName(userId);
    const open = async (protocol: string, stamp: string) => {
      const response = await stub.fetch(
        `https://realtime.internal/?edgewarden_protocol=${protocol}`,
        {
          headers: {
            Upgrade: "websocket",
            "X-Edgewarden-Realtime-Stamp": stamp,
          },
        },
      );
      expect(response.status).toBe(101);
      if (!response.webSocket) throw new Error("Missing WebSocket");
      response.webSocket.accept();
      return response.webSocket;
    };
    const nextMessage = (socket: WebSocket) =>
      new Promise<MessageEvent>((resolve) =>
        socket.addEventListener("message", resolve, { once: true }),
      );
    const native = await open("native", "revoked-stamp");
    const signalr = await open("signalr", "revoked-stamp");
    const fresh = await open("native", "new-stamp");
    try {
      const handshake = nextMessage(signalr);
      signalr.send(
        `{"protocol":"json","version":1}${SIGNALR_RECORD_SEPARATOR}`,
      );
      await handshake;
      const settingsSignalR = nextMessage(signalr);
      const settingsNative = nextMessage(native);
      await publishAccountSettingsChange(env, userId, 1229);
      expect(
        JSON.parse(String((await settingsSignalR).data).slice(0, -1)),
      ).toMatchObject({
        target: "ReceiveMessage",
        arguments: [
          {
            ContextId: null,
            Type: 10,
            Payload: {
              UserId: userId,
              Date: new Date(1_229_000).toISOString(),
            },
          },
        ],
      });
      expect(JSON.parse(String((await settingsNative).data))).toMatchObject({
        type: "vault-revision",
        revisionDate: 1229,
        userId,
      });
      const folderDelete = nextMessage(signalr);
      const folderNative = nextMessage(native);
      await publishVaultChange(env, [userId], 1230, {
        resource: "folder",
        action: "delete",
        operation: "delete",
        id: "folder-id",
        resourceRevisionDate: "2026-12-07T00:00:00.000Z",
        contextId: "editing-device",
      });
      expect(
        JSON.parse(String((await folderDelete).data).slice(0, -1)),
      ).toMatchObject({
        target: "ReceiveMessage",
        arguments: [
          {
            ContextId: "editing-device",
            Type: 3,
            Payload: {
              Id: "folder-id",
              UserId: userId,
              RevisionDate: "2026-12-07T00:00:00.000Z",
            },
          },
        ],
      });
      expect(JSON.parse(String((await folderNative).data))).toEqual({
        type: "vault-revision",
        revisionDate: 1230,
        userId,
      });
      const sharedSignalR = nextMessage(signalr);
      const sharedNative = nextMessage(native);
      await publishVaultChange(env, [userId], 1232, {
        resource: "cipher",
        action: "upsert",
        operation: "update",
        id: "shared-cipher",
        organizationId: "organization-id",
        collectionIds: ["visible-collection"],
        contextId: "editing-device",
      });
      expect(
        JSON.parse(String((await sharedSignalR).data).slice(0, -1)),
      ).toMatchObject({
        target: "ReceiveMessage",
        arguments: [
          {
            ContextId: "editing-device",
            Type: 0,
            Payload: {
              Id: "shared-cipher",
              UserId: userId,
              OrganizationId: "organization-id",
              CollectionIds: ["visible-collection"],
            },
          },
        ],
      });
      expect(JSON.parse(String((await sharedNative).data))).toMatchObject({
        type: "vault-resource",
        resource: "cipher",
        id: "shared-cipher",
        organizationId: "organization-id",
        collectionIds: ["visible-collection"],
      });
      const upgradeSignalR = nextMessage(signalr);
      const upgradeNative = nextMessage(native);
      await publishAccountKeyUpgradeNotification(
        env,
        userId,
        1233,
        "source-device",
      );
      expect(
        JSON.parse(String((await upgradeSignalR).data).slice(0, -1)),
      ).toMatchObject({
        target: "ReceiveMessage",
        arguments: [
          {
            ContextId: "source-device",
            Type: 11,
            Payload: { UserId: userId, Reason: 1 },
          },
        ],
      });
      expect(JSON.parse(String((await upgradeNative).data))).toEqual({
        type: "vault-revision",
        revisionDate: 1233,
        userId,
      });
      expect(signalr.readyState).toBe(WebSocket.OPEN);
      expect(native.readyState).toBe(WebSocket.OPEN);
      const nativeMessage = nextMessage(native);
      const signalrMessage = nextMessage(signalr);
      const freshMessage = nextMessage(fresh);
      expect(
        await publishLogoutNotification(
          env,
          userId,
          "revoked-stamp",
          "source-device",
        ),
      ).toEqual({ delivered: 1, failed: 0 });
      expect(JSON.parse(String((await nativeMessage).data))).toEqual({
        type: "logout",
        contextId: "source-device",
      });
      expect(
        JSON.parse(String((await signalrMessage).data).slice(0, -1)),
      ).toMatchObject({
        target: "ReceiveMessage",
        arguments: [
          {
            ContextId: "source-device",
            Type: 11,
            Payload: { UserId: userId, Reason: null },
          },
        ],
      });
      await publishVaultChange(env, [userId], 1234);
      expect(JSON.parse(String((await freshMessage).data))).toEqual({
        type: "vault-revision",
        revisionDate: 1234,
        userId,
      });
    } finally {
      for (const socket of [native, signalr, fresh]) {
        if (socket.readyState === WebSocket.OPEN) socket.close(1000);
      }
    }
  });
});
