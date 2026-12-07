import { DurableObject } from "cloudflare:workers";
import { createDatabase } from "../middleware/db";
import { verifySessionIdentity } from "../services/auth";
import { AUTH_REQUEST_TTL_SECONDS } from "../services/db/auth-requests";
import {
  KEY_ROTATION_LOGOUT_REASON,
  REALTIME_SESSION_HEADERS,
  type RealtimeMessage,
  type RevokedRealtimeDevice,
} from "../services/realtime";
import {
  encodeSignalRInvocation,
  encodeAuthRequestApproval,
  isSignalRMessagePackPing,
  parseSignalRHandshake,
  SIGNALR_HANDSHAKE_ACK,
  SIGNALR_JSON_PING,
  SIGNALR_MESSAGEPACK_PING,
  SIGNALR_AUTH_REQUEST,
  SIGNALR_LOGOUT,
  SIGNALR_SYNC_SETTINGS,
  SIGNALR_SYNC_VAULT,
  type SignalRProtocol,
  vaultResourceNotification,
} from "../services/signalr";
import { now } from "../utils/time";

type AnonymousAttachment = {
  client: "anonymous-signalr";
  id: string;
  expiresAt: number;
  handshakeComplete: boolean;
  protocol: SignalRProtocol;
  approvalSent: boolean;
};
type SocketAttachment = {
  securityStamp?: string | null;
  device?: RevokedRealtimeDevice;
} & (
  | { client: "edgewarden" }
  | {
      client: "signalr";
      handshakeComplete: boolean;
      protocol: SignalRProtocol;
    }
  | AnonymousAttachment
);

const AUTH_REQUEST_PING_INTERVAL_MS = 15_000;

export class VaultRealtime extends DurableObject<CloudflareBindings> {
  constructor(ctx: DurableObjectState, env: CloudflareBindings) {
    super(ctx, env);
    this.ctx.setWebSocketAutoResponse(
      new WebSocketRequestResponsePair(SIGNALR_JSON_PING, SIGNALR_JSON_PING),
    );
  }

  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    const anonymous = url.pathname.match(
      /^\/auth-request\/([0-9a-f-]+)\/(socket|approval)$/,
    );
    if (anonymous) {
      const [, id, operation] = anonymous;
      if (
        operation === "socket" &&
        request.headers.get("Upgrade")?.toLowerCase() === "websocket"
      )
        return this.connectAuthRequest(id);
      if (operation === "approval" && request.method === "POST") {
        if (this.ctx.getWebSockets().length) {
          const auth = await this.readAuthRequest(id);
          if (auth?.approved === 1) {
            for (const socket of this.ctx.getWebSockets())
              this.sendApproval(socket, id, auth.user_id);
          }
        }
        return new Response(null, { status: 204 });
      }
      return new Response("Not found", { status: 404 });
    }
    if (request.method === "POST" && url.pathname === "/broadcast") {
      const message = await request.json<RealtimeMessage>();
      const validVaultRevision =
        message.type === "vault-revision" &&
        Number.isFinite(message.revisionDate);
      const validAuthRequest =
        message.type === "auth-request" &&
        Boolean(message.authRequestId) &&
        Boolean(message.userId) &&
        Boolean(message.requestDeviceIdentifier);
      const validVaultResource =
        message.type === "vault-resource" &&
        ["cipher", "folder", "send"].includes(message.resource) &&
        ["upsert", "delete"].includes(message.action) &&
        (message.operation === undefined ||
          ["create", "update", "delete"].includes(message.operation)) &&
        Boolean(message.id) &&
        Number.isFinite(message.revisionDate);
      const validLogout =
        message.type === "logout" &&
        typeof message.userId === "string" &&
        Boolean(message.userId) &&
        typeof message.revokedSecurityStamp === "string" &&
        Boolean(message.revokedSecurityStamp) &&
        (message.contextId === null || typeof message.contextId === "string");
      const validDeviceLogout =
        message.type === "device-logout" &&
        typeof message.userId === "string" &&
        Boolean(message.userId) &&
        Array.isArray(message.devices) &&
        message.devices.length > 0 &&
        message.devices.every(
          (device) =>
            typeof device?.identifier === "string" &&
            Boolean(device.identifier) &&
            typeof device.stamp === "string" &&
            Boolean(device.stamp),
        );
      const validAccountKeyUpgrade =
        message.type === "account-key-upgrade" &&
        Boolean(message.userId) &&
        Number.isFinite(message.revisionDate) &&
        (message.contextId === null || typeof message.contextId === "string");
      if (
        !validVaultRevision &&
        !validVaultResource &&
        !validAuthRequest &&
        !validLogout &&
        !validDeviceLogout &&
        !validAccountKeyUpgrade
      ) {
        return new Response("Invalid realtime message", { status: 400 });
      }
      const encoded = JSON.stringify(
        message.type === "logout" || message.type === "device-logout"
          ? {
              type: "logout",
              contextId: message.type === "logout" ? message.contextId : null,
            }
          : message.type === "account-key-upgrade" ||
              (message.type === "vault-resource" &&
                message.resource === "folder" &&
                message.action === "delete")
            ? {
                type: "vault-revision",
                userId: message.userId,
                revisionDate: message.revisionDate,
              }
            : message,
      );
      for (const socket of this.ctx.getWebSockets()) {
        const attachment =
          (socket.deserializeAttachment() as SocketAttachment | null) ?? null;
        if (attachment?.client === "anonymous-signalr") continue;
        try {
          if (message.type === "logout" || message.type === "device-logout") {
            // Existing sockets may predate stamp tagging. Revoke those too,
            // without dropping connections authenticated after the change.
            if (message.type === "logout") {
              if (
                attachment?.securityStamp &&
                attachment.securityStamp !== message.revokedSecurityStamp
              )
                continue;
            } else {
              const device = attachment?.device;
              if (
                !device ||
                !message.devices.some(
                  (revoked) =>
                    revoked.identifier === device.identifier &&
                    revoked.stamp === device.stamp,
                )
              )
                continue;
            }
            if (attachment?.client !== "signalr") {
              socket.send(encoded);
            } else if (attachment.handshakeComplete) {
              socket.send(
                encodeSignalRInvocation(
                  attachment.protocol,
                  SIGNALR_LOGOUT,
                  { UserId: message.userId, Reason: null },
                  message.type === "logout" ? message.contextId : null,
                ),
              );
            }
            socket.close(1000, "Session revoked");
            continue;
          }
          if (attachment?.client === "signalr") {
            if (!attachment.handshakeComplete) continue;
            if (message.type === "account-key-upgrade") {
              socket.send(
                encodeSignalRInvocation(
                  attachment.protocol,
                  SIGNALR_LOGOUT,
                  {
                    UserId: message.userId,
                    Reason: KEY_ROTATION_LOGOUT_REASON,
                  },
                  message.contextId,
                ),
              );
            } else if (
              message.type === "vault-revision" ||
              message.type === "vault-resource"
            ) {
              const resource =
                message.type === "vault-resource" &&
                vaultResourceNotification(
                  message,
                  message.userId,
                  message.revisionDate,
                );
              socket.send(
                encodeSignalRInvocation(
                  attachment.protocol,
                  resource
                    ? resource.type
                    : message.type === "vault-revision" && message.syncSettings
                      ? SIGNALR_SYNC_SETTINGS
                      : SIGNALR_SYNC_VAULT,
                  resource
                    ? {
                        Id: resource.payload.id,
                        UserId: resource.payload.userId,
                        RevisionDate: resource.payload.revisionDate,
                        ...(message.type === "vault-resource" &&
                        message.resource === "cipher"
                          ? {
                              OrganizationId: resource.payload.organizationId,
                              CollectionIds: resource.payload.collectionIds,
                            }
                          : {}),
                      }
                    : {
                        UserId: message.userId,
                        Date: new Date(
                          message.revisionDate * 1000,
                        ).toISOString(),
                      },
                  message.type === "vault-resource" ? message.contextId : null,
                ),
              );
            } else {
              socket.send(
                encodeSignalRInvocation(
                  attachment.protocol,
                  SIGNALR_AUTH_REQUEST,
                  { UserId: message.userId, Id: message.authRequestId },
                  message.requestDeviceIdentifier,
                ),
              );
            }
          } else {
            socket.send(encoded);
          }
        } catch {
          socket.close(1011, "Broadcast failed");
        }
      }
      return new Response(null, { status: 204 });
    }

    if (request.headers.get("Upgrade")?.toLowerCase() !== "websocket") {
      return new Response("WebSocket upgrade required", { status: 426 });
    }
    // Serialize the final authorization check with logout broadcasts. If the
    // revocation commits during an upgrade, it either fails this check or
    // closes the socket immediately after it is accepted.
    return this.ctx.blockConcurrencyWhile(async () => {
      const userId = request.headers.get(REALTIME_SESSION_HEADERS.userId);
      const securityStamp = request.headers.get(
        REALTIME_SESSION_HEADERS.securityStamp,
      );
      const identifier = request.headers.get(
        REALTIME_SESSION_HEADERS.deviceIdentifier,
      );
      const stamp = request.headers.get(REALTIME_SESSION_HEADERS.deviceStamp);
      const device = identifier && stamp ? { identifier, stamp } : undefined;
      if (userId) {
        if (!securityStamp)
          return new Response("Session revoked", { status: 401 });
        try {
          const { db } = await createDatabase(this.env.DB);
          const current = await verifySessionIdentity(db, {
            sub: userId,
            sstamp: securityStamp,
            did: identifier ?? undefined,
            dstamp: stamp ?? undefined,
          }).finally(() => db.destroy());
          if (!current) return new Response("Session revoked", { status: 401 });
        } catch (error) {
          console.error(
            JSON.stringify({
              event: "realtime.session_check.failed",
              errorName: error instanceof Error ? error.name : "Unknown",
            }),
          );
          return new Response("Realtime authorization unavailable", {
            status: 503,
          });
        }
      }
      return this.upgradeSocket(url, securityStamp, device);
    });
  }

  private upgradeSocket(
    url: URL,
    securityStamp: string | null,
    device: RevokedRealtimeDevice | undefined,
  ): Response {
    const pair = new WebSocketPair();
    const [client, server] = Object.values(pair);
    this.ctx.acceptWebSocket(server);
    const signalR = url.searchParams.get("edgewarden_protocol") === "signalr";
    server.serializeAttachment(
      signalR
        ? ({
            client: "signalr",
            handshakeComplete: false,
            protocol: "messagepack",
            securityStamp,
            device,
          } satisfies SocketAttachment)
        : ({
            client: "edgewarden",
            securityStamp,
            device,
          } satisfies SocketAttachment),
    );
    return new Response(null, { status: 101, webSocket: client });
  }

  private async readAuthRequest(id: string) {
    const { db } = await createDatabase(this.env.DB);
    try {
      return await db
        .selectFrom("auth_requests as request")
        .innerJoin("users as account", "account.id", "request.user_id")
        .select([
          "request.user_id",
          "request.creation_date",
          "request.approved",
        ])
        .where("request.id", "=", id)
        .where("request.creation_date", ">", now() - AUTH_REQUEST_TTL_SECONDS)
        .where("request.authentication_date", "is", null)
        .where("request.consumption_token", "is", null)
        .where("account.status", "=", "active")
        .where("account.deletion_requested_at", "is", null)
        .executeTakeFirst();
    } finally {
      await db.destroy();
    }
  }

  private async connectAuthRequest(id: string) {
    const request = await this.readAuthRequest(id);
    if (!request)
      return new Response("Auth request not found", { status: 404 });
    const expiresAt = (request.creation_date + AUTH_REQUEST_TTL_SECONDS) * 1000;
    const alarm = await this.ctx.storage.getAlarm();
    if (alarm === null)
      await this.ctx.storage.setAlarm(
        Math.min(expiresAt, Date.now() + AUTH_REQUEST_PING_INTERVAL_MS),
      );
    if (this.ctx.getWebSockets().length >= 5)
      return new Response("Too many realtime connections", { status: 429 });
    const [client, server] = Object.values(new WebSocketPair());
    this.ctx.acceptWebSocket(server);
    server.serializeAttachment({
      client: "anonymous-signalr",
      id,
      expiresAt,
      protocol: "messagepack",
      handshakeComplete: false,
      approvalSent: false,
    } satisfies AnonymousAttachment);
    return new Response(null, { status: 101, webSocket: client });
  }

  private sendApproval(socket: WebSocket, id: string, userId: string) {
    const attachment =
      socket.deserializeAttachment() as SocketAttachment | null;
    if (
      attachment?.client !== "anonymous-signalr" ||
      attachment.id !== id ||
      attachment.approvalSent ||
      !attachment.handshakeComplete ||
      attachment.expiresAt <= Date.now()
    )
      return;
    try {
      socket.send(encodeAuthRequestApproval(attachment.protocol, id, userId));
      attachment.approvalSent = true;
      socket.serializeAttachment(attachment);
    } catch {
      socket.close(1011, "Notification failed");
    }
  }

  async alarm() {
    const timestamp = Date.now();
    let nextPing = Infinity;
    for (const socket of this.ctx.getWebSockets()) {
      const attachment =
        socket.deserializeAttachment() as SocketAttachment | null;
      if (attachment?.client !== "anonymous-signalr") continue;
      if (attachment.expiresAt <= timestamp) {
        socket.close(1000, "Auth request expired");
        continue;
      }
      if (attachment.handshakeComplete) {
        try {
          socket.send(
            attachment.protocol === "messagepack"
              ? SIGNALR_MESSAGEPACK_PING
              : SIGNALR_JSON_PING,
          );
        } catch {
          socket.close(1011, "Keepalive failed");
          continue;
        }
      }
      nextPing = Math.min(
        nextPing,
        attachment.expiresAt,
        timestamp + AUTH_REQUEST_PING_INTERVAL_MS,
      );
    }
    if (Number.isFinite(nextPing)) await this.ctx.storage.setAlarm(nextPing);
  }

  async webSocketMessage(
    socket: WebSocket,
    message: string | ArrayBuffer | ArrayBufferView,
  ): Promise<void> {
    const attachment =
      (socket.deserializeAttachment() as SocketAttachment | null) ?? null;
    if (!attachment || attachment.client === "edgewarden") {
      if (message === "ping") socket.send("pong");
      return;
    }
    if (attachment.handshakeComplete) {
      if (
        attachment.protocol === "messagepack" &&
        isSignalRMessagePackPing(message)
      )
        socket.send(SIGNALR_MESSAGEPACK_PING);
      return;
    }
    const protocol = parseSignalRHandshake(message);
    if (!protocol) {
      socket.close(1002, "Invalid SignalR handshake");
      return;
    }
    attachment.protocol = protocol;
    attachment.handshakeComplete = true;
    socket.serializeAttachment(attachment);
    socket.send(SIGNALR_HANDSHAKE_ACK);
    if (attachment.client === "anonymous-signalr") {
      // The request may have been approved before the client completed its
      // handshake. Re-read the authoritative decision and deduplicate per socket.
      const request = await this.readAuthRequest(attachment.id);
      if (!request) socket.close(1000, "Auth request unavailable");
      else if (request.approved === 1)
        this.sendApproval(socket, attachment.id, request.user_id);
    }
  }

  webSocketClose(socket: WebSocket, code: number, reason: string): void {
    // The runtime can report reserved codes for closes without a wire status.
    if (code === 1005 || code === 1006 || code === 1015) return;
    socket.close(code, reason);
  }
}
