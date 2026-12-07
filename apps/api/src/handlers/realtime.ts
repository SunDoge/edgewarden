import type { Context } from "hono";
import type { HonoEnv } from "../env";
import { factory } from "../http/factory";
import { checkIpRateLimit } from "../middleware/rate-limit";
import { verifyAccessToken, verifySessionIdentity } from "../services/auth";
import {
  authRequestRealtimeRoom,
  REALTIME_SESSION_HEADERS,
} from "../services/realtime";
import { createRealtimeTicket, verifyRealtimeTicket } from "../utils/jwt";
import { errorResponse } from "../utils/response";

function accessToken(c: Context<HonoEnv>): string | null {
  const query = c.req.query("access_token")?.trim();
  if (query) return query;
  const authorization = c.req.header("Authorization")?.trim() ?? "";
  return authorization.match(/^Bearer\s+(.+)$/i)?.[1]?.trim() ?? null;
}

async function authenticateSignalR(c: Context<HonoEnv>) {
  const token = accessToken(c);
  return token
    ? verifyAccessToken(`Bearer ${token}`, c.get("db"), c.env.JWT_SECRET)
    : null;
}

export const negotiateRealtime = factory.createHandlers(async (c) => {
  const authenticated = await authenticateSignalR(c);
  if (!authenticated) return errorResponse("Unauthorized", 401);
  const connectionId = crypto.randomUUID();
  return c.json({
    connectionId,
    connectionToken: connectionId,
    negotiateVersion: 1,
    availableTransports: [
      { transport: "WebSockets", transferFormats: ["Text", "Binary"] },
    ],
  });
});

export const createRealtimeConnectionTicket = factory.createHandlers(
  async (c) => {
    const user = c.get("user");
    const token = await createRealtimeTicket(
      user.id,
      user.security_stamp,
      c.env.JWT_SECRET,
      c.get("payload"),
    );
    return c.json({ token, expiresIn: 60, object: "realtimeTicket" });
  },
);

export const connectRealtime = factory.createHandlers(async (c) => {
  if (c.req.header("Upgrade")?.toLowerCase() !== "websocket") {
    return errorResponse("WebSocket upgrade required", 426);
  }
  const ticket = c.req.query("ticket");
  const authenticated = ticket
    ? await verifyRealtimeTicket(ticket, c.env.JWT_SECRET).then(
        async (claims) => {
          if (!claims) return null;
          const user = await verifySessionIdentity(c.get("db"), claims);
          return user
            ? ({ session: claims, protocol: "native" } as const)
            : null;
        },
      )
    : await authenticateSignalR(c).then((result) =>
        result
          ? ({ session: result.payload, protocol: "signalr" } as const)
          : null,
      );
  if (!authenticated) return errorResponse("Invalid realtime credentials", 401);
  const { session, protocol } = authenticated;
  const forwarded = new URL(c.req.url);
  forwarded.searchParams.delete("access_token");
  forwarded.searchParams.delete("ticket");
  forwarded.searchParams.set("edgewarden_protocol", protocol);
  const request = new Request(forwarded, c.req.raw);
  request.headers.set(REALTIME_SESSION_HEADERS.userId, session.sub);
  request.headers.set(REALTIME_SESSION_HEADERS.securityStamp, session.sstamp);
  request.headers.delete(REALTIME_SESSION_HEADERS.deviceIdentifier);
  request.headers.delete(REALTIME_SESSION_HEADERS.deviceStamp);
  if (session.did && session.dstamp) {
    request.headers.set(REALTIME_SESSION_HEADERS.deviceIdentifier, session.did);
    request.headers.set(REALTIME_SESSION_HEADERS.deviceStamp, session.dstamp);
  }
  return c.env.REALTIME.getByName(session.sub).fetch(request);
});

export const connectAnonymousRealtime = factory.createHandlers(async (c) => {
  if (c.req.header("Upgrade")?.toLowerCase() !== "websocket")
    return errorResponse("WebSocket upgrade required", 426);
  const id = (c.req.query("Token") ?? c.req.query("token"))?.toLowerCase();
  if (!id || !/^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(id))
    return errorResponse("Auth request not found", 404);
  if (!(await checkIpRateLimit(c, "auth-request-realtime")))
    return errorResponse("Too many realtime connection attempts", 429);
  return c.env.REALTIME.getByName(authRequestRealtimeRoom(id)).fetch(
    new Request(
      `https://realtime.internal/auth-request/${id}/socket`,
      c.req.raw,
    ),
  );
});
