import { createMiddleware } from "hono/factory";
import type { HonoEnv } from "../env";
import { getAuthRequestById } from "../services/db/auth-requests";
import { getDevice } from "../services/db/devices";
import { getRevisionValue } from "../services/db/revisions";
import {
  logPushRelayFailure,
  publishPushAuthRequestResponse,
  publishPushVaultChange,
} from "../services/push-relay";
import {
  publishMutationVaultChange,
  type VaultResourceAction,
  type VaultResourceKind,
} from "../services/realtime";

const MUTATING_METHODS = new Set(["POST", "PUT", "PATCH", "DELETE"]);
const SYNC_STATE_PATH =
  /^\/api\/(?:accounts(?:$|\/(?:profile|keys|password))|ciphers(?:\/|$)|folders(?:\/|$)|sends(?:\/|$)|settings\/domains(?:\/|$)|organizations(?:\/|$)|two-factor(?:\/|$)|webauthn(?:\/|$)|yubico-enrollment(?:\/|$))/;
const AUTH_REQUEST_PATH = /^\/api\/auth-requests(?:\/|$)/;

interface ResourceChange {
  resource: VaultResourceKind;
  action: VaultResourceAction;
  id: string;
  organizationId?: string | null;
}

async function responseObject(
  response: Response,
): Promise<Record<string, unknown> | null> {
  try {
    const value = await response.clone().json<unknown>();
    return value && typeof value === "object"
      ? (value as Record<string, unknown>)
      : null;
  } catch {
    return null;
  }
}

export async function classifyResourceChange(
  method: string,
  path: string,
  response: Response,
): Promise<ResourceChange | null> {
  const cipher = path.match(/^\/api\/ciphers\/([^/]+)(?:\/.*)?$/);
  if (
    cipher &&
    ![
      "delete",
      "restore",
      "move",
      "archive",
      "unarchive",
      "share",
      "purge",
      "bulk-collections",
      "import",
      "create",
    ].includes(cipher[1])
  ) {
    return {
      resource: "cipher",
      action:
        method === "DELETE" && path === `/api/ciphers/${cipher[1]}`
          ? "delete"
          : "upsert",
      id: cipher[1],
    };
  }
  if (
    method === "POST" &&
    (path === "/api/ciphers" || path === "/api/ciphers/create")
  ) {
    const body = await responseObject(response);
    const id = typeof body?.id === "string" ? body.id : null;
    if (id)
      return {
        resource: "cipher",
        action: "upsert",
        id,
        organizationId:
          typeof body?.organizationId === "string" ? body.organizationId : null,
      };
  }

  const folder = path.match(/^\/api\/folders\/([^/]+)$/);
  if (folder && method === "PUT")
    return { resource: "folder", action: "upsert", id: folder[1] };
  if (method === "POST" && path === "/api/folders") {
    const body = await responseObject(response);
    const id = typeof body?.id === "string" ? body.id : null;
    if (id) return { resource: "folder", action: "upsert", id };
  }

  const send = path.match(/^\/api\/sends\/([^/]+)(?:\/.*)?$/);
  if (send && send[1] !== "file") {
    return {
      resource: "send",
      action:
        method === "DELETE" && path === `/api/sends/${send[1]}`
          ? "delete"
          : "upsert",
      id: send[1],
    };
  }
  if (
    method === "POST" &&
    (path === "/api/sends" || path === "/api/sends/file/v2")
  ) {
    const body = await responseObject(response);
    const candidate = path.endsWith("/file/v2") ? body?.sendResponse : body;
    const id =
      candidate &&
      typeof candidate === "object" &&
      "id" in candidate &&
      typeof candidate.id === "string"
        ? candidate.id
        : null;
    if (id) return { resource: "send", action: "upsert", id };
  }
  return null;
}

export const realtimeMutationMiddleware = createMiddleware<HonoEnv>(
  async (c, next) => {
    const mutating = MUTATING_METHODS.has(c.req.method);
    const tracksRevision = mutating && SYNC_STATE_PATH.test(c.req.path);
    const userId = c.get("user").id;
    const revisionBefore = tracksRevision
      ? await getRevisionValue(c.get("db"), userId)
      : null;
    await next();
    if (
      !mutating ||
      c.req.path === "/api/notifications/token" ||
      /^\/api\/devices\/identifier\/[^/]+\/(?:token|clear-token)$/.test(
        c.req.path,
      ) ||
      c.res.status < 200 ||
      c.res.status >= 300
    )
      return;
    const revisionAfter =
      revisionBefore !== null
        ? await getRevisionValue(c.get("db"), userId)
        : null;
    const revisionChanged =
      revisionBefore !== null && revisionAfter !== revisionBefore;
    if (!revisionChanged && !AUTH_REQUEST_PATH.test(c.req.path)) return;
    const resourceChange = revisionChanged
      ? await classifyResourceChange(c.req.method, c.req.path, c.res)
      : null;
    const organizationId =
      resourceChange?.organizationId ??
      c.get("cipher")?.org_id ??
      c.req.param("orgId") ??
      null;
    const revisionDate = revisionAfter ?? Math.floor(Date.now() / 1000);
    const originalAuthRequest = AUTH_REQUEST_PATH.test(c.req.path)
      ? c.get("authRequest")
      : null;
    const decidedAuthRequest = originalAuthRequest
      ? await getAuthRequestById(c.get("db"), originalAuthRequest.id)
      : null;
    const responseDevice = decidedAuthRequest?.response_device_identifier
      ? await getDevice(
          c.get("db"),
          userId,
          decidedAuthRequest.response_device_identifier,
        )
      : null;
    // A rejection is intentionally silent so a forged request cannot discover
    // that the account owner acted on it. Requesting clients can still poll.
    const push =
      decidedAuthRequest?.approved === 1
        ? publishPushAuthRequestResponse(
            c.env,
            userId,
            decidedAuthRequest.id,
            decidedAuthRequest.response_device_identifier,
            responseDevice?.push_uuid ?? null,
          )
        : originalAuthRequest
          ? Promise.resolve(false)
          : publishPushVaultChange(
              c.env,
              userId,
              organizationId,
              c.req.header("X-Device-Identifier") ?? null,
              revisionDate,
            );
    c.executionCtx.waitUntil(
      Promise.all([
        publishMutationVaultChange(
          c.env,
          userId,
          organizationId,
          resourceChange
            ? {
                resource: resourceChange.resource,
                action: resourceChange.action,
                id: resourceChange.id,
                // Organization fanout can target accounts with different revisions.
                accountRevision:
                  !organizationId && revisionAfter !== null
                    ? revisionAfter * 1000
                    : undefined,
              }
            : undefined,
          revisionDate,
        ).catch((error) =>
          logPushRelayFailure("realtime.publish.failed", error),
        ),
        push.catch((error) =>
          logPushRelayFailure("push.publish.failed", error),
        ),
      ]),
    );
  },
);
