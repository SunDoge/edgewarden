import { createMiddleware } from "hono/factory";
import type { HonoEnv } from "../env";
import { notifyOrganizationCipherChange } from "../services/ciphers/notifications";
import { getAuthRequestById } from "../services/db/auth-requests";
import { getDevice } from "../services/db/devices";
import { getRevisionValue } from "../services/db/revisions";
import { notifyOrganizationVaultChange } from "../services/organizations/notifications";
import {
  logPushRelayFailure,
  publishPushAuthRequestResponse,
  publishPushVaultChange,
} from "../services/push-relay";
import {
  publishAccountSettingsChange,
  publishAuthRequestApproval,
  publishVaultChange,
  type VaultResourceAction,
  type VaultResourceKind,
  type VaultResourceMessage,
} from "../services/realtime";
import { accountRevisionMillis } from "../utils/time";

const MUTATING_METHODS = new Set(["POST", "PUT", "PATCH", "DELETE"]);
const SYNC_STATE_PATH =
  /^\/api\/(?:accounts(?:$|\/(?:profile|avatar|keys))|ciphers(?:\/|$)|folders(?:\/|$)|sends(?:\/|$)|edgewarden\/sends\/delete$|settings\/domains(?:\/|$)|organizations(?:\/|$)|two-factor(?:\/|$)|webauthn(?:\/|$)|yubico-enrollment(?:\/|$))/;
const SYNC_SETTINGS_PATH =
  /^\/api\/(?:accounts\/(?:profile|avatar)|settings\/domains)$/;
const AUTH_REQUEST_PATH = /^\/api\/auth-requests(?:\/|$)/;
const CIPHER_COLLECTIONS_PATH =
  /^\/api\/ciphers\/([^/]+)\/collections(?:_v2|-admin)?$/;
const PERSONAL_CIPHER_VIEW_PATH =
  /^\/api\/ciphers\/[^/]+\/(?:partial|archive|unarchive)$/;
const BULK_CIPHER_PATHS = new Set([
  "archive",
  "admin",
  "bulk-collections",
  "create",
  "delete",
  "delete-admin",
  "import",
  "import-organization",
  "move",
  "purge",
  "restore",
  "restore-admin",
  "share",
  "unarchive",
]);

interface ResourceChange {
  resource: VaultResourceKind;
  action: VaultResourceAction;
  id: string;
  organizationId?: string | null;
  operation: NonNullable<VaultResourceMessage["operation"]>;
  resourceRevisionDate?: string;
}

function asRecord(value: unknown): Record<string, unknown> | null {
  return value && typeof value === "object"
    ? (value as Record<string, unknown>)
    : null;
}

async function responseObject(response: Response) {
  if (!response.headers.get("Content-Type")?.includes("application/json"))
    return null;
  try {
    return asRecord(await response.clone().json<unknown>());
  } catch {
    return null;
  }
}

export async function classifyResourceChange(
  method: string,
  path: string,
  response: Response,
): Promise<ResourceChange | null> {
  const match = path.match(
    /^\/api\/(cipher|folder|send)s(?:\/([^/]+))?(\/.*)?$/,
  );
  if (!match) return null;
  const [, kind, pathId, suffix] = match;
  const resource = kind as VaultResourceKind;
  const createsResource =
    method === "POST" &&
    (!pathId ||
      path === "/api/ciphers/create" ||
      path === "/api/ciphers/admin" ||
      path === "/api/sends/file/v2");
  if (
    !createsResource &&
    (!pathId ||
      (resource === "cipher" && BULK_CIPHER_PATHS.has(pathId)) ||
      (resource === "folder" && pathId === "all") ||
      (resource === "send" && pathId === "file"))
  )
    return null;

  const responseBody = await responseObject(response);
  const body =
    path === "/api/sends/file/v2"
      ? asRecord(responseBody?.sendResponse)
      : CIPHER_COLLECTIONS_PATH.test(path)
        ? (asRecord(responseBody?.cipher) ?? responseBody)
        : responseBody;
  const id = createsResource ? body?.id : pathId;
  if (typeof id !== "string") return null;
  const deleted = method === "DELETE" && (!suffix || suffix === "/admin");
  return {
    resource,
    action: deleted ? "delete" : "upsert",
    operation: createsResource ? "create" : deleted ? "delete" : "update",
    id,
    ...(body?.organizationId === null ||
    typeof body?.organizationId === "string"
      ? { organizationId: body.organizationId }
      : {}),
    ...(typeof body?.revisionDate === "string"
      ? { resourceRevisionDate: body.revisionDate }
      : {}),
  };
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
      c.get("organizationVaultMutation") ??
      c.req.param("orgId") ??
      null;
    const revisionDate = revisionAfter ?? Math.floor(Date.now() / 1000);
    const contextId =
      c.get("payload").did ?? c.req.header("X-Device-Identifier") ?? null;
    const organizationMutation =
      c.get("organizationVaultMutationIds") ?? organizationId;
    const previousRecipients = c.get("previousCipherRecipients");
    if (
      organizationId &&
      resourceChange?.resource === "cipher" &&
      previousRecipients !== null
    ) {
      c.executionCtx.waitUntil(
        notifyOrganizationCipherChange(c.env, {
          actorId: userId,
          organizationId,
          revision: revisionDate,
          change: {
            resource: resourceChange.resource,
            id: resourceChange.id,
            action: resourceChange.action,
            operation: resourceChange.operation,
            resourceRevisionDate: resourceChange.resourceRevisionDate,
            contextId,
          },
          actorOnly: PERSONAL_CIPHER_VIEW_PATH.test(c.req.path),
          previousRecipients,
        }).catch((error) =>
          logPushRelayFailure("organization.cipher.realtime.failed", error),
        ),
      );
      return;
    }
    if (organizationMutation) {
      c.executionCtx.waitUntil(
        notifyOrganizationVaultChange(
          c.env,
          userId,
          organizationMutation,
          revisionDate,
          contextId,
        ).catch((error) =>
          logPushRelayFailure("organization.vault.realtime.failed", error),
        ),
      );
      return;
    }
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
    const syncSettings = SYNC_SETTINGS_PATH.test(c.req.path) ? true : undefined;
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
              null,
              syncSettings ? null : contextId,
              revisionDate,
              { resource: resourceChange, syncSettings },
            );
    const broadcast = syncSettings
      ? publishAccountSettingsChange(c.env, userId, revisionDate)
      : publishVaultChange(
          c.env,
          [userId],
          revisionDate,
          resourceChange
            ? {
                resource: resourceChange.resource,
                action: resourceChange.action,
                id: resourceChange.id,
                operation: resourceChange.operation,
                resourceRevisionDate: resourceChange.resourceRevisionDate,
                contextId,
                accountRevision:
                  revisionAfter !== null
                    ? accountRevisionMillis(revisionAfter)
                    : undefined,
              }
            : undefined,
        );
    c.executionCtx.waitUntil(
      Promise.all([
        broadcast.catch((error) =>
          logPushRelayFailure("realtime.publish.failed", error),
        ),
        push.catch((error) =>
          logPushRelayFailure("push.publish.failed", error),
        ),
        decidedAuthRequest?.approved === 1
          ? publishAuthRequestApproval(c.env, decidedAuthRequest.id).catch(
              (error) =>
                logPushRelayFailure("realtime.auth-response.failed", error),
            )
          : undefined,
      ]),
    );
  },
);
