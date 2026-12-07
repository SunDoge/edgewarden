import type { Context } from "hono";
import type { HonoEnv } from "../env";
import { invalidateUserCache } from "./auth";
import { logPushRelayFailure, publishPushLogout } from "./push-relay";
import {
  KEY_ROTATION_LOGOUT_REASON,
  publishAccountKeyUpgradeNotification,
  publishDeviceLogoutNotification,
  publishLogoutNotification,
} from "./realtime";

export function notifyAccountLogout(c: Context<HonoEnv>) {
  const user = c.get("user");
  notifyRevokedAccountSessions(
    c,
    user.id,
    user.security_stamp,
    c.get("payload").did ?? null,
  );
}

export function notifyRevokedDeviceSessions(
  c: Context<HonoEnv>,
  userId: string,
  revoked: { device_identifier: string; session_stamp: string | null }[],
) {
  const devices = revoked.flatMap(({ device_identifier, session_stamp }) =>
    session_stamp
      ? [{ identifier: device_identifier, stamp: session_stamp }]
      : [],
  );
  if (devices.length)
    c.executionCtx.waitUntil(
      publishDeviceLogoutNotification(c.env, userId, devices),
    );
}

export function notifyRevokedAccountSessions(
  c: Context<HonoEnv>,
  userId: string,
  securityStamp: string,
  contextId: string | null = null,
) {
  invalidateUserCache(userId);
  c.executionCtx.waitUntil(
    Promise.all([
      publishLogoutNotification(c.env, userId, securityStamp, contextId),
      publishPushLogout(c.env, userId, contextId).catch((error) =>
        logPushRelayFailure("push.logout.failed", error),
      ),
    ]),
  );
}

export function notifyAccountKeyUpgrade(
  c: Context<HonoEnv>,
  revisionDate: number,
) {
  const user = c.get("user");
  const contextId = c.get("payload").did ?? null;
  invalidateUserCache(user.id);
  c.executionCtx.waitUntil(
    Promise.all([
      publishAccountKeyUpgradeNotification(
        c.env,
        user.id,
        revisionDate,
        contextId,
      ),
      publishPushLogout(c.env, user.id, contextId, {
        reason: KEY_ROTATION_LOGOUT_REASON,
      }).catch((error) =>
        logPushRelayFailure("push.key-upgrade.failed", error),
      ),
    ]),
  );
}
