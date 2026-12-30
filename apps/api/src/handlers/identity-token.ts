import { getCookie } from "hono/cookie";
import { LIMITS } from "../config";
import { factory } from "../http/factory";
import {
  checkIpRateLimit,
  type IpRateLimitScope,
} from "../middleware/rate-limit";
import { auditRequestMetadata, safeWriteAuditEvent } from "../services/audit";
import { authenticateApiKey } from "../services/identity-api-key";
import { refreshIdentitySession } from "../services/identity-refresh";
import { issueIdentitySession } from "../services/identity-session";
import * as sendsDb from "../services/db/sends";
import { isDemoRuntime } from "../demo/policy";
import { scheduleTransactionalEmail } from "../services/email";
import { scheduleNewDeviceLoginEmail } from "../services/new-device-login-email";
import { getSafeSendJwtSecret } from "../services/sends/jwt-secret";
import { verifySendPassword } from "../services/sends/password";
import { fromAccessId } from "../services/sends/presentation";
import {
  isAllowedSendRecipient,
  prepareSendRecipientEmail,
  sendAccessPolicy,
  verifySendRecipientCode,
} from "../services/sends/recipient-codes";
import {
  logPushRelayFailure,
  pushDeviceRegistrationFromDatabase,
  resolvePushRelayStatus,
} from "../services/push-relay";
import { identityErrorResponse, jsonResponse } from "../utils/response";
import { createSendAccessToken } from "../utils/jwt";
import {
  assertAccountPasskeyCredential,
  buildAccountPasskeyTokenUserDecryptionOption,
} from "./account-passkeys";
import { handlePasswordGrant } from "./identity-password-grant";
import {
  accountHeader,
  buildTokenResponse,
  readDeviceInfo,
  selectedCookieAccount,
  setWebRefreshCookie,
  usesVaultCookies,
  webRefreshCookieName,
} from "./identity-token-helpers";

function sendAccessError(
  message: string,
  error: string,
  errorType: string,
): Response {
  return jsonResponse(
    {
      error,
      error_description: message,
      send_access_error_type: errorType,
      ErrorModel: { Message: message, Object: "error" },
    },
    400,
  );
}

export function identityGrantRateLimitScope(
  grantType: string,
): IpRateLimitScope | null {
  if (grantType === "refresh_token") return null;
  return grantType === "send_access" ? "send" : "identity";
}

// POST /identity/connect/token
export const connectToken = factory.createHandlers(async (c) => {
  const db = c.get("db");
  const secret = c.env.JWT_SECRET;
  const body = c.get("tokenRequest");
  const grantType = body.grant_type;

  // Match Vaultwarden: refresh tokens are high-entropy session credentials,
  // not password guesses. Counting routine refreshes against the login bucket
  // can lock every client behind one NAT out of sync.
  const rateLimitScope = identityGrantRateLimitScope(grantType);
  if (rateLimitScope && !(await checkIpRateLimit(c, rateLimitScope))) {
    return identityErrorResponse(
      "Too many requests. Try again later.",
      "TooManyRequests",
      429,
    );
  }

  if (grantType === "send_access") {
    const sendId = fromAccessId(body.send_id ?? "");
    const send = sendId ? await sendsDb.getAvailableSendById(db, sendId) : null;
    if (!send) {
      return sendAccessError(
        "send_id is invalid.",
        "invalid_grant",
        "send_id_invalid",
      );
    }
    const sendSecret = getSafeSendJwtSecret(c.env);
    if (!sendSecret)
      return identityErrorResponse(
        "Server configuration error",
        "server_error",
        500,
      );
    const policy = await sendAccessPolicy(send, sendSecret);
    let recipient: string | undefined;
    if (send.auth_type === 0) {
      recipient = body.email?.trim().toLowerCase();
      if (!recipient)
        return sendAccessError(
          "email is required.",
          "invalid_request",
          "email_required",
        );
      const allowed = isAllowedSendRecipient(send, recipient);
      if (allowed && !body.otp && !isDemoRuntime(c.env)) {
        const email = recipient;
        const env = c.env;
        scheduleTransactionalEmail(
          c.executionCtx,
          env,
          async (_settings, db) => {
            const rate = await env.RL_ACCOUNT.limit({
              key: `send-code:${send.id}`,
            });
            return rate.success
              ? prepareSendRecipientEmail(db, send.id, email, sendSecret)
              : null;
          },
        );
      }
      if (
        !allowed ||
        !body.otp ||
        !(await verifySendRecipientCode(
          db,
          send,
          recipient,
          body.otp.trim(),
          policy,
          sendSecret,
        ))
      )
        return sendAccessError(
          "email and otp are required.",
          "invalid_request",
          "email_and_otp_required",
        );
    } else if (send.auth_type === 1 || send.password_hash) {
      if (!body.password_hash_b64) {
        return sendAccessError(
          "password_hash_b64 is required.",
          "invalid_request",
          "password_hash_b64_required",
        );
      }
      if (!(await verifySendPassword(send, body.password_hash_b64))) {
        return sendAccessError(
          "password_hash_b64 is invalid.",
          "invalid_grant",
          "password_hash_b64_invalid",
        );
      }
    }
    return c.json({
      access_token: await createSendAccessToken(
        send.id,
        sendSecret,
        policy,
        recipient,
      ),
      expires_in: LIMITS.auth.sendAccessTokenTtlSeconds,
      token_type: "Bearer",
      scope: "api.send.access",
    });
  }
  if (grantType === "password") return handlePasswordGrant(c);

  if (grantType === "webauthn") {
    const token = String(body.token || "").trim();
    let deviceResponse: unknown = body.deviceResponse;
    if (typeof deviceResponse === "string") {
      deviceResponse = safeParseJsonWithSchema(
        deviceResponse,
        v.record(v.string(), v.unknown()),
      );
      if (!deviceResponse) {
        return identityErrorResponse(
          "Invalid passkey response",
          "invalid_request",
          400,
        );
      }
    }
    if (!token || !deviceResponse) {
      return identityErrorResponse(
        "Passkey token and deviceResponse are required",
        "invalid_request",
        400,
      );
    }

    let asserted: Awaited<ReturnType<typeof assertAccountPasskeyCredential>>;
    try {
      asserted = await assertAccountPasskeyCredential(
        c.req.raw,
        c.env,
        db,
        c.get("dbDialect"),
        {
          token,
          deviceResponse,
          scope: "Authentication",
        },
      );
    } catch (error: unknown) {
      await safeWriteAuditEvent(db, {
        actorUserId: null,
        action: "auth.passkey.login.failed",
        category: "auth",
        level: "warning",
        targetType: "accountPasskey",
        targetId: null,
        metadata: {
          grantType,
          reason:
            error instanceof Error && error.message
              ? error.message
              : "assertion_failed",
          ...auditRequestMetadata(c.req.raw),
        },
      });
      return identityErrorResponse(
        "Passkey is invalid. Try again",
        "invalid_grant",
        400,
      );
    }

    const { user, credential } = asserted;
    if (user.status !== "active") {
      return identityErrorResponse("Account is disabled", "invalid_grant", 400);
    }

    const deviceInfo = readDeviceInfo(body);
    if (!(await resolvePushRelayStatus(db, c.env)).enabled)
      deviceInfo.pushToken = null;
    const session = await issueIdentitySession({
      db,
      dialect: c.get("dbDialect"),
      user,
      device: deviceInfo,
      jwtSecret: secret,
      clientId: body.client_id,
      loginPasskeyId: credential.id,
    });
    if (!session)
      return identityErrorResponse(
        "Passkey sign-in state changed. Try again.",
        "invalid_grant",
        400,
      );
    const { accessToken, refreshToken, deviceSession } = session;
    scheduleNewDeviceLoginEmail(
      c.executionCtx,
      c.env,
      user,
      session.registeredDevice,
    );
    const webAuthnPrfOption =
      buildAccountPasskeyTokenUserDecryptionOption(credential);
    if (deviceInfo.pushToken && deviceSession) {
      c.executionCtx.waitUntil(
        pushDeviceRegistrationFromDatabase(
          c.env,
          user.id,
          deviceSession.identifier,
        ).catch((error) =>
          logPushRelayFailure("push.device.login-register.failed", error),
        ),
      );
    }

    await safeWriteAuditEvent(db, {
      actorUserId: user.id,
      action: "auth.passkey.login.success",
      category: "auth",
      level: "info",
      targetType: "accountPasskey",
      targetId: credential.id,
      metadata: {
        grantType,
        deviceIdentifier: deviceSession?.identifier ?? deviceInfo.identifier,
        deviceType: deviceInfo.type,
        ...auditRequestMetadata(c.req.raw),
      },
    });

    const vaultCookies = usesVaultCookies(body);
    if (vaultCookies) setWebRefreshCookie(c, refreshToken, user.id);
    return c.json(
      buildTokenResponse(
        accessToken,
        refreshToken,
        user,
        undefined,
        webAuthnPrfOption,
        !vaultCookies,
      ),
    );
  }

  if (grantType === "refresh_token") {
    const startedAt = Date.now();
    const requestId = c.req.header("cf-ray") ?? crypto.randomUUID();
    const vaultCookies = usesVaultCookies(body);
    const clientId = String(
      body.client_id ?? (vaultCookies ? "web" : "unknown"),
    )
      .trim()
      .slice(0, 64);
    const accountId = vaultCookies
      ? selectedCookieAccount(c.req.header(accountHeader))
      : undefined;
    if (accountId === null)
      return identityErrorResponse("Invalid account", "invalid_grant", 400);
    const rawToken =
      body.refresh_token ||
      (vaultCookies
        ? getCookie(c, webRefreshCookieName(c.req.url, accountId))
        : undefined);
    if (!rawToken) {
      console.warn(
        JSON.stringify({
          event: "auth.refresh.completed",
          requestId,
          clientId,
          tokenSource: "missing",
          outcome: "rejected",
          reason: "missing_refresh_token",
          durationMs: Date.now() - startedAt,
        }),
      );
      return identityErrorResponse(
        "Refresh token is required",
        "invalid_grant",
        400,
      );
    }

    let refreshed: Awaited<ReturnType<typeof refreshIdentitySession>>;
    try {
      refreshed = await refreshIdentitySession({
        db,
        dialect: c.get("dbDialect"),
        rawToken,
        accountId,
        jwtSecret: secret,
        clientId: body.client_id,
      });
    } catch (error) {
      console.error(
        JSON.stringify({
          event: "auth.refresh.completed",
          requestId,
          clientId,
          tokenSource: body.refresh_token ? "body" : "cookie",
          outcome: "failed",
          reason: "internal_error",
          durationMs: Date.now() - startedAt,
          errorName: error instanceof Error ? error.name : "UnknownError",
        }),
      );
      throw error;
    }
    if (!refreshed.ok) {
      console.warn(
        JSON.stringify({
          event: "auth.refresh.completed",
          requestId,
          clientId,
          tokenSource: body.refresh_token ? "body" : "cookie",
          outcome: "rejected",
          reason: refreshed.reason,
          durationMs: Date.now() - startedAt,
        }),
      );
      const message =
        refreshed.reason === "invalid_refresh_token"
          ? "Refresh token is invalid or expired"
          : refreshed.reason === "inactive_account"
            ? "Account not found or inactive"
            : "Device session is invalid";
      return identityErrorResponse(message, "invalid_grant", 400);
    }

    console.log(
      JSON.stringify({
        event: "auth.refresh.completed",
        requestId,
        clientId,
        tokenSource: body.refresh_token ? "body" : "cookie",
        outcome: "succeeded",
        durationMs: Date.now() - startedAt,
      }),
    );
    if (vaultCookies)
      setWebRefreshCookie(c, refreshed.refreshToken, refreshed.user.id);
    return c.json(
      buildTokenResponse(
        refreshed.accessToken,
        refreshed.refreshToken,
        refreshed.user,
        undefined,
        null,
        !vaultCookies,
      ),
    );
  }

  if (grantType === "client_credentials") {
    const device = readDeviceInfo(body);
    if (device.pushToken && !(await resolvePushRelayStatus(db, c.env)).enabled)
      device.pushToken = null;
    const authenticated = await authenticateApiKey({
      db,
      clientId: body.client_id ?? "",
      clientSecret: body.client_secret ?? "",
      jwtSecret: secret,
      device,
    });
    if (!authenticated.ok && authenticated.reason === "invalid_client_id") {
      return identityErrorResponse(
        "Invalid client_id format",
        "invalid_request",
        400,
      );
    }
    if (!authenticated.ok) {
      return identityErrorResponse(
        "Invalid client credentials",
        "invalid_client",
        400,
      );
    }
    scheduleNewDeviceLoginEmail(
      c.executionCtx,
      c.env,
      authenticated.user,
      authenticated.registeredDevice,
    );
    if (device.identifier && device.pushToken)
      c.executionCtx.waitUntil(
        pushDeviceRegistrationFromDatabase(
          c.env,
          authenticated.user.id,
          device.identifier,
        ).catch((error) =>
          logPushRelayFailure("push.device.login-register.failed", error),
        ),
      );
    return c.json(
      buildTokenResponse(authenticated.accessToken, null, authenticated.user),
    );
  }

  return identityErrorResponse(
    "Unsupported grant_type",
    "unsupported_grant_type",
    400,
  );
});

import { safeParseJsonWithSchema } from "@edgewarden/shared";
import * as v from "valibot";
