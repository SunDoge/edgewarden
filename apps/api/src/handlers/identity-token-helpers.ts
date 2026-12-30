import { deleteCookie, getCookie, setCookie } from "hono/cookie";
import type { Kysely, Selectable } from "kysely";
import { LIMITS } from "../config";
import { decryptCredential } from "../services/credential-protection";
import type { DB, Users } from "../types/db";
import { jsonResponse } from "../utils/response";
import { isTotpEnabled } from "../utils/totp";
import {
  buildAccountKeys,
  buildUserDecryptionOptions,
} from "../utils/user-decryption";
import { parseYubikeyConfig, userYubicoPublicIds } from "../utils/yubico";
import { buildTwoFactorPasskeyAssertion } from "./two-factor-passkeys";

export const TWO_FACTOR_AUTHENTICATOR = 0;
export const TWO_FACTOR_EMAIL = 1;
export const TWO_FACTOR_REMEMBER = 5;
export const TWO_FACTOR_RECOVERY = 8;
export const TWO_FACTOR_WEBAUTHN = 7;
export const TWO_FACTOR_YUBIKEY = 3;

export async function twoFactorRequiredResponse(
  request: Request,
  env: CloudflareBindings,
  db: Kysely<DB>,
  user: Selectable<Users>,
  client: { native: boolean; deviceIdentifier: string },
): Promise<Response> {
  const providers: string[] = [];
  const totpSecret = user.totp_secret
    ? await decryptCredential(
        user.totp_secret,
        env.DATA_ENCRYPTION_SECRET,
        "totp-secret",
      )
    : null;
  if (isTotpEnabled(totpSecret))
    providers.push(String(TWO_FACTOR_AUTHENTICATOR));
  if (userYubicoPublicIds(user).length)
    providers.push(String(TWO_FACTOR_YUBIKEY));
  if (user.two_factor_email) providers.push(String(TWO_FACTOR_EMAIL));
  const webAuthn = await buildTwoFactorPasskeyAssertion(
    request,
    env,
    db,
    user,
    client,
  );
  if (webAuthn) providers.push(String(TWO_FACTOR_WEBAUTHN));
  const providers2: Record<string, Record<string, unknown> | null> = {};
  // Bitwarden represents providers without challenge metadata (including
  // authenticator-app TOTP) as null. Native clients use the key's presence to
  // discover the method, so retain the key without inventing an empty model.
  for (const provider of providers) providers2[provider] = null;
  if (user.two_factor_email) {
    const [local, domain] = user.two_factor_email.split("@");
    providers2[String(TWO_FACTOR_EMAIL)] = {
      Email: `${local.slice(0, 1)}***@${domain}`,
    };
  }
  if (webAuthn)
    providers2[String(TWO_FACTOR_WEBAUTHN)] = client.native
      ? { ...webAuthn.options }
      : { Email: null, Challenge: webAuthn };
  if (userYubicoPublicIds(user).length)
    providers2[String(TWO_FACTOR_YUBIKEY)] = {
      Email: null,
      Nfc: parseYubikeyConfig(user.yubikey_config).nfc,
    };
  return jsonResponse(
    {
      error: "invalid_grant",
      error_description: "Two factor required.",
      TwoFactorProviders: providers,
      TwoFactorProviders2: providers2,
      SsoEmail2faSessionToken: null,
      MasterPasswordPolicy: { Object: "masterPasswordPolicy" },
      CustomResponse: {
        TwoFactorProviders: providers,
        TwoFactorProviders2: providers2,
      },
      ErrorModel: { Message: "Two factor required.", Object: "error" },
    },
    400,
  );
}

export function readDeviceInfo(body: Record<string, unknown>) {
  const identifier = String(
    body.deviceIdentifier ?? body.DeviceIdentifier ?? "",
  ).trim();
  const name = String(body.deviceName ?? body.DeviceName ?? "Unknown").slice(
    0,
    128,
  );
  const type = Number(body.deviceType ?? body.DeviceType ?? 0);
  const pushToken = String(
    body.devicePushToken ?? body.DevicePushToken ?? "",
  ).trim();
  return { identifier, name, type, pushToken: pushToken || null };
}

export function buildTokenResponse(
  accessToken: string,
  refreshToken: string | null,
  user: Selectable<Users>,
  twoFactorToken?: string,
  webAuthnPrfOption: unknown = null,
  exposeRefreshToken = true,
) {
  return {
    access_token: accessToken,
    ...(!exposeRefreshToken
      ? { web_account: { id: user.id, email: user.email } }
      : {}),
    expires_in: LIMITS.auth.accessTokenTtlSeconds,
    token_type: "Bearer",
    ...(exposeRefreshToken && refreshToken
      ? { refresh_token: refreshToken }
      : {}),
    ...(twoFactorToken ? { TwoFactorToken: twoFactorToken } : {}),
    Key: user.key,
    PrivateKey: user.private_key,
    AccountKeys: buildAccountKeys(user),
    Kdf: user.kdf_type,
    KdfIterations: user.kdf_iterations,
    KdfMemory: user.kdf_memory ?? null,
    KdfParallelism: user.kdf_parallelism ?? null,
    ForcePasswordReset: false,
    ResetMasterPassword: false,
    MasterPasswordPolicy: { Object: "masterPasswordPolicy" },
    ApiUseKeyConnector: false,
    scope: refreshToken ? "api offline_access" : "api",
    unofficialServer: true,
    userDecryptionOptions: buildUserDecryptionOptions(user, webAuthnPrfOption),
  };
}

export const accountHeader = "X-Edgewarden-Account";

export function webRefreshCookieName(
  requestUrl: string,
  accountId?: string,
): string {
  const base =
    new URL(requestUrl).protocol === "https:"
      ? "__Host-edgewarden_refresh"
      : "edgewarden_refresh";
  return accountId ? `${base}_${accountId}` : base;
}

// Old web clients omit the header. Only an explicit upgrade may read their
// cookie on behalf of a new client. Never fall back from a missing named cookie.
export function selectedCookieAccount(selector?: string) {
  if (selector === undefined || selector === "legacy") return undefined;
  return /^[a-zA-Z0-9_-]{1,128}$/.test(selector) && selector !== "new"
    ? selector
    : null;
}

export function usesVaultCookies(body: {
  client_id?: string;
  scope?: string;
  grant_type?: string;
  refresh_token?: string;
}): boolean {
  if (body.client_id?.trim() !== "web") return false;
  // The Edgewarden web vault omits scope at sign-in and the token at refresh.
  // Bitwarden's web client sends an OAuth scope and saves its own refresh token.
  return body.grant_type === "refresh_token"
    ? !body.refresh_token
    : !body.scope;
}

export function setWebRefreshCookie(
  c: Parameters<typeof setCookie>[0],
  token: string,
  userId: string,
): void {
  const selector = c.req.header(accountHeader);
  if (selector === "legacy") {
    deleteCookie(c, webRefreshCookieName(c.req.url), {
      path: "/",
      secure: new URL(c.req.url).protocol === "https:",
    });
  }
  setCookie(
    c,
    webRefreshCookieName(
      c.req.url,
      selector === undefined ? undefined : userId,
    ),
    token,
    {
      httpOnly: true,
      secure: new URL(c.req.url).protocol === "https:",
      sameSite: "Strict",
      path: "/",
      maxAge: LIMITS.auth.refreshTokenTtlSeconds,
    },
  );
}

function rememberedDeviceCookieName(requestUrl: string, userId: string) {
  const prefix = new URL(requestUrl).protocol === "https:" ? "__Secure-" : "";
  return `${prefix}edgewarden_2fa_${userId}`;
}

export function getWebRememberedDeviceToken(
  c: Parameters<typeof getCookie>[0],
  userId: string,
): string | undefined {
  return getCookie(c, rememberedDeviceCookieName(c.req.url, userId));
}

export function setWebRememberedDeviceToken(
  c: Parameters<typeof setCookie>[0],
  userId: string,
  token: string,
): void {
  setCookie(c, rememberedDeviceCookieName(c.req.url, userId), token, {
    httpOnly: true,
    secure: new URL(c.req.url).protocol === "https:",
    sameSite: "Strict",
    path: "/identity/connect/token",
    maxAge: token ? LIMITS.auth.twoFactorRememberTtlSeconds : 0,
  });
}
