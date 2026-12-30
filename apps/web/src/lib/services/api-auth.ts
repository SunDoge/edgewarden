import { accountHeader } from "./web-accounts";
import * as m from "#lib/paraglide/messages.js";
import {
  KdfType,
  type PreloginResponse,
  type TokenResponse,
} from "@edgewarden/shared";
import {
  browserDeviceName,
  getOrCreateDeviceIdentifier,
  WEB_DEVICE_TYPE,
} from "./client-device";
import {
  deriveMasterKey,
  deriveMasterPasswordHash,
  type MasterPasswordKdf,
} from "./crypto";
import type { VaultSymmetricKey } from "./vault-v2-crypto";
import {
  assertAccountPasskey,
  unlockVaultKeyWithAccountPasskeyPrf,
} from "./passkeys";
import {
  ApiError,
  getMemoryAccessToken,
  rpc,
  rpcJson,
  readLoginToken,
  rpcVoid,
  setMemoryAccessToken,
} from "./rpc";

interface PasskeyLoginToken {
  access_token?: string;
  UserDecryptionOptions?: Record<string, unknown>;
  userDecryptionOptions?: Record<string, unknown>;
  KdfIterations?: number;
  Key?: string;
}

function asRecord(value: unknown): Record<string, unknown> | null {
  return value !== null && typeof value === "object"
    ? (value as Record<string, unknown>)
    : null;
}

export function getAccessToken(): string | null {
  if (typeof window === "undefined") return null;
  return getMemoryAccessToken();
}

export function isLoggedIn(): boolean {
  return !!getAccessToken();
}

export type LoginSecondFactor = {
  token: string;
  provider?: string;
  remember?: boolean;
};

export function loginSecondFactorForm(secondFactor?: LoginSecondFactor) {
  return secondFactor
    ? {
        twoFactorToken: secondFactor.token.trim(),
        twoFactorProvider: secondFactor.provider ?? "0",
        ...(secondFactor.remember ? { twoFactorRemember: "1" } : {}),
      }
    : {};
}

export async function logout(accountId: string): Promise<void> {
  if (typeof window === "undefined") return;
  sessionStorage.removeItem("master_key");
  try {
    await rpc.identity.connect.revocation.$post(
      { form: { token: "" } },
      { headers: { [accountHeader]: accountId } },
    );
  } catch {
    // Local logout must still complete while offline.
  }
}

/**
 * 1. Pre-login: Fetch KDF configuration for the given email
 */
export async function prelogin(email: string): Promise<PreloginResponse> {
  const response = await rpc.identity.accounts.prelogin.password.$post({
    json: { email },
  });
  return rpcJson(response) as Promise<PreloginResponse>;
}

export async function requestPasswordHint(email: string): Promise<void> {
  rpcVoid(await rpc.api.accounts["password-hint"].$post({ json: { email } }));
}

export async function deriveAccountPasswordHash(
  email: string,
  password: string,
): Promise<string> {
  const settings = await prelogin(email);
  const masterKey = await deriveMasterKey(password, settings.salt, settings);
  return deriveMasterPasswordHash(masterKey, password);
}

export async function recoverTwoFactorApi(
  email: string,
  password: string,
  recoveryCode: string,
): Promise<void> {
  const masterPasswordHash = await deriveAccountPasswordHash(email, password);
  rpcVoid(
    await rpc.identity.accounts["recover-2fa"].$post({
      json: {
        email: email.trim().toLowerCase(),
        masterPasswordHash,
        recoveryCode: recoveryCode.trim(),
      },
    }),
  );
}

export async function requestLoginEmailCode(
  email: string,
  verification: { password: string } | { id: string; accessCode: string },
) {
  rpcVoid(
    await rpc.api["two-factor"]["send-email-login"].$post({
      json: {
        email,
        ...("password" in verification
          ? {
              secret: await deriveAccountPasswordHash(
                email,
                verification.password,
              ),
            }
          : {
              authRequestId: verification.id,
              authRequestAccessCode: verification.accessCode,
            }),
      },
    }),
  );
}

export async function requestNewDeviceEmailCode(
  email: string,
  password: string,
) {
  rpcVoid(
    await rpc.api.accounts["resend-new-device-otp"].$post({
      json: {
        email,
        secret: await deriveAccountPasswordHash(email, password),
        deviceIdentifier: getOrCreateDeviceIdentifier(),
      },
    }),
  );
}

export function newDeviceVerificationStatus(error: unknown) {
  const payload = error instanceof ApiError ? asRecord(error.payload) : null;
  if (payload?.error !== "device_error") return null;
  if (payload.error_description === "New device verification required")
    return "required";
  return payload.error_description === "Invalid New Device OTP"
    ? "invalid"
    : null;
}

/**
 * 2. Login: Key derivation + token request.
 * Returns the derived master key so the caller can store it in memory.
 */
export async function login(
  email: string,
  password: string,
  twoFactor?: LoginSecondFactor,
  captchaResponse?: string,
  newDeviceOtp?: string,
): Promise<{ masterKey: ArrayBuffer }> {
  const kdfSettings = await prelogin(email);

  const masterKey = await deriveMasterKey(
    password,
    kdfSettings.salt,
    kdfSettings,
  );
  const masterPasswordHash = await deriveMasterPasswordHash(
    masterKey,
    password,
  );

  const response = await rpc.identity.connect.token.$post({
    form: {
      grant_type: "password",
      username: email.toLowerCase().trim(),
      password: masterPasswordHash,
      client_id: "web",
      deviceIdentifier: getOrCreateDeviceIdentifier(),
      deviceName: browserDeviceName(),
      deviceType: String(WEB_DEVICE_TYPE),
      ...(captchaResponse ? { captchaResponse } : {}),
      ...(newDeviceOtp ? { NewDeviceOtp: newDeviceOtp.trim() } : {}),
      ...loginSecondFactorForm(twoFactor),
    },
  });
  const tokenResponse = await readLoginToken<TokenResponse>(response);

  setMemoryAccessToken(tokenResponse.access_token);

  return { masterKey };
}

export async function getTurnstileConfigApi(): Promise<{
  enabled: boolean;
  siteKey: string | null;
}> {
  const response = await fetch("/api/config", {
    headers: { accept: "application/json" },
  });
  if (!response.ok)
    throw new Error(m.ui_unable_to_load_human_verification_settings());
  const config = (await response.json()) as {
    turnstile?: { enabled?: boolean; siteKey?: string | null };
  };
  return {
    enabled: config.turnstile?.enabled === true,
    siteKey: config.turnstile?.siteKey ?? null,
  };
}

export interface RegistrationConfig {
  signupsAllowed: boolean;
  invitationsAllowed: boolean;
  bootstrapRequired: boolean;
  adminPasswordConfigured: boolean;
  turnstileEnabled: boolean;
  turnstileSiteKey: string | null;
}

export async function getRegistrationConfigApi(): Promise<RegistrationConfig> {
  const response = await fetch("/api/config", {
    headers: { accept: "application/json" },
  });
  if (!response.ok)
    throw new Error(m.ui_unable_to_load_registration_settings_2());
  const config = (await response.json()) as {
    registration?: Partial<RegistrationConfig>;
    turnstile?: { enabled?: boolean; siteKey?: string | null };
  };
  return {
    signupsAllowed: config.registration?.signupsAllowed === true,
    invitationsAllowed: config.registration?.invitationsAllowed === true,
    bootstrapRequired: config.registration?.bootstrapRequired === true,
    adminPasswordConfigured:
      config.registration?.adminPasswordConfigured === true,
    turnstileEnabled: config.turnstile?.enabled === true,
    turnstileSiteKey: config.turnstile?.siteKey ?? null,
  };
}

export function isTwoFactorRequiredError(error: unknown): boolean {
  if (
    !(error instanceof ApiError) ||
    !error.payload ||
    typeof error.payload !== "object"
  )
    return false;
  const payload = error.payload as Record<string, unknown>;
  return (
    payload.error_description === "Two factor required." ||
    "TwoFactorProviders" in payload
  );
}

export function twoFactorPasskeyChallengeFromError(
  error: unknown,
): { options: unknown; token: string } | null {
  if (
    !(error instanceof ApiError) ||
    !error.payload ||
    typeof error.payload !== "object"
  )
    return null;
  const payload = error.payload as Record<string, unknown>;
  const customResponse = asRecord(payload.CustomResponse);
  const providers =
    asRecord(payload.TwoFactorProviders2) ??
    asRecord(customResponse?.TwoFactorProviders2);
  const provider = asRecord(providers?.["7"]);
  const challenge = asRecord(provider?.Challenge ?? provider?.challenge);
  if (!challenge?.options || !challenge?.token) return null;
  return { options: challenge.options, token: String(challenge.token) };
}

export function twoFactorProvidersFromError(error: unknown): string[] {
  if (
    !(error instanceof ApiError) ||
    !error.payload ||
    typeof error.payload !== "object"
  )
    return [];
  const payload = error.payload as Record<string, unknown>;
  const customResponse = asRecord(payload.CustomResponse);
  const providers =
    payload.TwoFactorProviders ?? customResponse?.TwoFactorProviders;
  return Array.isArray(providers) ? providers.map(String) : [];
}

export async function loginWithPasskeyApi(): Promise<{
  accessToken: string;
  vaultKey?: VaultSymmetricKey;
  masterPasswordUnlock?: MasterPasswordKdf & {
    email: string;
    profileKey: string;
  };
}> {
  const options = (await rpcJson(
    await rpc.identity.accounts.webauthn["assertion-options"].$get(),
  )) as unknown as { options: unknown; token: string };
  const assertion = await assertAccountPasskey(options);
  const response = await rpc.identity.connect.token.$post({
    form: {
      grant_type: "webauthn",
      client_id: "web",
      token: assertion.token,
      deviceResponse: JSON.stringify(assertion.deviceResponse),
    },
  });
  const token = await readLoginToken<PasskeyLoginToken>(response);
  if (!token.access_token)
    throw new Error(m.ui_passkey_login_did_not_return_an_access_token());
  const decryption =
    token.UserDecryptionOptions ?? token.userDecryptionOptions ?? {};
  const prfOption =
    decryption.WebAuthnPrfOption ?? decryption.webAuthnPrfOption;
  const vaultKey =
    assertion.prfKey && prfOption
      ? await unlockVaultKeyWithAccountPasskeyPrf(assertion.prfKey, prfOption)
      : undefined;
  setMemoryAccessToken(token.access_token);
  if (vaultKey) {
    return {
      accessToken: token.access_token,
      vaultKey,
    };
  }
  const unlock =
    asRecord(
      decryption.MasterPasswordUnlock ?? decryption.masterPasswordUnlock,
    ) ?? {};
  const unlockKdf = asRecord(unlock.Kdf ?? unlock.kdf) ?? {};
  return {
    accessToken: token.access_token,
    masterPasswordUnlock: {
      email: String(unlock.Salt ?? unlock.salt ?? ""),
      kdf: Number(unlockKdf.KdfType ?? unlockKdf.kdfType ?? 0),
      kdfIterations: Number(
        unlockKdf.Iterations ??
          unlockKdf.iterations ??
          token.KdfIterations ??
          600_000,
      ),
      kdfMemory: Number(unlockKdf.Memory ?? unlockKdf.memory ?? 0) || null,
      kdfParallelism:
        Number(unlockKdf.Parallelism ?? unlockKdf.parallelism ?? 0) || null,
      profileKey: String(
        unlock.MasterKeyWrappedUserKey ??
          unlock.masterKeyWrappedUserKey ??
          token.Key ??
          "",
      ),
    },
  };
}

/**
 * 3. Register: Derive keys and submit registration payload
 *    Returns 204 — do not call .json()
 */
export async function register(
  email: string,
  password: string,
  name?: string,
  hint?: string,
  iterations = 600_000,
  inviteCode?: string,
  adminPassword?: string,
  captchaResponse?: string,
): Promise<void> {
  const { createV2RegistrationKeys } = await import(
    "./v2-account-registration"
  );
  const normalizedEmail = email.toLowerCase().trim();
  const masterKey = await deriveMasterKey(
    password,
    normalizedEmail,
    iterations,
  );
  let masterPasswordHash: string;
  let keys: Awaited<ReturnType<typeof createV2RegistrationKeys>>;
  try {
    masterPasswordHash = await deriveMasterPasswordHash(masterKey, password);
    keys = await createV2RegistrationKeys(masterKey);
  } finally {
    new Uint8Array(masterKey).fill(0);
  }

  rpcVoid(
    await rpc.api.edgewarden.accounts.register.$post({
      json: {
        email: normalizedEmail,
        masterPasswordHash,
        masterPasswordHint: hint || undefined,
        ...keys,
        kdf: KdfType.Pbkdf2,
        kdfIterations: iterations,
        name: name || undefined,
        inviteCode: inviteCode?.trim() || undefined,
        adminPassword: adminPassword || undefined,
        captchaResponse: captchaResponse || undefined,
      },
    }),
  );
}
