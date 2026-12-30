import * as m from "#lib/paraglide/messages.js";
import { long as fingerprintWords } from "@wordlist/english-eff/long";
import type { TokenResponse } from "@edgewarden/shared";
import { type LoginSecondFactor, loginSecondFactorForm } from "./api-auth";
import {
  browserDeviceName,
  getOrCreateDeviceIdentifier,
  WEB_DEVICE_TYPE,
} from "./client-device";
import { rpc, rpcJson, rpcVoid, readLoginToken } from "./rpc";
import {
  decodeAccountUserKey,
  decryptAccountKeyEnvelope,
  wrapAccountUserKey,
} from "./account-key-rsa";
import type { VaultSymmetricKey } from "./vault-v2-crypto";
import {
  bytesToBase64,
  base64ToBytes,
  hkdfExpand,
  toBufferSource,
} from "./crypto";

export interface AuthRequest {
  id: string;
  requestDeviceIdentifier: string;
  requestDeviceTypeValue: number;
  requestDeviceType: string;
  requestIpAddress: string | null;
  requestCountryName: string | null;
  publicKey: string;
  creationDate: string;
  approved: boolean | null;
  responseDate: string | null;
  key: string | null;
  masterPasswordHash: string | null;
  fingerprintPhrase: string;
  purpose?: "unlock";
}

interface AuthRequestsResponse {
  data?: unknown[];
}

export function normalizeAuthRequest(
  value: unknown,
): Omit<AuthRequest, "fingerprintPhrase"> {
  const raw =
    value && typeof value === "object"
      ? (value as Record<string, unknown>)
      : {};
  const parsedDeviceType = Number(
    raw.requestDeviceTypeValue ??
      (typeof raw.requestDeviceType === "number" ? raw.requestDeviceType : 14),
  );
  const requestDeviceTypeValue = Number.isInteger(parsedDeviceType)
    ? parsedDeviceType
    : 14;

  return {
    id: String(raw.id ?? ""),
    requestDeviceIdentifier: String(raw.requestDeviceIdentifier ?? ""),
    requestDeviceTypeValue,
    requestDeviceType:
      typeof raw.requestDeviceType === "string" && raw.requestDeviceType
        ? raw.requestDeviceType
        : `Device type ${requestDeviceTypeValue}`,
    requestIpAddress:
      typeof raw.requestIpAddress === "string" ? raw.requestIpAddress : null,
    requestCountryName:
      typeof raw.requestCountryName === "string"
        ? raw.requestCountryName
        : null,
    publicKey: String(raw.publicKey ?? ""),
    creationDate: String(raw.creationDate ?? ""),
    approved:
      typeof raw.requestApproved === "boolean"
        ? raw.requestApproved
        : typeof raw.approved === "boolean"
          ? raw.approved
          : null,
    responseDate:
      typeof raw.responseDate === "string" ? raw.responseDate : null,
    ...(raw.purpose === "unlock" ? { purpose: "unlock" as const } : {}),
    key: typeof raw.key === "string" ? raw.key : null,
    masterPasswordHash:
      typeof raw.masterPasswordHash === "string"
        ? raw.masterPasswordHash
        : null,
  };
}

export interface DeviceLoginRequest {
  id: string;
  email: string;
  accessCode: string;
  privateKey: CryptoKey;
  publicKey: string;
  fingerprintPhrase: string;
  creationDate: string;
}

export type ApprovedDeviceLogin = {
  request: DeviceLoginRequest;
} & ({ vaultKey: VaultSymmetricKey } | { masterKey: ArrayBuffer });

function randomAlphanumeric(length: number): string {
  const alphabet =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
  const output: string[] = [];
  while (output.length < length) {
    const bytes = crypto.getRandomValues(new Uint8Array(length));
    for (const byte of bytes) {
      // Reject the biased tail because 256 is not divisible by 62.
      if (byte >= 248) continue;
      output.push(alphabet[byte % alphabet.length]!);
      if (output.length === length) break;
    }
  }
  return output.join("");
}

async function createDeviceApprovalKeyPair() {
  const pair = await crypto.subtle.generateKey(
    {
      name: "RSA-OAEP",
      modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: "SHA-1",
    },
    false,
    ["encrypt", "decrypt"],
  );
  const publicKeyBytes = new Uint8Array(
    await crypto.subtle.exportKey("spki", pair.publicKey),
  );
  const publicKey = bytesToBase64(publicKeyBytes);
  return { publicKey, privateKey: pair.privateKey };
}

export async function createDeviceLoginRequest(
  email: string,
): Promise<DeviceLoginRequest> {
  const normalizedEmail = email.trim().toLowerCase();
  const { publicKey, privateKey } = await createDeviceApprovalKeyPair();
  const accessCode = randomAlphanumeric(25);
  const response = normalizeAuthRequest(
    await rpcJson(
      await rpc.api["auth-requests"].$post(
        {
          json: {
            email: normalizedEmail,
            type: 0,
            deviceIdentifier: getOrCreateDeviceIdentifier(),
            accessCode,
            publicKey,
          },
        },
        {
          headers: { "Device-Type": String(WEB_DEVICE_TYPE) },
        },
      ),
    ),
  );
  return {
    id: response.id,
    email: normalizedEmail,
    accessCode,
    privateKey,
    publicKey,
    fingerprintPhrase: await publicKeyFingerprintPhrase(
      normalizedEmail,
      publicKey,
    ),
    creationDate: response.creationDate,
  };
}

export type DeviceUnlockRequest = {
  id: string;
  privateKey: CryptoKey;
  fingerprintPhrase: string;
};

export type DeviceUnlockKey =
  { vaultKey: VaultSymmetricKey } | { masterKey: ArrayBuffer };

export async function createDeviceUnlockRequestApi(
  email: string,
): Promise<DeviceUnlockRequest> {
  const { publicKey, privateKey } = await createDeviceApprovalKeyPair();
  const fingerprintPhrase = await publicKeyFingerprintPhrase(email, publicKey);
  const { id } = (await rpcJson(
    await rpc.api.edgewarden["unlock-requests"].$post({ json: { publicKey } }),
  )) as { id: string };
  return { id, privateKey, fingerprintPhrase };
}

export async function pollDeviceUnlockRequest(
  request: DeviceUnlockRequest,
  signal: AbortSignal,
): Promise<"pending" | "declined" | DeviceUnlockKey> {
  const result = (await rpcJson(
    await rpc.api.edgewarden["unlock-requests"][":id"].redeem.$post(
      { param: { id: request.id } },
      { init: { signal } },
    ),
  )) as
    | { status: "pending" | "declined" }
    | { status: "approved"; key: string; masterKey: boolean };
  if (result.status !== "approved") return result.status;
  if (!result.masterKey)
    return {
      vaultKey: await decryptApprovedVaultKey(result.key, request.privateKey),
    };
  const raw = await decryptAccountKeyEnvelope(request.privateKey, result.key);
  try {
    if (raw.length !== 32)
      throw new Error(m.ui_invalid_vault_key_length_in_approval_response());
    return { masterKey: raw.slice().buffer };
  } finally {
    raw.fill(0);
  }
}

export async function cancelDeviceUnlockRequestApi(id: string): Promise<void> {
  rpcVoid(
    await rpc.api.edgewarden["unlock-requests"][":id"].$delete({
      param: { id },
    }),
  );
}

export async function pollDeviceLoginRequest(
  request: DeviceLoginRequest,
): Promise<"pending" | "declined" | ApprovedDeviceLogin> {
  const response = normalizeAuthRequest(
    await rpcJson(
      await rpc.api["auth-requests"][":id"].response.$get({
        param: { id: request.id },
        query: { code: request.accessCode },
      }),
    ),
  );
  if (!response.responseDate) return "pending";
  if (!response.approved) return "declined";
  if (!response.key)
    throw new Error(m.ui_the_approval_response_is_missing_a_valid_vault_key());
  if (response.masterPasswordHash) {
    const raw = await decryptAccountKeyEnvelope(
      request.privateKey,
      response.key,
    );
    if (raw.length !== 32)
      throw new Error(m.ui_invalid_vault_key_length_in_approval_response());
    return { request, masterKey: toBufferSource(raw) };
  }
  return {
    request,
    vaultKey: await decryptApprovedVaultKey(response.key, request.privateKey),
  };
}

export async function decryptApprovedVaultKey(
  encryptedKey: string,
  privateKey: CryptoKey,
): Promise<VaultSymmetricKey> {
  if (!encryptedKey.startsWith("4."))
    throw new Error(m.ui_the_approval_response_is_missing_a_valid_vault_key());
  const raw = await decryptAccountKeyEnvelope(privateKey, encryptedKey);
  try {
    return await decodeAccountUserKey(raw);
  } catch {
    throw new Error(m.ui_invalid_vault_key_length_in_approval_response());
  } finally {
    raw.fill(0);
  }
}

export async function exchangeApprovedDeviceLogin(
  approved: ApprovedDeviceLogin,
  twoFactor?: LoginSecondFactor,
): Promise<{
  accessToken: string;
  vaultKey: VaultSymmetricKey;
}> {
  const { request } = approved;
  const token = await readLoginToken<TokenResponse>(
    await rpc.identity.connect.token.$post({
      form: {
        grant_type: "password",
        username: request.email,
        password: request.accessCode,
        authRequest: request.id,
        client_id: "web",
        deviceIdentifier: getOrCreateDeviceIdentifier(),
        deviceName: browserDeviceName(),
        deviceType: String(WEB_DEVICE_TYPE),
        ...loginSecondFactorForm(twoFactor),
      },
    }),
  );
  const vaultKey =
    "vaultKey" in approved
      ? approved.vaultKey
      : await (await import("./vault-v2-crypto")).unlockPasswordWrappedVaultKey(
          token.Key,
          approved.masterKey,
        );
  return {
    accessToken: token.access_token,
    vaultKey,
  };
}

export async function publicKeyFingerprintPhrase(
  email: string,
  publicKey: string,
): Promise<string> {
  // Bitwarden treats the DER-encoded public key itself as an HKDF PRK.
  const fingerprint = await hkdfExpand(
    base64ToBytes(publicKey),
    email.trim().toLowerCase(),
    32,
  );
  const entropyPerWord = Math.log2(fingerprintWords.length);
  let wordsRemaining = Math.ceil(64 / entropyPerWord);
  let value = 0n;
  for (const byte of fingerprint) value = value * 256n + BigInt(byte);

  const phrase: string[] = [];
  const wordCount = BigInt(fingerprintWords.length);
  while (wordsRemaining > 0) {
    phrase.push(fingerprintWords[Number(value % wordCount)]!);
    value /= wordCount;
    wordsRemaining -= 1;
  }
  return phrase.join("-");
}

export async function listPendingAuthRequestsApi(
  email: string,
): Promise<AuthRequest[]> {
  const result = await rpcJson<AuthRequestsResponse>(
    await rpc.api["auth-requests"].pending.$get(),
  );
  return Promise.all(
    (result.data ?? []).map(async (row) => {
      const request = normalizeAuthRequest(row);
      let fingerprintPhrase = "";
      try {
        fingerprintPhrase = await publicKeyFingerprintPhrase(
          email,
          request.publicKey,
        );
      } catch {
        /* malformed requests remain rejectable */
      }
      return { ...request, fingerprintPhrase };
    }),
  );
}

export async function encryptVaultKeyForAuthRequest(
  requestPublicKey: string,
  vaultKey: VaultSymmetricKey,
): Promise<string> {
  if (
    vaultKey.algorithm === "legacy" &&
    (vaultKey.encKey.length !== 32 || vaultKey.macKey.length !== 32)
  )
    throw new Error(m.ui_invalid_vault_key());
  const publicKey = await crypto.subtle.importKey(
    "spki",
    toBufferSource(base64ToBytes(requestPublicKey)),
    { name: "RSA-OAEP", hash: "SHA-1" },
    false,
    ["encrypt"],
  );
  return wrapAccountUserKey(publicKey, vaultKey);
}

export async function respondToAuthRequestApi(
  id: string,
  approved: boolean,
  key?: string,
): Promise<void> {
  rpcVoid(
    await rpc.api["auth-requests"][":id"].$put({
      param: { id },
      json: {
        requestApproved: approved,
        deviceIdentifier: getOrCreateDeviceIdentifier(),
        key: approved ? key : null,
        masterPasswordHash: null,
      },
    }),
  );
}
