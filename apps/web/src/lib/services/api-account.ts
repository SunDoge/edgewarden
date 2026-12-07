import type { InferRequestType } from "hono/client";
import { rewrapUserKeyForMasterPassword } from "./crypto";
import { rpc, rpcJson, rpcVoid } from "./rpc";
import type {
  AccountDevice,
  AccountPasskey,
  AccountProfile,
  ApiList,
  TwoFactorProvider,
} from "./account-types";

type UpdateProfilePayload = InferRequestType<
  typeof rpc.api.accounts.profile.$put
>["json"];
type ChangePasswordPayload = InferRequestType<
  typeof rpc.api.accounts.password.$post
>["json"];
type ChangeKdfPayload = InferRequestType<
  typeof rpc.api.accounts.kdf.$post
>["json"];
export type AccountKdfSettings = ChangeKdfPayload["unlockData"]["kdf"];

// ── Account and security APIs ──────────────────────────────────────────────

export async function fetchProfileApi(): Promise<AccountProfile> {
  return (await rpcJson(
    await rpc.api.accounts.profile.$get(),
  )) as AccountProfile;
}

export async function requestAccountEmailVerification(): Promise<void> {
  rpcVoid(await rpc.api.accounts["verify-email"].$post());
}

export async function requestAccountDeletionLink(email: string): Promise<void> {
  rpcVoid(await rpc.api.accounts["delete-recover"].$post({ json: { email } }));
}

export async function confirmAccountDeletionLink(
  userId: string,
  token: string,
): Promise<void> {
  rpcVoid(
    await rpc.api.accounts["delete-recover-token"].$post({
      json: { userId, token },
    }),
  );
}

export async function confirmAccountEmailVerification(
  userId: string,
  token: string,
): Promise<void> {
  rpcVoid(
    await rpc.api.accounts["verify-email-token"].$post({
      json: { userId, token },
    }),
  );
}

export async function requestAccountEmailChange(
  newEmail: string,
  masterPasswordHash: string,
): Promise<void> {
  rpcVoid(
    await rpc.api.accounts["email-token"].$post({
      json: { newEmail, masterPasswordHash },
    }),
  );
}

type ChangeEmailPayload = InferRequestType<
  typeof rpc.api.accounts.email.$post
>["json"];

export async function changeAccountEmail(
  payload: ChangeEmailPayload,
): Promise<void> {
  rpcVoid(await rpc.api.accounts.email.$post({ json: payload }));
}

export async function updateProfileApi(
  payload: UpdateProfilePayload,
): Promise<AccountProfile> {
  return (await rpcJson(
    await rpc.api.accounts.profile.$put({ json: payload }),
  )) as AccountProfile;
}

export async function changePasswordApi(
  payload: ChangePasswordPayload,
): Promise<void> {
  rpcVoid(await rpc.api.accounts.password.$post({ json: payload }));
}

export async function changeMasterPasswordApi(args: {
  profile: AccountProfile;
  currentPassword: string;
  newPassword: string;
  masterPasswordHint?: string | null;
}): Promise<void> {
  const { profile, currentPassword, newPassword, masterPasswordHint } = args;
  const salt = profile.masterPasswordSalt ?? profile.email;
  const wrapped = await rewrapUserKeyForMasterPassword({
    email: salt,
    kdf: profile,
    profileKey: profile.key,
    currentPassword,
    newPassword,
  });
  const base = {
    masterPasswordHash: wrapped.currentMasterPasswordHash,
    masterPasswordHint,
  };
  if (wrapped.containedKeyId === null) {
    await changePasswordApi({
      ...base,
      newMasterPasswordHash: wrapped.newMasterPasswordHash,
      key: wrapped.protectedUserKey,
    });
    return;
  }
  const kdfType = profile.kdf;
  if (kdfType !== 0 && kdfType !== 1) throw new Error("Invalid account KDF");
  const kdf: NonNullable<ChangePasswordPayload["unlockData"]>["kdf"] = {
    kdfType,
    iterations: profile.kdfIterations,
    memory: profile.kdfMemory,
    parallelism: profile.kdfParallelism,
  };
  await changePasswordApi({
    ...base,
    authenticationData: {
      kdf,
      salt,
      masterPasswordAuthenticationHash: wrapped.newMasterPasswordHash,
    },
    unlockData: {
      kdf,
      salt,
      masterKeyWrappedUserKey: wrapped.protectedUserKey,
      containedKeyId: wrapped.containedKeyId,
    },
  });
}

export async function changeKdfApi(
  profile: AccountProfile,
  password: string,
  kdf: AccountKdfSettings,
): Promise<void> {
  const salt = profile.masterPasswordSalt ?? profile.email;
  const wrapped = await rewrapUserKeyForMasterPassword({
    email: salt,
    currentPassword: password,
    newPassword: password,
    kdf: profile,
    nextKdf: {
      kdf: kdf.kdfType,
      kdfIterations: kdf.iterations,
      kdfMemory: kdf.memory,
      kdfParallelism: kdf.parallelism,
    },
    profileKey: profile.key,
  });
  rpcVoid(
    await rpc.api.accounts.kdf.$post({
      json: {
        masterPasswordHash: wrapped.currentMasterPasswordHash,
        authenticationData: {
          kdf,
          salt,
          masterPasswordAuthenticationHash: wrapped.newMasterPasswordHash,
        },
        unlockData: {
          kdf,
          salt,
          masterKeyWrappedUserKey: wrapped.protectedUserKey,
          containedKeyId: wrapped.containedKeyId,
        },
      },
    }),
  );
}

export async function fetchApiKeyApi(
  masterPasswordHash: string,
): Promise<{ apiKey: string }> {
  return rpcJson(
    await rpc.api.accounts["api-key"].$post({ json: { masterPasswordHash } }),
  ) as Promise<{
    apiKey: string;
  }>;
}

export async function rotateApiKeyApi(
  masterPasswordHash: string,
): Promise<{ apiKey: string }> {
  return rpcJson(
    await rpc.api.accounts["rotate-api-key"].$post({
      json: { masterPasswordHash },
    }),
  ) as Promise<{ apiKey: string }>;
}

export async function fetchDevicesApi(): Promise<ApiList<AccountDevice>> {
  return (await rpcJson(
    await rpc.api.devices.$get(),
  )) as ApiList<AccountDevice>;
}

export async function renameDeviceApi(
  id: string,
  name: string,
): Promise<AccountDevice> {
  return (await rpcJson(
    await rpc.api.edgewarden.devices[":id"].name.$put({
      param: { id },
      json: { name },
    }),
  )) as AccountDevice;
}

export async function deleteDeviceApi(id: string): Promise<void> {
  rpcVoid(await rpc.api.devices[":id"].$delete({ param: { id } }));
}

export async function deleteDevicesApi(ids: string[]): Promise<void> {
  rpcVoid(await rpc.api.edgewarden.devices.delete.$post({ json: { ids } }));
}

export async function deleteAllDevicesApi(
  masterPasswordHash: string,
): Promise<void> {
  rpcVoid(
    await rpc.api.edgewarden.devices.$delete({ json: { masterPasswordHash } }),
  );
}

export async function deauthorizeSessionsApi(
  masterPasswordHash: string,
): Promise<void> {
  rpcVoid(
    await rpc.api.accounts["security-stamp"].$post({
      json: { masterPasswordHash },
    }),
  );
}

export async function deleteAccountApi(
  masterPasswordHash: string,
): Promise<void> {
  rpcVoid(await rpc.api.accounts.$delete({ json: { masterPasswordHash } }));
}

export async function fetchTwoFactorApi(): Promise<ApiList<TwoFactorProvider>> {
  return (await rpcJson(
    await rpc.api["two-factor"].$get(),
  )) as ApiList<TwoFactorProvider>;
}

export async function getAuthenticatorApi(masterPasswordHash: string): Promise<{
  authenticator: { key: string; enabled: boolean };
  userVerificationToken: string;
}> {
  return rpcJson(
    await rpc.api["two-factor"]["get-authenticator"].$post({
      json: { masterPasswordHash },
    }),
  ) as Promise<{
    authenticator: { key: string; enabled: boolean };
    userVerificationToken: string;
  }>;
}

export async function enableAuthenticatorApi(
  key: string,
  token: string,
  userVerificationToken: string,
): Promise<{
  authenticator: { key: string; enabled: boolean };
  recoveryCode: string;
}> {
  return (await rpcJson(
    await rpc.api["two-factor"].authenticator.$put({
      json: { key, token, userVerificationToken },
    }),
  )) as {
    authenticator: { key: string; enabled: boolean };
    recoveryCode: string;
  };
}

export async function disableTwoFactorApi(
  masterPasswordHash: string,
): Promise<void> {
  rpcVoid(
    await rpc.api.edgewarden["two-factor"].disable.$post({
      json: { masterPasswordHash },
    }),
  );
}

export async function fetchRecoveryCodeApi(
  masterPasswordHash: string,
): Promise<{ code: string | null }> {
  return rpcJson(
    await rpc.api["two-factor"]["get-recover"].$post({
      json: { masterPasswordHash },
    }),
  ) as Promise<{ code: string | null }>;
}

export async function listAccountPasskeysApi(): Promise<
  ApiList<AccountPasskey>
> {
  return (await rpcJson(
    await rpc.api.webauthn.$get(),
  )) as ApiList<AccountPasskey>;
}

export async function getAccountPasskeyAttestationOptionsApi(
  masterPasswordHash: string,
): Promise<{ options: unknown; token: string }> {
  return rpcJson(
    await rpc.api.webauthn["attestation-options"].$post({
      json: { masterPasswordHash },
    }),
  ) as Promise<{ options: unknown; token: string }>;
}

export async function getAccountPasskeyAssertionOptionsApi(
  masterPasswordHash: string,
  credentialId: string,
): Promise<{ options: unknown; token: string }> {
  return rpcJson(
    await rpc.api.webauthn["assertion-options"].$post({
      json: { masterPasswordHash, credentialId },
    }),
  ) as Promise<{ options: unknown; token: string }>;
}

export async function createAccountPasskeyApi(payload: {
  token: string;
  deviceResponse: unknown;
  name?: string;
  supportsPrf?: boolean;
  encryptedUserKey?: string;
  encryptedPublicKey?: string;
  encryptedPrivateKey?: string;
}): Promise<AccountPasskey> {
  return (await rpcJson(
    await rpc.api.webauthn.$post({ json: payload }),
  )) as AccountPasskey;
}

export async function updateAccountPasskeyEncryptionApi(payload: {
  token: string;
  deviceResponse: unknown;
  encryptedUserKey: string;
  encryptedPublicKey: string;
  encryptedPrivateKey: string;
}): Promise<AccountPasskey> {
  return (await rpcJson(
    await rpc.api.webauthn.$put({ json: payload }),
  )) as AccountPasskey;
}

export async function deleteAccountPasskeyApi(
  id: string,
  masterPasswordHash: string,
): Promise<void> {
  rpcVoid(
    await rpc.api.webauthn[":id"].delete.$post({
      param: { id },
      json: { masterPasswordHash },
    }),
  );
}
