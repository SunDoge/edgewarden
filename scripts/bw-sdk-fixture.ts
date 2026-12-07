import assert from "node:assert/strict";
import { createRequire } from "node:module";
import { resolve } from "node:path";

const require = createRequire(import.meta.url);

export function loadSdk() {
  const sdkModulePath = process.env.BW_V2_SDK;
  assert(
    sdkModulePath,
    "Set BW_V2_SDK to the Node entry of @bitwarden/sdk-internal",
  );
  return require(resolve(sdkModulePath));
}

export async function withAccountSdk<T>(
  {
    server,
    email,
    password,
  }: { server: string; email: string; password: string },
  accessToken: string,
  flags: Record<string, boolean>,
  previous: {
    profile: {
      id: string;
      privateKey: string;
      accountKeys?: {
        publicKeyEncryptionKeyPair: { signedPublicKey: string };
        signatureKeyPair: { wrappedSigningKey: string } | null;
        securityState: { securityState: string } | null;
      };
    };
    userDecryption: {
      masterPasswordUnlock: {
        kdf: { iterations: number };
        masterKeyWrappedUserKey: string;
        salt: string;
        containedKeyId: string | null;
      };
    };
  },
  run: (sdk: any) => Promise<T>,
): Promise<T> {
  const { ManagedSettingsClient, PasswordManagerClient } = loadSdk();
  const managedSettings = new ManagedSettingsClient();
  const sdk = new PasswordManagerClient(
    { get_access_token: async () => accessToken },
    { identityUrl: `${server}/identity`, apiUrl: `${server}/api` },
    managedSettings,
  );
  const state = new Map<string, unknown>();
  const bridge = sdk.km_state_bridge();
  const crypto = sdk.crypto();
  const platform = sdk.platform();
  const unlock = previous.userDecryption.masterPasswordUnlock;
  const kdf = { pBKDF2: { iterations: unlock.kdf.iterations } };
  const masterPasswordUnlock = {
    ...unlock,
    kdf,
    containedKeyId: unlock.containedKeyId ?? undefined,
  };
  const accountKeys = previous.profile.accountKeys;
  try {
    await platform.load_flags(new Map(Object.entries(flags)));
    bridge.register_bridge_impl(
      new Proxy(
        {},
        {
          get: (_target, property: string) => {
            const field = property.slice(property.indexOf("_") + 1);
            if (property.startsWith("get_"))
              return async () => state.get(field) ?? null;
            if (property.startsWith("set_"))
              return async (value: unknown) => void state.set(field, value);
            if (property.startsWith("clear_"))
              return async () => void state.delete(field);
          },
        },
      ),
    );
    state.set("masterpassword_unlock_data", masterPasswordUnlock);
    await crypto.initialize_user_crypto({
      userId: previous.profile.id,
      email,
      kdfParams: kdf,
      accountCryptographicState:
        accountKeys?.signatureKeyPair && accountKeys.securityState
          ? {
              V2: {
                private_key: previous.profile.privateKey,
                signed_public_key:
                  accountKeys.publicKeyEncryptionKeyPair.signedPublicKey,
                signing_key: accountKeys.signatureKeyPair.wrappedSigningKey,
                security_state: accountKeys.securityState.securityState,
              },
            }
          : { V1: { private_key: previous.profile.privateKey } },
      method: {
        masterPasswordUnlock: {
          password,
          master_password_unlock: masterPasswordUnlock,
        },
      },
    });
    return await run(sdk);
  } finally {
    platform.free();
    crypto.free();
    bridge.free();
    sdk.free();
    managedSettings.free();
    state.clear();
  }
}
