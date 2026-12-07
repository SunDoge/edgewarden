import {
  base64ToBytes,
  bytesToBase64,
  concatBytes,
  decryptBw,
  toBufferSource,
} from "./crypto.ts";
import { importAccountPrivateKeyBytes } from "./organization-crypto.ts";
import type { VaultSymmetricKey } from "./vault-v2-crypto";

export function importAccountPublicKey(publicKey: string): Promise<CryptoKey> {
  return crypto.subtle.importKey(
    "spki",
    toBufferSource(base64ToBytes(publicKey)),
    { name: "RSA-OAEP", hash: "SHA-1" },
    false,
    ["encrypt"],
  );
}

export async function openAccountPrivateKey(
  encryptedPrivateKey: string,
  userKey: VaultSymmetricKey,
): Promise<CryptoKey> {
  const bytes =
    userKey.algorithm === "legacy"
      ? await decryptBw(encryptedPrivateKey, userKey.encKey, userKey.macKey)
      : await (await import("./vault-v2-crypto.ts")).decryptV2AccountPrivateKey(
          encryptedPrivateKey,
          userKey,
        );
  try {
    return await importAccountPrivateKeyBytes(bytes);
  } finally {
    bytes.fill(0);
  }
}

export async function wrapAccountUserKey(
  publicKey: CryptoKey,
  key: VaultSymmetricKey,
): Promise<string> {
  let raw: Uint8Array;
  if (key.algorithm === "legacy") {
    if (key.encKey.length !== 32 || key.macKey.length !== 32)
      throw new Error("Invalid vault key");
    raw = concatBytes(key.encKey, key.macKey);
  } else {
    raw = (await import("./vault-v2-crypto.ts")).encodePortableVaultKey(key);
  }
  try {
    const wrapped = await crypto.subtle.encrypt(
      { name: "RSA-OAEP" },
      publicKey,
      toBufferSource(raw),
    );
    return `4.${bytesToBase64(new Uint8Array(wrapped))}`;
  } finally {
    raw.fill(0);
  }
}

export async function decryptAccountKeyEnvelope(
  privateKey: CryptoKey,
  envelope: string,
): Promise<Uint8Array> {
  if (!/^4\.[A-Za-z0-9+/]+={0,2}$/.test(envelope))
    throw new Error("Invalid account key envelope");
  return new Uint8Array(
    await crypto.subtle.decrypt(
      { name: "RSA-OAEP" },
      privateKey,
      toBufferSource(base64ToBytes(envelope.slice(2))),
    ),
  );
}

export async function decodeAccountUserKey(
  raw: Uint8Array,
): Promise<VaultSymmetricKey> {
  if (raw.length === 64)
    return {
      algorithm: "legacy",
      encKey: raw.slice(0, 32),
      macKey: raw.slice(32),
    };
  if (raw.length < 65) throw new Error("Invalid vault key length");
  return (await import("./vault-v2-crypto.ts")).decodeVaultKey(raw);
}
