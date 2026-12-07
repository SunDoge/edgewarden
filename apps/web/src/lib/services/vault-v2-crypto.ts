import { cmac } from "@noble/ciphers/aes.js";
import { xchacha20poly1305 } from "@noble/ciphers/chacha.js";
import { decode, encode } from "cbor2";
import {
  base64ToBytes,
  bytesToBase64,
  concatBytes,
  constantTimeEqual,
  decryptBw,
  encryptBw,
  hkdfExpand,
  toBufferSource,
} from "./crypto.ts";

const AES_GCM = 3;
const XCHACHA20 = -70000;
const XAES_GCM = -70010;
const COSE_KEY = 101;
const PKCS8_PRIVATE_KEY = 284;
const LEGACY_KEY = "application/x.bitwarden.legacy-key";
const PADDED_UTF8 = "application/x.bitwarden.utf8-padded";
const PADDED_CBOR = "application/x.bitwarden.cbor-padded";
const OCTET_STREAM = 42;
const SPKI_PUBLIC_KEY = "application/x.bitwarden.spki-public-key";
const OBJECT_NAMESPACE = -80002;
const CONTENT_NAMESPACE = -80001;
const decodeOptions = {
  preferMap: true,
  rejectDuplicateKeys: true,
  maxDepth: 24,
};

export interface CoseVaultKey {
  algorithm: typeof AES_GCM | typeof XCHACHA20 | typeof XAES_GCM;
  id: Uint8Array;
  bytes: Uint8Array;
  operations: readonly number[];
}

export type VaultSymmetricKey =
  | CoseVaultKey
  | { algorithm: "legacy"; encKey: Uint8Array; macKey: Uint8Array };

function pad(bytes: Uint8Array, minimum: number): Uint8Array {
  const length = Math.max(1, minimum - bytes.length);
  const result = new Uint8Array(bytes.length + length).fill(length);
  result.set(bytes);
  return result;
}

export function vaultCoseKeyId(key: CoseVaultKey): string {
  return Array.from(key.id, (byte) => byte.toString(16).padStart(2, "0")).join(
    "",
  );
}

export function makeV2AccountKey(): CoseVaultKey {
  return {
    algorithm: XAES_GCM,
    id: crypto.getRandomValues(new Uint8Array(16)),
    bytes: crypto.getRandomValues(new Uint8Array(32)),
    operations: [3, 4, 5, 6],
  };
}

function aesParameters(key: CoseVaultKey, nonce: Uint8Array) {
  if (key.algorithm !== XAES_GCM) return { aesKey: key.bytes, iv: nonce };
  // C2SP XAES-256-GCM derives a fresh AES key from the first half of the nonce.
  const input = new Uint8Array(16);
  input.set([0, 1, 0x58, 0]);
  input.set(nonce.subarray(0, 12), 4);
  const aesKey = new Uint8Array(32);
  aesKey.set(cmac(input, key.bytes));
  input[1] = 2;
  aesKey.set(cmac(input, key.bytes), 16);
  return { aesKey, iv: nonce.subarray(12) };
}

async function importAesKey(
  key: CoseVaultKey,
  material: Uint8Array,
  usage: "encrypt" | "decrypt",
) {
  try {
    return await crypto.subtle.importKey(
      "raw",
      toBufferSource(material),
      "AES-GCM",
      false,
      [usage],
    );
  } finally {
    if (key.algorithm === XAES_GCM) material.fill(0);
  }
}

function coseAad(protectedBytes: Uint8Array): Uint8Array {
  return encode(["Encrypt0", protectedBytes, new Uint8Array()]);
}

async function encryptCose(
  plaintext: Uint8Array,
  key: CoseVaultKey,
  operation: 3 | 5,
  format: string | number,
  vaultItemEnvelope = false,
): Promise<string> {
  if (!key.operations.includes(operation))
    throw new Error("COSE key operation is not allowed");
  const headers = new Map<number, unknown>([
    [1, key.algorithm],
    [3, format],
    [4, key.id],
  ]);
  if (vaultItemEnvelope) {
    headers.set(OBJECT_NAMESPACE, 2);
    headers.set(CONTENT_NAMESPACE, 1);
  }
  const protectedBytes = encode(headers);
  const nonce = crypto.getRandomValues(
    new Uint8Array(key.algorithm === AES_GCM ? 12 : 24),
  );
  const aad = coseAad(protectedBytes);
  let ciphertext: Uint8Array;
  if (key.algorithm === XCHACHA20) {
    ciphertext = xchacha20poly1305(key.bytes, nonce, aad).encrypt(plaintext);
  } else {
    const { aesKey, iv } = aesParameters(key, nonce);
    const imported = await importAesKey(key, aesKey, "encrypt");
    ciphertext = new Uint8Array(
      await crypto.subtle.encrypt(
        {
          name: "AES-GCM",
          iv: toBufferSource(iv),
          additionalData: toBufferSource(aad),
        },
        imported,
        toBufferSource(plaintext),
      ),
    );
  }
  return bytesToBase64(
    encode([protectedBytes, new Map([[5, nonce]]), ciphertext]),
  );
}

function unpad(bytes: Uint8Array): Uint8Array {
  const length = bytes.at(-1) ?? 0;
  if (
    !length ||
    length > bytes.length ||
    bytes.subarray(-length).some((byte) => byte !== length)
  )
    throw new Error("Invalid Bitwarden padding");
  return bytes.subarray(0, bytes.length - length);
}

function decodeCoseKey(serialized: Uint8Array): CoseVaultKey {
  const key: unknown = decode(serialized, decodeOptions);
  if (!(key instanceof Map) || key.get(1) !== 4)
    throw new Error("Invalid COSE symmetric key");
  const algorithm = key.get(3);
  const id = key.get(2);
  const bytes = key.get(-1);
  const operations = key.get(4);
  if (
    (algorithm !== AES_GCM &&
      algorithm !== XCHACHA20 &&
      algorithm !== XAES_GCM) ||
    !(id instanceof Uint8Array) ||
    id.length !== 16 ||
    !(bytes instanceof Uint8Array) ||
    bytes.length !== 32 ||
    !Array.isArray(operations) ||
    operations.some((operation) => ![3, 4, 5, 6].includes(operation))
  )
    throw new Error("Unsupported COSE symmetric key");
  return { algorithm, id: id.slice(), bytes: bytes.slice(), operations };
}

export function decodeVaultKey(bytes: Uint8Array): VaultSymmetricKey {
  if (bytes.length === 64)
    return {
      algorithm: "legacy",
      encKey: bytes.slice(0, 32),
      macKey: bytes.slice(32),
    };
  if (bytes.length > 64) return decodeCoseKey(unpad(bytes));
  throw new Error("Invalid Bitwarden symmetric key");
}

function encodeCoseKey(key: CoseVaultKey): Uint8Array {
  return encode(
    new Map<number, unknown>([
      [1, 4],
      [2, key.id],
      [3, key.algorithm],
      [4, key.operations],
      [-1, key.bytes],
    ]),
  );
}

export function encodePortableVaultKey(key: CoseVaultKey): Uint8Array {
  const encoded = encodeCoseKey(key);
  try {
    return pad(encoded, 65);
  } finally {
    encoded.fill(0);
  }
}

async function decryptLegacyAuthenticatedKey(
  wrapped: string,
  key: { encKey: Uint8Array; macKey: Uint8Array },
): Promise<VaultSymmetricKey> {
  if (!wrapped.startsWith("2."))
    throw new Error("Invalid authenticated key envelope");
  return decodeVaultKey(await decryptBw(wrapped, key.encKey, key.macKey));
}

export async function unlockPasswordWrappedVaultKey(
  wrapped: string,
  masterKey: ArrayBuffer,
  { allowLegacyEnvelope = false }: { allowLegacyEnvelope?: boolean } = {},
): Promise<VaultSymmetricKey> {
  if (
    !wrapped.startsWith("2.") &&
    !(allowLegacyEnvelope && wrapped.startsWith("0."))
  )
    throw new Error("Invalid authenticated key envelope");
  const key = await passwordWrappingKey(masterKey);
  try {
    const bytes = await decryptBw(wrapped, key.encKey, key.macKey);
    try {
      return decodeVaultKey(bytes);
    } finally {
      bytes.fill(0);
    }
  } finally {
    key.encKey.fill(0);
    key.macKey.fill(0);
  }
}

async function passwordWrappingKey(masterKey: ArrayBuffer) {
  const [encKey, macKey] = await Promise.all([
    hkdfExpand(new Uint8Array(masterKey), "enc", 32),
    hkdfExpand(new Uint8Array(masterKey), "mac", 32),
  ]);
  return { algorithm: "legacy" as const, encKey, macKey };
}

export async function wrapVaultKeyForPassword(
  key: VaultSymmetricKey,
  masterKey: ArrayBuffer,
): Promise<string> {
  const wrappingKey = await passwordWrappingKey(masterKey);
  try {
    return await wrapVaultKey(wrappingKey, key);
  } finally {
    wrappingKey.encKey.fill(0);
    wrappingKey.macKey.fill(0);
  }
}

/** Verify a password against the key already held by the unlocked vault. */
export async function verifyPasswordWrappedVaultKey(
  wrapped: string,
  masterKey: ArrayBuffer,
  expected: VaultSymmetricKey,
): Promise<boolean> {
  const candidate = await unlockPasswordWrappedVaultKey(wrapped, masterKey, {
    allowLegacyEnvelope: expected.algorithm === "legacy",
  });
  if (candidate.algorithm === "legacy") {
    try {
      return (
        expected.algorithm === "legacy" &&
        constantTimeEqual(candidate.encKey, expected.encKey) &&
        constantTimeEqual(candidate.macKey, expected.macKey)
      );
    } finally {
      candidate.encKey.fill(0);
      candidate.macKey.fill(0);
    }
  }
  try {
    return (
      expected.algorithm === candidate.algorithm &&
      constantTimeEqual(candidate.id, expected.id) &&
      constantTimeEqual(candidate.bytes, expected.bytes)
    );
  } finally {
    candidate.bytes.fill(0);
  }
}

export async function upgradeUnlockedVaultKey(
  key: Extract<VaultSymmetricKey, { algorithm: "legacy" }>,
  token: { wrappedUserKey1: string; wrappedUserKey2: string },
): Promise<CoseVaultKey> {
  const upgraded = await decryptLegacyAuthenticatedKey(
    token.wrappedUserKey2,
    key,
  );
  if (upgraded.algorithm === "legacy")
    throw new Error("Invalid V2 upgrade key");
  const original = await unwrapVaultKey(token.wrappedUserKey1, upgraded);
  if (
    original.algorithm !== "legacy" ||
    original.encKey.some((byte, index) => byte !== key.encKey[index]) ||
    original.macKey.some((byte, index) => byte !== key.macKey[index])
  )
    throw new Error("V2 upgrade token does not match the unlocked account");
  return upgraded;
}

async function decryptCose(
  serialized: string,
  key: CoseVaultKey,
  operation: 4 | 6,
  formats: readonly (number | string)[],
  vaultItemEnvelope = false,
): Promise<{ bytes: Uint8Array; format: string | number }> {
  if (!key.operations.includes(operation))
    throw new Error("COSE key operation is not allowed");
  const object: unknown = decode(base64ToBytes(serialized), decodeOptions);
  if (!Array.isArray(object) || object.length !== 3)
    throw new Error("Invalid COSE Encrypt0 object");
  const [protectedBytes, unprotected, ciphertext] = object;
  if (
    !(protectedBytes instanceof Uint8Array) ||
    !(unprotected instanceof Map) ||
    !(ciphertext instanceof Uint8Array) ||
    ciphertext.length < 16
  )
    throw new Error("Invalid COSE Encrypt0 fields");
  const headers: unknown = decode(protectedBytes, decodeOptions);
  if (
    !(headers instanceof Map) ||
    headers.has(2) ||
    headers.has(5) ||
    headers.has(6) ||
    unprotected.size !== 1 ||
    !unprotected.has(5)
  )
    throw new Error("Unsupported COSE Encrypt0 headers");
  const id = headers.get(4);
  const format = headers.get(3);
  if (
    headers.get(1) !== key.algorithm ||
    !formats.includes(format) ||
    !(id instanceof Uint8Array) ||
    id.length !== key.id.length ||
    id.some((byte, index) => byte !== key.id[index])
  )
    throw new Error("COSE key or content format mismatch");
  if (
    vaultItemEnvelope
      ? headers.get(OBJECT_NAMESPACE) !== 2 ||
        headers.get(CONTENT_NAMESPACE) !== 1
      : headers.has(OBJECT_NAMESPACE) || headers.has(CONTENT_NAMESPACE)
  )
    throw new Error("Invalid Bitwarden envelope namespace");
  const nonce = unprotected.get(5);
  if (
    !(nonce instanceof Uint8Array) ||
    nonce.length !== (key.algorithm === AES_GCM ? 12 : 24)
  )
    throw new Error("Invalid COSE nonce");

  const aad = coseAad(protectedBytes);
  if (key.algorithm === XCHACHA20)
    return {
      bytes: xchacha20poly1305(key.bytes, nonce, aad).decrypt(ciphertext),
      format,
    };

  const { aesKey, iv } = aesParameters(key, nonce);
  const imported = await importAesKey(key, aesKey, "decrypt");
  const bytes = await crypto.subtle.decrypt(
    {
      name: "AES-GCM",
      iv: Uint8Array.from(iv),
      additionalData: Uint8Array.from(aad),
    },
    imported,
    Uint8Array.from(ciphertext),
  );
  return { bytes: new Uint8Array(bytes), format };
}

function extractCoseCiphertext(value: string): string {
  if (!value.startsWith("7."))
    throw new Error("Expected Bitwarden type 7 ciphertext");
  return value.slice(2);
}

export async function unwrapVaultKey(
  wrapped: string,
  key: VaultSymmetricKey,
): Promise<VaultSymmetricKey> {
  if (key.algorithm === "legacy")
    return decryptLegacyAuthenticatedKey(wrapped, key);
  const result = await decryptCose(extractCoseCiphertext(wrapped), key, 6, [
    COSE_KEY,
    LEGACY_KEY,
  ]);
  return result.format === COSE_KEY
    ? decodeCoseKey(result.bytes)
    : decodeVaultKey(result.bytes);
}

export async function wrapVaultKey(
  wrappingKey: VaultSymmetricKey,
  key: VaultSymmetricKey,
): Promise<string> {
  const legacy = key.algorithm === "legacy";
  const bytes = legacy
    ? concatBytes(key.encKey, key.macKey)
    : encodeCoseKey(key);
  try {
    if (wrappingKey.algorithm === "legacy")
      return await encryptBw(
        legacy ? bytes : pad(bytes, 65),
        wrappingKey.encKey,
        wrappingKey.macKey,
      );
    return `7.${await encryptCose(bytes, wrappingKey, 5, legacy ? LEGACY_KEY : COSE_KEY)}`;
  } finally {
    bytes.fill(0);
  }
}

export async function encryptV2VaultText(
  plaintext: string,
  key: CoseVaultKey,
): Promise<string> {
  const bytes = new TextEncoder().encode(plaintext);
  const padded = pad(bytes, 32 * (Math.floor(bytes.length / 32) + 1));
  return `7.${await encryptCose(padded, key, 3, PADDED_UTF8)}`;
}

export async function encryptV2SendSecret(
  secret: Uint8Array,
  key: CoseVaultKey,
): Promise<string> {
  if (secret.length !== 16) throw new Error("Invalid Send key length");
  return `7.${await encryptCose(secret, key, 3, OCTET_STREAM)}`;
}

export async function decryptV2VaultText(
  ciphertext: string,
  key: CoseVaultKey,
): Promise<string> {
  const result = await decryptCose(extractCoseCiphertext(ciphertext), key, 4, [
    PADDED_UTF8,
  ]);
  return new TextDecoder("utf-8", { fatal: true }).decode(unpad(result.bytes));
}

export async function decryptV2AccountPrivateKey(
  ciphertext: string,
  key: CoseVaultKey,
): Promise<Uint8Array> {
  return (
    await decryptCose(extractCoseCiphertext(ciphertext), key, 4, [
      PKCS8_PRIVATE_KEY,
    ])
  ).bytes;
}

export async function encryptV2AccountPrivateKey(
  bytes: Uint8Array,
  key: CoseVaultKey,
) {
  return `7.${await encryptCose(bytes, key, 3, PKCS8_PRIVATE_KEY)}`;
}

export async function encryptV2SigningKey(
  bytes: Uint8Array,
  key: CoseVaultKey,
) {
  return `7.${await encryptCose(bytes, key, 3, COSE_KEY)}`;
}

export async function decryptV2SigningKey(
  ciphertext: string,
  key: CoseVaultKey,
): Promise<Uint8Array> {
  return (
    await decryptCose(extractCoseCiphertext(ciphertext), key, 4, [COSE_KEY])
  ).bytes;
}

export async function encryptV2PublicKey(
  spki: Uint8Array,
  key: CoseVaultKey,
): Promise<string> {
  return `7.${await encryptCose(spki, key, 3, SPKI_PUBLIC_KEY)}`;
}

export async function decryptV2PublicKey(
  ciphertext: string,
  key: CoseVaultKey,
): Promise<Uint8Array> {
  return (
    await decryptCose(extractCoseCiphertext(ciphertext), key, 4, [
      SPKI_PUBLIC_KEY,
      OCTET_STREAM,
    ])
  ).bytes;
}

export async function decryptV2SendSecret(
  ciphertext: string,
  key: CoseVaultKey,
): Promise<Uint8Array> {
  const result = await decryptCose(extractCoseCiphertext(ciphertext), key, 4, [
    OCTET_STREAM,
  ]);
  if (result.bytes.length !== 16) throw new Error("Invalid Send key length");
  return result.bytes;
}

export async function sealVaultItem(
  content: object,
  owner: VaultSymmetricKey,
  existing?: { wrappedKey: string; owner: VaultSymmetricKey },
): Promise<{ key: string; data: string }> {
  const itemKey: VaultSymmetricKey = existing
    ? await unwrapVaultKey(existing.wrappedKey, existing.owner)
    : {
        algorithm: "legacy",
        encKey: crypto.getRandomValues(new Uint8Array(32)),
        macKey: crypto.getRandomValues(new Uint8Array(32)),
      };
  const cek: CoseVaultKey = {
    algorithm: AES_GCM,
    id: crypto.getRandomValues(new Uint8Array(16)),
    bytes: crypto.getRandomValues(new Uint8Array(32)),
    operations: [3],
  };
  try {
    const key =
      existing?.owner === owner
        ? existing.wrappedKey
        : await wrapVaultKey(owner, itemKey);
    const envelope = await encryptCose(
      pad(encode({ version: "1", content }), 64),
      cek,
      3,
      PADDED_CBOR,
      true,
    );
    const wrappedCek = await wrapVaultKey(itemKey, { ...cek, operations: [4] });
    return {
      key,
      data: JSON.stringify({
        format_version: 1,
        wrapped_cek: wrappedCek,
        envelope,
      }),
    };
  } finally {
    cek.bytes.fill(0);
    if (itemKey.algorithm === "legacy") {
      itemKey.encKey.fill(0);
      itemKey.macKey.fill(0);
    } else itemKey.bytes.fill(0);
  }
}

export async function decryptSealedVaultItem(
  payload: string,
  itemKey: VaultSymmetricKey,
): Promise<unknown> {
  const data = JSON.parse(payload);
  if (
    data?.format_version !== 1 ||
    typeof data.wrapped_cek !== "string" ||
    typeof data.envelope !== "string"
  )
    throw new Error("Invalid sealed vault item");
  const cek = await unwrapVaultKey(data.wrapped_cek, itemKey);
  if (cek.algorithm === "legacy")
    throw new Error("Invalid vault item content key");
  const result = await decryptCose(data.envelope, cek, 4, [PADDED_CBOR], true);
  return decode(unpad(result.bytes), { ...decodeOptions, preferMap: false });
}
