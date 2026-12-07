import { createPrivateKey, createPublicKey } from "node:crypto";
import type { CipherResponse } from "@edgewarden/shared";
import { ml_dsa44 } from "@noble/post-quantum/ml-dsa.js";
import { decode, encode } from "cbor2";
import { describe, expect, it } from "vitest";
import {
  decryptCipher,
  decryptSealedCipher,
  encryptSealedCipher,
} from "./cipher-crypto";
import { importAccountPublicKey, wrapAccountUserKey } from "./account-key-rsa";
import {
  base64ToBytes,
  bytesToBase64,
  deriveMasterKey,
  encryptBw,
  rewrapUserKeyForMasterPassword,
} from "./crypto";
import {
  openEmergencyAccessKey,
  prepareEmergencyAccessPassword,
} from "./emergency-access-crypto";
import { applyOrganizationAccess, decryptVaultCipher } from "./vault-hydration";
import vector from "./vault-v2-crypto.fixture.json";
import { createV2RegistrationKeys } from "./v2-account-registration";
import {
  decryptV2VaultText,
  decryptV2AccountPrivateKey,
  decryptV2SendSecret,
  encryptV2VaultText,
  encryptV2SendSecret,
  unlockPasswordWrappedVaultKey,
  unwrapVaultKey,
  upgradeUnlockedVaultKey,
} from "./vault-v2-crypto";

const masterKey = Uint8Array.from(vector.masterKeyBytes).buffer;
const item: CipherResponse = {
  id: "v2-test",
  type: 2,
  name: null,
  notes: null,
  data: vector.itemData,
  key: vector.itemKey,
  organizationId: null,
  folderId: null,
  fields: null,
  login: null,
  secureNote: null,
  card: null,
  identity: null,
  sshKey: null,
  favorite: false,
  reprompt: 0,
  attachments: null,
  collectionIds: [],
  revisionDate: "2026-12-01T00:00:00Z",
  creationDate: "2026-12-01T00:00:00Z",
  deletedDate: null,
  archivedDate: null,
  passwordHistory: null,
  object: "cipher",
};

async function unlockV2() {
  const key = await unlockPasswordWrappedVaultKey(
    vector.wrappedV2Key,
    masterKey,
  );
  if (key.algorithm === "legacy") throw new Error("Expected a V2 test key");
  return key;
}

it("generates a password-wrapped V2 key and signs both account objects", async () => {
  const registration = await createV2RegistrationKeys(masterKey);
  const key = await unlockPasswordWrappedVaultKey(registration.key, masterKey);
  if (key.algorithm === "legacy") throw new Error("Expected a V2 account key");
  const { publicKeyEncryptionKeyPair, signatureKeyPair, securityState } =
    registration.v2.accountKeys;
  const privateBytes = await decryptV2AccountPrivateKey(
    publicKeyEncryptionKeyPair.wrappedPrivateKey,
    key,
  );
  const privateKey = createPrivateKey({
    key: Buffer.from(privateBytes),
    type: "pkcs8",
    format: "der",
  });
  const expectedPublicKey = createPublicKey(privateKey)
    .export({ type: "spki", format: "der" })
    .toString("base64");
  expect(publicKeyEncryptionKeyPair.publicKey).toBe(expectedPublicKey);

  const verifyingKey = decode(base64ToBytes(signatureKeyPair.verifyingKey), {
    preferMap: true,
  }) as Map<number, Uint8Array>;
  for (const [serialized, namespace] of [
    [publicKeyEncryptionKeyPair.signedPublicKey, 1],
    [securityState.securityState, 2],
  ] as const) {
    const [headers, , payload, signature] = decode(
      base64ToBytes(serialized),
    ) as [Uint8Array, unknown, Uint8Array, Uint8Array];
    const protectedHeaders = decode(headers, { preferMap: true }) as Map<
      number,
      unknown
    >;
    expect(protectedHeaders.get(-80000)).toBe(namespace);
    expect(protectedHeaders.get(4)).toEqual(verifyingKey.get(2));
    const toVerify = encode(["Signature1", headers, new Uint8Array(), payload]);
    expect(ml_dsa44.verify(signature, toVerify, verifyingKey.get(-1)!)).toBe(
      true,
    );
  }
});

it("preserves the SDK's V2 key when changing password and KDF", async () => {
  const oldKey = await unlockV2();
  const password = "Updated password for the V2 account";
  const argon2 = { kdf: 1, kdfIterations: 2, kdfMemory: 16, kdfParallelism: 1 };
  const wrapped = await rewrapUserKeyForMasterPassword({
    email: vector.email,
    currentPassword: vector.password,
    newPassword: password,
    kdf: 600_000,
    nextKdf: argon2,
    profileKey: vector.wrappedV2Key,
  });
  expect(wrapped.containedKeyId).toBe(vector.userKeyId);
  const nextKey = await deriveMasterKey(password, vector.email, argon2);
  expect(
    await unlockPasswordWrappedVaultKey(wrapped.protectedUserKey, nextKey),
  ).toEqual(oldKey);
});

it("opens V2 emergency grants and preserves the key during Argon2id takeover", async () => {
  const accountKey = await unlockV2();
  const privateBytes = await decryptV2AccountPrivateKey(
    vector.privateKey,
    accountKey,
  );
  const privateKey = createPrivateKey({
    key: Buffer.from(privateBytes),
    type: "pkcs8",
    format: "der",
  });
  const publicKey = createPublicKey(privateKey);
  const recipient = await importAccountPublicKey(
    publicKey.export({ type: "spki", format: "der" }).toString("base64"),
  );
  const envelope = await wrapAccountUserKey(recipient, accountKey);
  const grantorKey = await openEmergencyAccessKey(
    envelope,
    vector.privateKey,
    accountKey,
  );
  const before = await decryptVaultCipher(item, grantorKey);
  expect(before.name).toBeTruthy();

  const password = "A distinct emergency recovery password";
  const settings = {
    kdf: 1 as const,
    kdfIterations: 2,
    kdfMemory: 8,
    kdfParallelism: 1,
    salt: "grantor-specific-salt",
  };
  const { authenticationData, unlockData } =
    await prepareEmergencyAccessPassword(password, settings, grantorKey);
  expect(unlockData.containedKeyId).toBe(vector.userKeyId);
  expect(authenticationData.salt).toBe(settings.salt);
  expect(authenticationData.kdf).toEqual({
    kdfType: 1,
    iterations: 2,
    memory: 8,
    parallelism: 1,
  });
  const nextMasterKey = await deriveMasterKey(
    password,
    settings.salt,
    settings,
  );
  const reopened = await unlockPasswordWrappedVaultKey(
    unlockData.masterKeyWrappedUserKey,
    nextMasterKey,
  );
  expect(await decryptVaultCipher(item, reopened)).toEqual(before);
});

function tamperCose(ciphertext: string, index: number) {
  const cose = decode(base64ToBytes(ciphertext.slice(2))) as Uint8Array[];
  const bytes = cose[index];
  bytes[bytes.length - 1] ^= 1;
  return `7.${bytesToBase64(encode(cose))}`;
}

describe("Bitwarden V2 vault encryption", () => {
  it("opens official password and live-upgrade envelopes and decrypts the same folder", async () => {
    const key = await unlockV2();
    const legacy = await unlockPasswordWrappedVaultKey(
      vector.wrappedLegacyKey,
      masterKey,
    );
    if (legacy.algorithm !== "legacy")
      throw new Error("Expected a legacy test key");
    const upgraded = await upgradeUnlockedVaultKey(legacy, vector.upgradeToken);
    expect(upgraded).toEqual(key);
    await expect(decryptV2VaultText(vector.folderName, upgraded)).resolves.toBe(
      "V2 migration folder",
    );
  });

  it("decrypts an official sealed item both for its V2 owner and under a legacy organization key", async () => {
    const key = await unlockV2();
    const expected = {
      name: "V2 upgrade test",
      notes: "Retain this encrypted note through V2 upgrade",
      secureNote: { type: 0 },
    };
    await expect(decryptSealedCipher(item, key)).resolves.toMatchObject(
      expected,
    );
    const itemKey = await unwrapVaultKey(vector.itemKey, key);
    if (itemKey.algorithm !== "legacy")
      throw new Error("Expected a legacy item key");
    const legacy = await unlockPasswordWrappedVaultKey(
      vector.wrappedLegacyKey,
      masterKey,
    );
    if (legacy.algorithm !== "legacy")
      throw new Error("Expected a legacy test key");
    const rawItemKey = new Uint8Array(64);
    rawItemKey.set(itemKey.encKey);
    rawItemKey.set(itemKey.macKey, 32);
    const wrapped = await encryptBw(rawItemKey, legacy.encKey, legacy.macKey);
    const shared = await decryptCipher(
      {
        ...item,
        key: wrapped,
        organizationId: "org",
        collectionIds: ["collection"],
      },
      legacy.encKey,
      legacy.macKey,
    );
    expect(
      applyOrganizationAccess([shared], [{ id: "collection" }])[0],
    ).toMatchObject({ ...expected, readOnly: false });
  });

  it("rejects modified ciphertext, authenticated headers, wrong key IDs, and wrong content types", async () => {
    const key = await unlockV2();
    await expect(
      decryptV2VaultText(tamperCose(vector.folderName, 2), key),
    ).rejects.toThrow();
    await expect(
      decryptV2VaultText(tamperCose(vector.folderName, 0), key),
    ).rejects.toThrow();
    await expect(
      decryptV2VaultText(vector.folderName, { ...key, id: new Uint8Array(16) }),
    ).rejects.toThrow();
    await expect(unwrapVaultKey(vector.folderName, key)).rejects.toThrow();
    await expect(
      decryptSealedCipher({ ...item, type: 1 }, key),
    ).rejects.toThrow();
  });

  it("creates sealed login records and preserves the wrapped item key when editing", async () => {
    const key = await unlockV2();
    const draft = {
      type: 1,
      name: "Web-created login",
      login: {
        username: "alice",
        password: "web-password",
        uris: [{ uri: "https://example.com", match: 1 }],
      },
    };
    const created = await encryptSealedCipher(draft, key);
    expect(created.key).toMatch(/^7\./);
    expect(created.encryptedByKeyId).toBe(vector.userKeyId);
    expect(JSON.stringify(created)).not.toContain(draft.login.password);
    const opened = await decryptSealedCipher(
      { ...item, type: 1, key: created.key!, data: created.data! },
      key,
    );
    expect(opened.login).toMatchObject(draft.login);
    const changed = await encryptSealedCipher(
      { ...draft, name: "Edited login" },
      key,
      { cipher: opened, owner: key },
    );
    expect(changed.lastKnownRevisionDate).toBe(opened.revisionDate);
    expect(changed.key).toBe(created.key);
    expect(changed.data).not.toBe(created.data);
    await expect(
      decryptSealedCipher(
        { ...item, type: 1, key: changed.key!, data: changed.data! },
        key,
      ),
    ).resolves.toMatchObject({ name: "Edited login" });
  });

  it("writes encrypted folder names and Send secrets with the upgraded account key", async () => {
    const key = await unlockV2();
    const name = "Workspace folder";
    const encrypted = await encryptV2VaultText(name, key);
    expect(encrypted).toMatch(/^7\./);
    await expect(decryptV2VaultText(encrypted, key)).resolves.toBe(name);
    const secret = crypto.getRandomValues(new Uint8Array(16));
    const wrapped = await encryptV2SendSecret(secret, key);
    await expect(decryptV2SendSecret(wrapped, key)).resolves.toEqual(secret);
    await expect(decryptV2VaultText(wrapped, key)).rejects.toThrow();
  });
});
