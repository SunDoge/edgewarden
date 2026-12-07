import { describe, expect, it } from "vitest";
import {
  decryptAccountKeyEnvelope,
  decodeAccountUserKey,
} from "./account-key-rsa";
import { bytesToBase64, deriveMasterKey } from "./crypto";
import { prepareV2AccountKeyRotation } from "./v2-account-key-rotation";
import {
  decryptSealedVaultItem,
  decryptV2AccountPrivateKey,
  decryptV2PublicKey,
  decryptV2SendSecret,
  decryptV2SigningKey,
  decryptV2VaultText,
  encryptV2AccountPrivateKey,
  encryptV2PublicKey,
  encryptV2SendSecret,
  encryptV2SigningKey,
  encryptV2VaultText,
  makeV2AccountKey,
  sealVaultItem,
  unlockPasswordWrappedVaultKey,
  unwrapVaultKey,
  vaultCoseKeyId,
  wrapVaultKeyForPassword,
} from "./vault-v2-crypto";

describe("V2 account encryption key rotation", () => {
  it("preserves item contents, Send and folder data, and the other unlock credentials", async () => {
    const before = makeV2AccountKey();
    const salt = "rotation@example.com";
    const kdf = {
      kdf: 0,
      kdfIterations: 1_000,
      kdfMemory: null,
      kdfParallelism: null,
    };
    const original = await deriveMasterKey("original", salt, kdf);
    const pair = await crypto.subtle.generateKey(
      {
        name: "RSA-OAEP",
        modulusLength: 2048,
        publicExponent: new Uint8Array([1, 0, 1]),
        hash: "SHA-1",
      },
      true,
      ["encrypt", "decrypt"],
    );
    const publicBytes = new Uint8Array(
      await crypto.subtle.exportKey("spki", pair.publicKey),
    );
    const privateBytes = new Uint8Array(
      await crypto.subtle.exportKey("pkcs8", pair.privateKey),
    );
    const signingBytes = new Uint8Array([0xa0]);
    const publicKey = bytesToBase64(publicBytes);
    const encryptedPrivateKey = await encryptV2AccountPrivateKey(
      privateBytes,
      before,
    );
    const credential = {
      id: "device",
      encrypted_user_key: "4.before",
      encrypted_public_key: await encryptV2PublicKey(publicBytes, before),
    };
    const content = {
      name: "test",
      typeData: { type: "secureNote", secureNoteType: 0 },
    };
    const item = await sealVaultItem(content, before);
    const sendSecret = crypto.getRandomValues(new Uint8Array(16));
    const result = await prepareV2AccountKeyRotation(
      {
        account: {
          ...kdf,
          email: salt,
          salt,
          key: await wrapVaultKeyForPassword(before, original),
          privateKey: encryptedPrivateKey,
          v2: {
            userKeyId: vaultCoseKeyId(before),
            legacyCiphers: [],
            keys: {
              publicKeyEncryptionKeyPair: {
                publicKey,
                signedPublicKey: "signed-public",
                wrappedPrivateKey: encryptedPrivateKey,
              },
              signatureKeyPair: {
                signatureAlgorithm: "mldsa44",
                verifyingKey: "verifying",
                wrappedSigningKey: await encryptV2SigningKey(
                  signingBytes,
                  before,
                ),
              },
              securityState: {
                securityState: "signed-state",
                securityVersion: 2,
              },
            },
          },
        },
        snapshotToken: "snapshot",
        pendingUploads: false,
        ciphers: [
          {
            id: "cipher",
            type: 2,
            key: item.key,
            data: JSON.stringify({ data: item.data }),
            name: "",
            notes: null,
            fields: null,
            password_history: null,
            updated_at: 1,
          },
        ],
        folders: [
          {
            id: "folder",
            name: await encryptV2VaultText("folder name", before),
            updated_at: 1,
          },
        ],
        sends: [
          {
            id: "send",
            key: await encryptV2SendSecret(sendSecret, before),
            updated_at: 1,
          },
        ],
        attachments: [
          {
            id: "file",
            cipher_id: "cipher",
            key: "2.file-key",
            file_name: "2.file-name",
          },
        ],
        devices: [credential],
        passkeys: [{ ...credential, id: "passkey" }],
        emergencyAccess: [
          {
            id: "grant",
            public_key: publicKey,
            email: salt,
            key_encrypted: "4.before",
          },
        ],
      },
      "original",
      "replacement",
      null,
    );
    const opened = await unlockPasswordWrappedVaultKey(
      result.accountUnlockData.masterPasswordUnlockData
        .masterKeyEncryptedUserKey,
      await deriveMasterKey("replacement", salt, kdf),
    );
    if (opened.algorithm === "legacy") throw new Error("Expected a V2 key");
    expect(vaultCoseKeyId(opened)).toBe(result.newUserKeyId);
    expect(result.newUserKeyId).not.toBe(result.oldUserKeyId);
    expect(result.snapshotToken).toBe("snapshot");
    const { signatureKeyPair, publicKeyEncryptionKeyPair, securityState } =
      result.accountKeys;
    expect(securityState).toEqual({
      securityState: "signed-state",
      securityVersion: 2,
    });
    expect(signatureKeyPair?.verifyingKey).toBe("verifying");
    expect(publicKeyEncryptionKeyPair?.signedPublicKey).toBe("signed-public");
    await expect(
      decryptV2SigningKey(signatureKeyPair!.wrappedSigningKey, opened),
    ).resolves.toEqual(signingBytes);
    await expect(
      decryptV2AccountPrivateKey(
        publicKeyEncryptionKeyPair!.wrappedPrivateKey,
        opened,
      ),
    ).resolves.toEqual(privateBytes);
    const cipher = result.accountData.ciphers[0];
    expect(cipher.data).toBe(item.data);
    expect(cipher.attachments2).toEqual({
      file: { key: "2.file-key", fileName: "2.file-name" },
    });
    await expect(
      decryptSealedVaultItem(
        item.data,
        await unwrapVaultKey(cipher.key!, opened),
      ),
    ).resolves.toEqual({ version: "1", content });
    await expect(
      decryptV2SendSecret(result.accountData.sends[0].key, opened),
    ).resolves.toEqual(sendSecret);
    await expect(
      decryptV2VaultText(result.accountData.folders[0].name, opened),
    ).resolves.toBe("folder name");
    const {
      deviceKeyUnlockData,
      passkeyUnlockData,
      emergencyAccessUnlockData,
    } = result.accountUnlockData;
    for (const value of [deviceKeyUnlockData[0], passkeyUnlockData[0]])
      await expect(
        decryptV2PublicKey(value.encryptedPublicKey, opened),
      ).resolves.toEqual(publicBytes);
    for (const value of [
      deviceKeyUnlockData[0].encryptedUserKey,
      passkeyUnlockData[0].encryptedUserKey,
      emergencyAccessUnlockData[0].keyEncrypted,
    ]) {
      const raw = await decryptAccountKeyEnvelope(pair.privateKey, value);
      await expect(decodeAccountUserKey(raw)).resolves.toEqual(opened);
    }
  });
});
