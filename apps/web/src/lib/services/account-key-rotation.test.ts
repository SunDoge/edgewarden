import { describe, expect, it } from "vitest";
import { prepareAccountKeyRotation } from "./account-key-rotation";
import {
  decryptBw,
  decryptStr,
  deriveLegacyUserKeyId,
  deriveMasterKey,
  encryptBw,
  encryptStr,
  hkdfExpand,
} from "./crypto";

describe("account encryption key rotation", () => {
  it("derives the legacy user key ID using the Bitwarden SDK test vector", async () => {
    const key = Uint8Array.from({ length: 64 }, (_, index) => index);
    await expect(deriveLegacyUserKeyId(key)).resolves.toBe(
      "ac4ecffb2e087a59180d1dd19950b8e9",
    );
  });

  it("rewraps item keys and re-encrypts legacy fields without changing item ciphertext", async () => {
    const salt = "rotation@example.com";
    const kdf = { kdf: 0, kdfIterations: 1000 };
    const originalMaster = new Uint8Array(
      await deriveMasterKey("original", salt, kdf),
    );
    const oldRaw = crypto.getRandomValues(new Uint8Array(64));
    const oldEnc = oldRaw.slice(0, 32);
    const oldMac = oldRaw.slice(32);
    const wrappedAccountKey = await encryptBw(
      oldRaw,
      await hkdfExpand(originalMaster, "enc", 32),
      await hkdfExpand(originalMaster, "mac", 32),
    );
    const oldData = await encryptStr("legacy secret", oldEnc, oldMac);
    const attachmentRaw = crypto.getRandomValues(new Uint8Array(64));
    const attachmentKey = await encryptBw(attachmentRaw, oldEnc, oldMac);
    const itemRaw = crypto.getRandomValues(new Uint8Array(64));
    const itemEnc = itemRaw.slice(0, 32);
    const itemMac = itemRaw.slice(32);
    const itemKey = await encryptBw(itemRaw, oldEnc, oldMac);
    const keyedAttachmentKey = await encryptBw(attachmentRaw, itemEnc, itemMac);
    const oldAttachmentName = await encryptStr(
      "legacy-format.txt",
      attachmentRaw.slice(0, 32),
      attachmentRaw.slice(32),
    );
    const keyedCipher = {
      id: "keyed",
      type: 1,
      key: itemKey,
      name: await encryptStr(
        "item name",
        itemRaw.slice(0, 32),
        itemRaw.slice(32),
      ),
      notes: null,
      data: "{}",
      fields: null,
      password_history: null,
      updated_at: 1,
    };
    const legacyCipher = {
      ...keyedCipher,
      id: "legacy",
      key: null,
      name: oldData,
      data: JSON.stringify({ nested: [oldData, 1, "unchanged"] }),
    };
    const rotation = await prepareAccountKeyRotation(
      {
        account: {
          email: salt,
          salt,
          ...kdf,
          kdfMemory: null,
          kdfParallelism: null,
          key: wrappedAccountKey,
          privateKey: oldData,
        },
        pendingUploads: false,
        snapshotToken: "snapshot",
        ciphers: [keyedCipher, legacyCipher],
        folders: [{ id: "folder", name: oldData, updated_at: 1 }],
        sends: [{ id: "send", key: attachmentKey, updated_at: 1 }],
        attachments: [
          {
            id: "keyed-attachment",
            cipher_id: "keyed",
            key: keyedAttachmentKey,
            file_name: oldAttachmentName,
          },
          {
            id: "legacy-attachment",
            cipher_id: "legacy",
            key: attachmentKey,
            file_name: await encryptStr("official-format.txt", oldEnc, oldMac),
          },
        ],
        emergencyAccess: [],
        devices: [],
        passkeys: [],
      },
      "original",
      "replacement",
    );
    const newMaster = new Uint8Array(
      await deriveMasterKey("replacement", salt, kdf),
    );
    const newRaw = await decryptBw(
      rotation.masterKeyWrappedUserKey,
      await hkdfExpand(newMaster, "enc", 32),
      await hkdfExpand(newMaster, "mac", 32),
    );
    const newEnc = newRaw.slice(0, 32);
    const newMac = newRaw.slice(32);
    expect(newRaw).not.toEqual(oldRaw);
    expect(rotation.newUserKeyId).toBe(await deriveLegacyUserKeyId(newRaw));
    expect(rotation.ciphers[0].name).toBe(keyedCipher.name);
    expect(await decryptBw(rotation.ciphers[0].key!, newEnc, newMac)).toEqual(
      itemRaw,
    );
    expect(await decryptStr(rotation.ciphers[1].name, newEnc, newMac)).toBe(
      "legacy secret",
    );
    const [nested, count, metadata] = JSON.parse(
      rotation.ciphers[1].data,
    ).nested;
    expect(await decryptStr(nested, newEnc, newMac)).toBe("legacy secret");
    expect([count, metadata]).toEqual([1, "unchanged"]);
    expect(rotation.attachments[0].key).toBe(keyedAttachmentKey);
    expect(
      await decryptStr(rotation.attachments[0].fileName!, itemEnc, itemMac),
    ).toBe("legacy-format.txt");
    expect(
      await decryptStr(rotation.attachments[1].fileName!, newEnc, newMac),
    ).toBe("official-format.txt");
    expect(
      await decryptBw(rotation.attachments[1].key!, newEnc, newMac),
    ).toEqual(attachmentRaw);
    expect(await decryptBw(rotation.sends[0].key, newEnc, newMac)).toEqual(
      attachmentRaw,
    );
    await expect(
      decryptBw(rotation.sends[0].key, oldEnc, oldMac),
    ).rejects.toThrow("MAC mismatch");
  });
});
