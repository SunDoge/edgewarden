import * as m from "#lib/paraglide/messages.js";
import type { CipherResponse } from "@edgewarden/shared";
import {
  createAttachmentApi,
  deleteAttachmentApi,
  downloadAttachmentApi,
  fetchCipherApi,
  uploadAttachmentApi,
} from "./api-vault";
import {
  type AttachmentKeys,
  decryptAttachmentFile,
  prepareAttachment,
  safeAttachmentFileName,
} from "./attachment-crypto";
import { toBufferSource } from "./crypto";
import { decryptVaultCipher } from "./vault-hydration";
import type { VaultCipher } from "./vault-types";
import type { CoseVaultKey, VaultSymmetricKey } from "./vault-v2-crypto";

export interface VaultOwnerKeys {
  encKey: Uint8Array;
  macKey: Uint8Array;
}

export async function uploadVaultAttachment(
  cipher: { id: string; key: string | null },
  file: File,
  ownerKeys: VaultOwnerKeys | CoseVaultKey,
  options?: { allowEmpty: boolean; lastKnownRevisionDate: string },
): Promise<string> {
  let item = cipher;
  let keys: VaultOwnerKeys;
  if ("algorithm" in ownerKeys) {
    if (!cipher.key) throw new Error("Missing attachment item key");
    const resolved = await (await import("./vault-v2-crypto")).unwrapVaultKey(
      cipher.key,
      ownerKeys,
    );
    if (resolved.algorithm !== "legacy")
      throw new Error("Unsupported attachment item key format");
    keys = resolved;
    item = { ...cipher, key: null };
  } else keys = ownerKeys;
  const prepared = await prepareAttachment(
    item,
    file,
    keys.encKey,
    keys.macKey,
    options,
  );
  const created = await createAttachmentApi(
    cipher.id,
    options
      ? {
          ...prepared.metadata,
          lastKnownRevisionDate: options.lastKnownRevisionDate,
        }
      : prepared.metadata,
  );
  try {
    await uploadAttachmentApi(created.url, prepared.encryptedData);
  } catch (error) {
    await deleteAttachmentApi(cipher.id, created.attachmentId).catch(
      () => undefined,
    );
    throw error;
  }
  return created.attachmentId;
}

export async function upgradeLegacyVaultAttachment(
  cipher: { id: string; key: string | null; revisionDate: string },
  attachment: { id: string; fileName: string; _keys: AttachmentKeys },
  ownerKeys: VaultOwnerKeys | CoseVaultKey,
): Promise<string | null> {
  const encrypted = await downloadAttachmentApi(cipher.id, attachment.id);
  const bytes = await decryptAttachmentFile(encrypted, attachment._keys);
  const replacementId = await uploadVaultAttachment(
    cipher,
    new File([toBufferSource(bytes)], attachment.fileName),
    ownerKeys,
    { allowEmpty: true, lastKnownRevisionDate: cipher.revisionDate },
  );
  // Keep the replacement if deleting the original fails or its outcome is
  // unknown. The caller refreshes the list and surfaces the partial result.
  try {
    await deleteAttachmentApi(cipher.id, attachment.id, replacementId);
    return replacementId;
  } catch {
    return null;
  }
}

function cipherContent({
  attachments: _attachments,
  revisionDate: _revisionDate,
  ...content
}: CipherResponse) {
  return JSON.stringify(content);
}

export async function upgradeLegacyAttachmentsForSharing(
  item: VaultCipher,
  ownerKey: VaultSymmetricKey,
): Promise<VaultCipher> {
  let current = await fetchCipherApi(item.id);
  if (current.revisionDate !== item.revisionDate)
    throw new Error(m.ui_item_changed_reopen_before_sharing());
  const content = cipherContent(current);
  const replacements = new Set<string>();
  const uploadKey =
    ownerKey.algorithm === "legacy"
      ? { encKey: ownerKey.encKey, macKey: ownerKey.macKey }
      : ownerKey;
  for (const legacy of item.attachments ?? []) {
    if (legacy.key !== null) continue;
    if (
      !current.attachments?.some(
        ({ id, key }) => id === legacy.id && key === null,
      )
    )
      throw new Error(m.ui_item_changed_reopen_before_sharing());
    const replacementId = await upgradeLegacyVaultAttachment(
      current,
      legacy,
      uploadKey,
    );
    if (!replacementId)
      throw new Error(m.ui_attachment_upgrade_original_not_removed());
    replacements.add(replacementId);
    current = await fetchCipherApi(item.id);
    // Only adopt a new revision if the input used to encrypt the edited item
    // still matches the version the user opened.
    if (cipherContent(current) !== content)
      throw new Error(m.ui_item_changed_reopen_before_sharing());
  }
  if (
    current.attachments?.some(({ key }) => key === null) ||
    [...replacements].some(
      (id) => !current.attachments?.some((a) => a.id === id),
    )
  )
    throw new Error(m.ui_item_changed_reopen_before_sharing());
  return decryptVaultCipher(current, ownerKey);
}

export async function downloadVaultAttachment(
  cipherId: string,
  attachment: {
    id: string;
    fileName: string;
    _keys: AttachmentKeys;
  },
): Promise<{ bytes: Uint8Array; fileName: string }> {
  const encrypted = await downloadAttachmentApi(cipherId, attachment.id);
  return openVaultAttachment(encrypted, attachment);
}

export async function openVaultAttachment(
  encrypted: Uint8Array,
  attachment: { fileName: string; _keys: AttachmentKeys },
) {
  return {
    bytes: await decryptAttachmentFile(encrypted, attachment._keys),
    fileName: safeAttachmentFileName(attachment.fileName),
  };
}

export function saveVaultAttachment({
  bytes,
  fileName,
}: {
  bytes: Uint8Array;
  fileName: string;
}) {
  const url = URL.createObjectURL(new Blob([toBufferSource(bytes)]));
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = fileName;
  anchor.click();
  setTimeout(() => URL.revokeObjectURL(url), 0);
}
