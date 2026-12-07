import {
  createAttachmentApi,
  deleteAttachmentApi,
  downloadAttachmentApi,
  uploadAttachmentApi,
} from "./api-vault";
import {
  type AttachmentKeys,
  decryptAttachmentFile,
  prepareAttachment,
  safeAttachmentFileName,
} from "./attachment-crypto";
import { toBufferSource } from "./crypto";
import type { CoseVaultKey } from "./vault-v2-crypto";

export interface VaultOwnerKeys {
  encKey: Uint8Array;
  macKey: Uint8Array;
}

export async function uploadVaultAttachment(
  cipher: { id: string; key: string | null },
  file: File,
  ownerKeys: VaultOwnerKeys | CoseVaultKey,
): Promise<void> {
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
  );
  const created = await createAttachmentApi(cipher.id, prepared.metadata);
  try {
    await uploadAttachmentApi(created.url, prepared.encryptedData);
  } catch (error) {
    await deleteAttachmentApi(cipher.id, created.attachmentId).catch(
      () => undefined,
    );
    throw error;
  }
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
