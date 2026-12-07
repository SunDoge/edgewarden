import * as m from "#lib/paraglide/messages.js";
import type { CipherInput } from "@edgewarden/shared";
import type { VaultEditorForm } from "#lib/services/vault-editor.ts";
import {
  archiveCiphersApi,
  createCipherApi,
  deleteCiphersApi,
  hardDeleteCipherApi,
  hardDeleteCiphersApi,
  restoreCiphersApi,
  unarchiveCiphersApi,
  updateCipherApi,
  updateCipherCollectionsApi,
} from "#lib/services/api-vault.ts";
import { wrapAttachmentMetadata } from "#lib/services/attachment-crypto.ts";
import {
  encryptCipher,
  encryptSealedCipher,
  rewrapCipherKey,
} from "#lib/services/cipher-crypto.ts";
import { buildCipherPayload } from "#lib/services/cipher-draft.ts";
import { vaultCipherToEditorForm } from "#lib/services/vault-editor.ts";
import {
  downloadVaultAttachment,
  upgradeLegacyAttachmentsForSharing,
  uploadVaultAttachment,
} from "#lib/services/vault-attachments.ts";
import type { VaultCipher } from "#lib/services/vault-types.ts";
import type { CoseVaultKey, VaultSymmetricKey } from "./vault-v2-crypto";

export type CipherOwnerKey = { encKey: Uint8Array; macKey: Uint8Array };
export type CipherOwnerKeyResolver = (
  organizationId?: string | null,
) => CipherOwnerKey | null;
export type VaultBulkAction =
  | "delete"
  | "restore"
  | "permanent"
  | "archive"
  | "unarchive";
export type VaultActionItem = Pick<VaultCipher, "id"> &
  Partial<Pick<VaultCipher, "organizationId" | "readOnly">>;

export async function saveVaultCipher({
  editor,
  selectedItem,
  isCreating,
  isEditing,
  resolveOwnerKey,
  resolveVaultOwnerKey,
}: {
  editor: VaultEditorForm;
  selectedItem: VaultCipher | null;
  isCreating: boolean;
  isEditing: boolean;
  resolveOwnerKey: CipherOwnerKeyResolver;
  resolveVaultOwnerKey?: (
    organizationId?: string | null,
  ) => VaultSymmetricKey | null;
}) {
  const restricted = isEditing && selectedItem?.hidePasswords;
  const payload = restricted
    ? {
        type: selectedItem.type,
        name: editor.name.trim(),
        notes: editor.notes.trim() || null,
        favorite: editor.favorite,
        folderId: selectedItem.folderId,
        login: selectedItem.login,
        card: selectedItem.card,
        identity: selectedItem.identity,
        secureNote: selectedItem.secureNote,
        sshKey: selectedItem.sshKey,
        bankAccount: selectedItem.bankAccount,
        driversLicense: selectedItem.driversLicense,
        passport: selectedItem.passport,
        fields: selectedItem.fields,
        passwordHistory: selectedItem.passwordHistory,
      }
    : buildCipherPayload(
        {
          type: editor.type,
          name: editor.name,
          notes: editor.notes,
          favorite: editor.favorite,
          folderId: editor.folderId,
          login: {
            username: editor.loginUsername,
            password: editor.loginPassword,
            uri: editor.loginUri,
            uris: editor.loginUris,
            totp: editor.loginTotp,
          },
          card: {
            cardholderName: editor.cardholderName,
            number: editor.cardNumber,
          },
          identity: {
            firstName: editor.firstName,
            lastName: editor.lastName,
            number: editor.identityNumber,
          },
          customFields: editor.customFields,
          extraData: editor.extraData,
        },
        selectedItem,
        isEditing,
      );
  const organizationId = restricted
    ? selectedItem.organizationId
    : editor.organizationId;
  const collectionIds = restricted
    ? selectedItem.collectionIds
    : editor.collectionIds;
  const ownershipChanged =
    Boolean(selectedItem) &&
    (selectedItem?.organizationId ?? null) !== organizationId;
  if (!payload.name) throw new Error(m.ui_name_is_required());
  if (
    organizationId &&
    !collectionIds.length &&
    (isCreating || ownershipChanged)
  ) {
    throw new Error(
      m.ui_select_at_least_one_collection_for_an_organization_item(),
    );
  }
  const v2AwareOwner = resolveVaultOwnerKey?.(organizationId);
  const v2AwareSource =
    selectedItem && resolveVaultOwnerKey?.(selectedItem.organizationId);
  if (selectedItem?.readOnly)
    throw new Error(m.ui_this_organization_item_is_read_only());
  const destination = {
    ...payload,
    reprompt: restricted ? selectedItem.reprompt : editor.reprompt ? 1 : 0,
    key: selectedItem?.key ?? null,
    folderId: organizationId && ownershipChanged ? null : payload.folderId,
    organizationId,
    collectionIds: organizationId ? collectionIds : [],
  };
  const useSealed =
    v2AwareOwner &&
    (v2AwareOwner.algorithm !== "legacy" ||
      Boolean(selectedItem?.data) ||
      (v2AwareSource && v2AwareSource.algorithm !== "legacy"));
  const ownerKey = resolveOwnerKey(organizationId);
  if (!useSealed && !ownerKey)
    throw new Error(m.ui_keys_are_not_ready_unlock_your_vault_again());
  if (!useSealed && ownershipChanged && selectedItem?.key) {
    const sourceOwnerKey = resolveOwnerKey(selectedItem.organizationId);
    if (!sourceOwnerKey)
      throw new Error(m.ui_the_original_owner_s_key_is_unavailable());
    destination.key = await rewrapCipherKey(
      selectedItem.key,
      sourceOwnerKey.encKey,
      sourceOwnerKey.macKey,
      ownerKey!.encKey,
      ownerKey!.macKey,
    );
  }
  if (useSealed && selectedItem?.key && !v2AwareSource)
    throw new Error(m.ui_the_original_owner_s_key_is_unavailable());
  const encryptedPayload = useSealed
    ? await encryptSealedCipher(
        destination,
        v2AwareOwner,
        selectedItem && v2AwareSource
          ? {
              cipher: selectedItem,
              owner: ownershipChanged ? v2AwareSource : v2AwareOwner,
            }
          : undefined,
      )
    : await encryptCipher(destination, ownerKey!.encKey, ownerKey!.macKey, {
        preserveUnkeyed: Boolean(
          selectedItem?.attachments?.length && !ownershipChanged,
        ),
      });
  if (isCreating) return createCipherApi(encryptedPayload);
  if (isEditing && selectedItem) {
    let itemForSave = selectedItem;
    if (
      ownershipChanged &&
      selectedItem.attachments?.some(({ key }) => key === null)
    ) {
      const original = resolveOwnerKey(selectedItem.organizationId);
      const sourceKey =
        v2AwareSource ??
        (original && { algorithm: "legacy" as const, ...original });
      if (!sourceKey)
        throw new Error(m.ui_the_original_owner_s_key_is_unavailable());
      itemForSave = await upgradeLegacyAttachmentsForSharing(
        selectedItem,
        sourceKey,
      );
    }
    const movingAttachments = ownershipChanged ? itemForSave.attachments : null;
    let attachments2: CipherInput["attachments2"];
    // A keyed item keeps its item key when shared. An unkeyed item gets a
    // new item key, so its existing file keys and names must be rewrapped.
    if (!selectedItem.key && movingAttachments?.length) {
      if (!encryptedPayload.key) throw new Error("Missing attachment item key");
      const { unwrapVaultKey } = await import("./vault-v2-crypto");
      const owner = useSealed
        ? v2AwareOwner
        : { algorithm: "legacy" as const, ...ownerKey! };
      const itemKey = await unwrapVaultKey(encryptedPayload.key, owner);
      if (itemKey.algorithm !== "legacy")
        throw new Error("Unsupported attachment item key format");
      const keys = { enc: itemKey.encKey, mac: itemKey.macKey };
      try {
        const entries: [string, { fileName: string; key: string }][] = [];
        for (const attachment of movingAttachments) {
          const metadata = await wrapAttachmentMetadata(
            attachment.fileName,
            attachment._keys,
            keys,
          );
          entries.push([attachment.id, metadata]);
        }
        attachments2 = Object.fromEntries(entries);
      } finally {
        keys.enc.fill(0);
        keys.mac.fill(0);
      }
    }
    const saved = await updateCipherApi(selectedItem.id, {
      ...encryptedPayload,
      ...(attachments2 ? { attachments2 } : {}),
      lastKnownRevisionDate: itemForSave.revisionDate,
    });
    // The update endpoint leaves organization collection links untouched, so
    // assignment edits go through the dedicated collections endpoint. The
    // inline collectionIds above only apply when sharing moves the item into
    // an organization.
    if (
      !ownershipChanged &&
      selectedItem.organizationId &&
      !sameCollectionIds(selectedItem.collectionIds ?? [], collectionIds)
    ) {
      await updateCipherCollectionsApi(selectedItem.id, collectionIds);
    }
    return saved;
  }
  throw new Error(m.ui_no_vault_items_to_save());
}

function sameCollectionIds(
  current: readonly string[],
  next: readonly string[],
) {
  return (
    current.length === next.length && current.every((id) => next.includes(id))
  );
}

export async function cloneVaultCipherToPersonal(
  item: VaultCipher,
  personalKeys: CipherOwnerKey | CoseVaultKey,
) {
  const editor = vaultCipherToEditorForm(item);
  const payload = buildCipherPayload(
    {
      type: editor.type,
      name: editor.name,
      notes: editor.notes,
      favorite: editor.favorite,
      folderId: null,
      login: {
        username: editor.loginUsername,
        password: editor.loginPassword,
        uri: editor.loginUri,
        uris: editor.loginUris,
        totp: editor.loginTotp,
      },
      card: {
        cardholderName: editor.cardholderName,
        number: editor.cardNumber,
      },
      identity: {
        firstName: editor.firstName,
        lastName: editor.lastName,
        number: editor.identityNumber,
      },
      customFields: editor.customFields,
      extraData: editor.extraData,
    },
    item,
    false,
  );
  const personal = {
    ...payload,
    reprompt: item.reprompt,
    key: null,
    folderId: null,
    organizationId: null,
    collectionIds: [],
  };
  const encrypted =
    "algorithm" in personalKeys
      ? await encryptSealedCipher(personal, personalKeys)
      : await encryptCipher(personal, personalKeys.encKey, personalKeys.macKey);
  const created = await createCipherApi(encrypted);
  try {
    for (const attachment of item.attachments ?? []) {
      const downloaded = await downloadVaultAttachment(item.id, attachment);
      const bytes = downloaded.bytes.buffer.slice(
        downloaded.bytes.byteOffset,
        downloaded.bytes.byteOffset + downloaded.bytes.byteLength,
      ) as ArrayBuffer;
      await uploadVaultAttachment(
        created,
        new File([bytes], downloaded.fileName),
        personalKeys,
      );
    }
  } catch (error) {
    await hardDeleteCipherApi(created.id).catch(() => undefined);
    throw error;
  }
  return created;
}

const bulkCipherActions = {
  delete: deleteCiphersApi,
  restore: restoreCiphersApi,
  permanent: hardDeleteCiphersApi,
  archive: archiveCiphersApi,
  unarchive: unarchiveCiphersApi,
} satisfies Record<VaultBulkAction, (ids: string[]) => Promise<unknown>>;

export async function applyVaultBulkAction(
  action: VaultBulkAction,
  items: VaultActionItem[],
) {
  if (
    action !== "archive" &&
    action !== "unarchive" &&
    items.some((item) => item.readOnly)
  ) {
    throw new Error(m.ui_the_selection_includes_read_only_organization_items());
  }
  if (items.length) await bulkCipherActions[action](items.map(({ id }) => id));
}
