import * as m from "#lib/paraglide/messages.js";
import { toast } from "svelte-sonner";
import { deleteAttachmentApi } from "./api-vault";
import {
  downloadVaultAttachment,
  saveVaultAttachment,
  upgradeLegacyVaultAttachment,
  uploadVaultAttachment,
} from "./vault-attachments";
import type { VaultAttachment, VaultCipher } from "./vault-types";
import {
  applyVaultResourceUpdate,
  getVaultOwnerKey,
  syncVaultData,
  vault,
} from "#lib/stores/vault.svelte.ts";
import { errorDetail } from "./error-message";

export function createVaultAttachmentManager(options: {
  selected(): VaultCipher | null;
  select(cipher: VaultCipher | null): void;
  confirmDelete(attachment: VaultAttachment): void;
}) {
  let busy = $state<string | null>(null);

  async function refresh(id: string) {
    try {
      await applyVaultResourceUpdate({
        resource: "cipher",
        action: "upsert",
        id,
        revisionDate: Math.floor(Date.now() / 1000),
      });
    } catch {
      await syncVaultData();
    }
    if (options.selected()?.id === id)
      options.select(vault.ciphers.find((cipher) => cipher.id === id) ?? null);
  }

  return {
    get busy() {
      return busy;
    },
    async upload(event: Event) {
      const input = event.currentTarget as HTMLInputElement;
      const file = input.files?.[0];
      const cipher = options.selected();
      input.value = "";
      if (!file || !cipher || cipher.deletedDate || cipher.readOnly) return;
      const ownerKey = getVaultOwnerKey(cipher.organizationId);
      if (!ownerKey) {
        toast.error(m.ui_keys_are_not_ready_unlock_your_vault_again());
        return;
      }
      busy = "upload";
      try {
        await uploadVaultAttachment(
          cipher,
          file,
          ownerKey.algorithm === "legacy"
            ? { encKey: ownerKey.encKey, macKey: ownerKey.macKey }
            : ownerKey,
        );
        await refresh(cipher.id);
      } catch (caught) {
        toast.error(
          m.ui_unable_to_upload_attachment_value({
            value0: errorDetail(caught),
          }),
        );
      } finally {
        busy = null;
      }
    },
    async download(attachment: VaultAttachment) {
      const cipher = options.selected();
      if (!cipher) return;
      busy = attachment.id;
      try {
        saveVaultAttachment(await downloadVaultAttachment(cipher.id, attachment));
      } catch (caught) {
        toast.error(
          m.ui_unable_to_download_attachment_value({
            value0: errorDetail(caught),
          }),
        );
      } finally {
        busy = null;
      }
    },
    async upgrade(attachment: VaultAttachment) {
      const cipher = options.selected();
      if (
        busy ||
        !cipher ||
        cipher.deletedDate ||
        cipher.readOnly ||
        !cipher.attachments?.some(
          ({ id, key }) => id === attachment.id && key === null,
        )
      )
        return;
      const ownerKey = getVaultOwnerKey(cipher.organizationId);
      if (!ownerKey) {
        toast.error(m.ui_keys_are_not_ready_unlock_your_vault_again());
        return;
      }
      busy = `upgrade:${attachment.id}`;
      try {
        const removedOriginal = await upgradeLegacyVaultAttachment(
          cipher,
          attachment,
          ownerKey.algorithm === "legacy"
            ? { encKey: ownerKey.encKey, macKey: ownerKey.macKey }
            : ownerKey,
        );
        if (removedOriginal)
          toast.success(m.ui_attachment_encryption_upgraded());
        else toast.warning(m.ui_attachment_upgrade_original_not_removed());
        await refresh(cipher.id);
      } catch (caught) {
        toast.error(
          m.ui_unable_to_upgrade_attachment_value({
            value0: errorDetail(caught),
          }),
        );
      } finally {
        busy = null;
      }
    },
    requestDelete(attachment: VaultAttachment) {
      const cipher = options.selected();
      if (cipher?.readOnly) {
        toast.error(m.ui_this_organization_item_is_read_only());
        return;
      }
      if (cipher) options.confirmDelete(attachment);
    },
    async remove(attachment: VaultAttachment) {
      const cipher = options.selected();
      if (!cipher) return;
      busy = attachment.id;
      try {
        await deleteAttachmentApi(cipher.id, attachment.id);
        await refresh(cipher.id);
      } catch (caught) {
        toast.error(
          m.ui_unable_to_delete_attachment_value({
            value0: errorDetail(caught),
          }),
        );
      } finally {
        busy = null;
      }
    },
  };
}
