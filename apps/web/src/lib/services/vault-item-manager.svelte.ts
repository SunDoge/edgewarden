import { toast } from "svelte-sonner";
import { formatTime } from "#lib/i18n/format.ts";
import { m } from "#lib/paraglide/messages.js";
import {
  archiveCipherApi,
  deleteCipherApi,
  hardDeleteCipherApi,
  restoreCipherApi,
  unarchiveCipherApi,
  updateCipherPartialApi,
} from "./api-vault";
import {
  cloneVaultCipherToPersonal,
  saveVaultCipher,
  type CipherOwnerKeyResolver,
} from "./vault-cipher-actions";
import {
  createVaultEditorForm,
  vaultCipherToEditorForm,
  type VaultEditorForm,
} from "./vault-editor";
import type { VaultCipher } from "./vault-types";
import { errorDetail } from "./error-message";
import {
  applyVaultResourceUpdate,
  getOrganizationKey,
  getVaultOwnerKey,
  syncVaultData,
  vault,
} from "#lib/stores/vault.svelte.ts";

async function refreshCipher(id: string, action: "upsert" | "delete") {
  try {
    await applyVaultResourceUpdate({
      resource: "cipher",
      action,
      id,
      revisionDate: Math.floor(Date.now() / 1000),
    });
  } catch {
    await syncVaultData();
  }
}

interface VaultItemManagerState {
  selected: VaultCipher | null;
  isEditing: boolean;
  isCreating: boolean;
  editor: VaultEditorForm;
  deleteDialogOpen: boolean;
  busy: boolean;
  saving: boolean;
}

export function createVaultItemManager(options: {
  activeFolder(): string | null;
  openDetail(): void;
  closeDetail(): void;
}) {
  const state = $state<VaultItemManagerState>({
    selected: null,
    isEditing: false,
    isCreating: false,
    editor: createVaultEditorForm(),
    deleteDialogOpen: false,
    busy: false,
    saving: false,
  });

  const resolveOwnerKey: CipherOwnerKeyResolver = (organizationId) =>
    organizationId
      ? getOrganizationKey(organizationId)
      : vault.symEncKey && vault.symMacKey
        ? { encKey: vault.symEncKey, macKey: vault.symMacKey }
        : null;

  function select(cipher: VaultCipher | null) {
    state.selected = cipher;
  }

  function startCreate() {
    state.selected = null;
    state.isEditing = false;
    state.isCreating = true;
    options.openDetail();
    state.editor = createVaultEditorForm(options.activeFolder());
  }

  function startEdit() {
    if (!state.selected) return;
    if (state.selected.readOnly) {
      toast.error(m.ui_this_organization_item_is_read_only());
      return;
    }
    state.isCreating = false;
    state.isEditing = true;
    options.openDetail();
    state.editor = vaultCipherToEditorForm(state.selected);
  }

  function cancelEdit() {
    state.isCreating = false;
    if (!state.selected) options.closeDetail();
    state.isEditing = false;
  }

  async function save() {
    if (state.saving) return;
    const editor = state.editor;
    const selected = state.selected;
    const upgrading =
      selected &&
      selected.organizationId !== editor.organizationId &&
      selected.attachments?.some(({ key }) => key === null);
    state.saving = true;
    let saved: Awaited<ReturnType<typeof saveVaultCipher>>;
    try {
      saved = await saveVaultCipher({
        editor,
        selectedItem: selected,
        isCreating: state.isCreating,
        isEditing: state.isEditing,
        resolveOwnerKey,
        resolveVaultOwnerKey: getVaultOwnerKey,
      });
    } catch (caught) {
      toast.error(m.ui_unable_to_save_value({ value0: errorDetail(caught) }));
      if (upgrading) await refreshCipher(selected.id, "upsert").catch(() => {});
      return;
    } finally {
      state.saving = false;
    }

    toast.success(
      m.vault_saved_to_server({ time: formatTime(saved.revisionDate) }),
    );
    if (state.editor === editor) {
      state.isCreating = false;
      state.isEditing = false;
      state.selected = null;
    }
    try {
      await refreshCipher(saved.id, "upsert");
    } catch {
      // The mutation acknowledgement remains authoritative when refresh fails.
    }
    if (vault.isOffline || vault.status === "error")
      toast.warning(m.vault_saved_refresh_failed());
  }

  function requestDelete() {
    if (!state.selected) return;
    if (state.selected.readOnly) {
      toast.error(m.ui_this_organization_item_is_read_only());
      return;
    }
    state.deleteDialogOpen = true;
  }

  async function confirmDelete() {
    if (!state.selected) return;
    state.busy = true;
    try {
      const permanently = Boolean(state.selected.deletedDate);
      const id = state.selected.id;
      if (permanently) await hardDeleteCipherApi(state.selected.id);
      else await deleteCipherApi(state.selected.id);
      state.deleteDialogOpen = false;
      state.selected = null;
      state.isEditing = false;
      await refreshCipher(id, permanently ? "delete" : "upsert");
    } catch (caught) {
      toast.error(m.ui_unable_to_delete_value({ value0: errorDetail(caught) }));
    } finally {
      state.busy = false;
    }
  }

  async function restore() {
    if (!state.selected?.deletedDate) return;
    if (state.selected.readOnly) {
      toast.error(m.ui_this_organization_item_is_read_only());
      return;
    }
    state.busy = true;
    try {
      await restoreCipherApi(state.selected.id);
      const id = state.selected.id;
      state.selected = null;
      await refreshCipher(id, "upsert");
    } catch (caught) {
      toast.error(
        m.ui_unable_to_restore_value({ value0: errorDetail(caught) }),
      );
    } finally {
      state.busy = false;
    }
  }

  async function toggleArchive() {
    const item = state.selected;
    if (!item || item.deletedDate || state.busy) return;
    state.busy = true;
    try {
      if (item.archivedDate) await unarchiveCipherApi(item.id);
      else await archiveCipherApi(item.id);
      if (state.selected?.id === item.id) state.selected = null;
      await refreshCipher(item.id, "upsert");
    } catch (caught) {
      toast.error(
        m.ui_unable_to_change_archive_state_value({
          value0: errorDetail(caught),
        }),
      );
    } finally {
      state.busy = false;
    }
  }

  async function toggleFavorite() {
    const item = state.selected;
    if (!item || item.deletedDate || state.busy) return;
    state.busy = true;
    try {
      await updateCipherPartialApi(
        item.id,
        item.folderId ?? null,
        !item.favorite,
      );
      await refreshCipher(item.id, "upsert");
      if (state.selected?.id === item.id)
        state.selected =
          vault.ciphers.find((cipher) => cipher.id === item.id) ?? null;
    } catch (caught) {
      toast.error(
        m.ui_unable_to_change_favorite_state_value({
          value0: errorDetail(caught),
        }),
      );
    } finally {
      state.busy = false;
    }
  }

  async function cloneToPersonal() {
    const item = state.selected;
    if (!item?.organizationId || item.hidePasswords) return;
    const key = getVaultOwnerKey();
    const personalKeys =
      key?.algorithm === "legacy"
        ? { encKey: key.encKey, macKey: key.macKey }
        : key;
    if (!personalKeys) {
      toast.error(
        m.ui_personal_vault_key_is_unavailable_unlock_your_vault_again(),
      );
      return;
    }
    state.busy = true;
    try {
      const created = await cloneVaultCipherToPersonal(item, personalKeys);
      await refreshCipher(created.id, "upsert");
      state.selected =
        vault.ciphers.find((cipher) => cipher.id === created.id) ?? null;
      toast.success(
        m.ui_saved_to_your_personal_vault_the_organization_original_is_unchanged(),
      );
    } catch (caught) {
      toast.error(
        m.ui_unable_to_save_a_personal_copy_value({
          value0: errorDetail(caught),
        }),
      );
    } finally {
      state.busy = false;
    }
  }

  return {
    state,
    select,
    startCreate,
    startEdit,
    cancelEdit,
    save,
    requestDelete,
    confirmDelete,
    restore,
    toggleArchive,
    toggleFavorite,
    cloneToPersonal,
  };
}
