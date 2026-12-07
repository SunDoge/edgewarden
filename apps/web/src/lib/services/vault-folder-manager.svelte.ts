import * as m from "#lib/paraglide/messages.js";
import { toast } from "svelte-sonner";
import {
  removeAllVaultFolders,
  removeVaultFolder,
  saveVaultFolder,
  type FolderEditorMode,
} from "./vault-folder-actions";
import type { VaultFolder } from "./vault-types";
import { errorDetail } from "./error-message";
import {
  applyVaultResourceUpdate,
  getVaultOwnerKey,
  syncVaultData,
  vault,
} from "#lib/stores/vault.svelte.ts";

export function createVaultFolderManager(activeFolder: {
  get(): string | null;
  set(value: string | null): void;
}) {
  let dialogOpen = $state(false);
  let dialogMode = $state<FolderEditorMode>("create");
  let dialogName = $state("");
  let dialogLoading = $state(false);
  let target = $state<VaultFolder | null>(null);
  let deleteDialogOpen = $state(false);
  let deleteLoading = $state(false);
  let deleteAllDialogOpen = $state(false);

  return {
    get dialogOpen() {
      return dialogOpen;
    },
    set dialogOpen(value) {
      dialogOpen = value;
    },
    get dialogMode() {
      return dialogMode;
    },
    get dialogName() {
      return dialogName;
    },
    set dialogName(value) {
      dialogName = value;
    },
    get dialogLoading() {
      return dialogLoading;
    },
    get target() {
      return target;
    },
    get deleteDialogOpen() {
      return deleteDialogOpen;
    },
    set deleteDialogOpen(value) {
      deleteDialogOpen = value;
    },
    get deleteLoading() {
      return deleteLoading;
    },
    get deleteAllDialogOpen() {
      return deleteAllDialogOpen;
    },
    set deleteAllDialogOpen(value) {
      deleteAllDialogOpen = value;
    },
    openCreate() {
      dialogMode = "create";
      dialogName = "";
      target = null;
      dialogOpen = true;
    },
    openRename(folder: VaultFolder) {
      dialogMode = "rename";
      dialogName = folder.name;
      target = folder;
      dialogOpen = true;
    },
    openDelete(folder: VaultFolder) {
      target = folder;
      deleteDialogOpen = true;
    },
    async save() {
      if (!dialogName.trim()) return;
      dialogLoading = true;
      try {
        const key = getVaultOwnerKey();
        const saved = await saveVaultFolder({
          mode: dialogMode,
          name: dialogName,
          folderId: target?.id,
          encKey: vault.symEncKey,
          macKey: vault.symMacKey,
          v2Key: key?.algorithm !== "legacy" ? key : null,
        });
        if (saved) {
          try {
            await applyVaultResourceUpdate({
              resource: "folder",
              action: "upsert",
              id: saved.id,
              revisionDate: Math.floor(Date.now() / 1000),
            });
          } catch {
            await syncVaultData();
          }
        }
        dialogOpen = false;
      } catch (caught) {
        toast.error(
          m.ui_folder_action_failed_value({ value0: errorDetail(caught) }),
        );
      } finally {
        dialogLoading = false;
      }
    },
    async remove() {
      if (!target) return;
      deleteLoading = true;
      try {
        await removeVaultFolder(target.id);
        if (activeFolder.get() === target.id) activeFolder.set(null);
        await syncVaultData();
        deleteDialogOpen = false;
      } catch (caught) {
        toast.error(
          m.ui_unable_to_delete_folder_value({ value0: errorDetail(caught) }),
        );
      } finally {
        deleteLoading = false;
      }
    },
    async removeAll() {
      if (!vault.folders.length) return;
      deleteLoading = true;
      try {
        await removeAllVaultFolders(vault.folders);
        activeFolder.set(null);
        await syncVaultData();
        deleteAllDialogOpen = false;
      } catch (caught) {
        toast.error(
          m.ui_unable_to_delete_all_folders_value({
            value0: errorDetail(caught),
          }),
        );
      } finally {
        deleteLoading = false;
      }
    },
  };
}
