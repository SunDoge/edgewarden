import * as m from "#lib/paraglide/messages.js";
import { toast } from "svelte-sonner";
import { moveCiphersApi } from "./api-vault";
import {
  applyVaultBulkAction,
  type VaultBulkAction,
} from "./vault-cipher-actions";
import {
  findRedundantDuplicateCipherIds,
  type DuplicateMode,
} from "./vault-filter";
import { errorDetail } from "./error-message";
import { reconcileVaultData, vault } from "#lib/stores/vault.svelte.ts";

export function createVaultBulkManager(options: {
  duplicateMode(): DuplicateMode;
  clearSelectedItem(): void;
  confirm(action: VaultBulkAction): void;
}) {
  let selectedIds = $state<Record<string, boolean>>({});
  let moveDialogOpen = $state(false);
  let moveFolderId = $state<string | null>(null);
  let busy = $state(false);
  const selectedIdList = $derived(
    Object.keys(selectedIds).filter((id) => selectedIds[id]),
  );

  function clear() {
    selectedIds = {};
  }

  async function execute(action: VaultBulkAction) {
    if (busy) return;
    const items = vault.ciphers.filter(({ id }) => selectedIds[id]);
    busy = true;
    try {
      await applyVaultBulkAction(action, items);
      clear();
      options.clearSelectedItem();
      await reconcileVaultData();
    } catch (caught) {
      toast.error(
        m.ui_bulk_action_failed_value({ value0: errorDetail(caught) }),
      );
    } finally {
      busy = false;
    }
  }

  return {
    get selectedIds() {
      return selectedIds;
    },
    get selectedIdList() {
      return selectedIdList;
    },
    get count() {
      return selectedIdList.length;
    },
    get moveDialogOpen() {
      return moveDialogOpen;
    },
    set moveDialogOpen(value) {
      moveDialogOpen = value;
    },
    get moveFolderId() {
      return moveFolderId;
    },
    set moveFolderId(value) {
      moveFolderId = value;
    },
    get busy() {
      return busy;
    },
    toggle(id: string) {
      selectedIds = { ...selectedIds, [id]: !selectedIds[id] };
    },
    clear,
    selectRedundant() {
      selectedIds = Object.fromEntries(
        [
          ...findRedundantDuplicateCipherIds(
            vault.ciphers,
            options.duplicateMode(),
          ),
        ].map((id) => [id, true]),
      );
    },
    async run(action: VaultBulkAction) {
      if (!selectedIdList.length) return;
      if (action === "delete" || action === "permanent") {
        options.confirm(action);
        return;
      }
      await execute(action);
    },
    execute,
    openMove() {
      moveFolderId = null;
      moveDialogOpen = true;
    },
    async move() {
      if (busy) return;
      const ids = vault.ciphers
        .filter((item) => selectedIds[item.id] && !item.deletedDate)
        .map(({ id }) => id);
      busy = true;
      try {
        await moveCiphersApi(ids, moveFolderId);
        moveDialogOpen = false;
        clear();
        await reconcileVaultData();
      } catch (caught) {
        toast.error(
          m.ui_unable_to_move_items_value({ value0: errorDetail(caught) }),
        );
      } finally {
        busy = false;
      }
    },
  };
}
