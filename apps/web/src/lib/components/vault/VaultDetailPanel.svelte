<script lang="ts">
  import * as m from "#lib/paraglide/messages.js";

  import { ArrowLeft, Lock } from "@lucide/svelte";
  import { Button } from "#lib/components/ui/button/index.js";
  import * as Empty from "#lib/components/ui/empty/index.js";
  import { Separator } from "#lib/components/ui/separator/index.js";
  import { Skeleton } from "#lib/components/ui/skeleton/index.js";
  import { fade } from "svelte/transition";
  import { cn } from "#lib/utils.ts";
  import type { VaultEditorForm as VaultEditorDraft } from "#lib/services/vault-editor.ts";
  import type {
    VaultAttachment,
    VaultCipher,
    VaultCollection,
    VaultFolder,
    VaultOrganization,
    VaultTotp,
  } from "#lib/services/vault-types.ts";
  import VaultEditorForm from "./VaultEditorForm.svelte";
  import VaultItemDetail from "./VaultItemDetail.svelte";

  let {
    visible,
    isCreating,
    isEditing,
    saving,
    editor = $bindable(),
    selectedItem,
    folders,
    organizations,
    collections,
    totp,
    attachmentBusy,
    cloneBusy,
    isSyncing,
    onBack,
    onSave,
    onDelete,
    onCancel,
    onFavorite,
    onArchive,
    onRestore,
    onEdit,
    onCloneToPersonal,
    onAttachmentUpload,
    onAttachmentDownload,
    onAttachmentUpgrade,
    onAttachmentDelete,
  }: {
    visible: boolean;
    isCreating: boolean;
    isEditing: boolean;
    saving: boolean;
    editor: VaultEditorDraft;
    selectedItem: VaultCipher | null;
    folders: VaultFolder[];
    organizations: VaultOrganization[];
    collections: VaultCollection[];
    totp: VaultTotp | null;
    attachmentBusy: string | null;
    cloneBusy: boolean;
    isSyncing: boolean;
    onBack: () => void;
    onSave: () => void;
    onDelete: () => void;
    onCancel: () => void;
    onFavorite: () => void;
    onArchive: () => void;
    onRestore: () => void;
    onEdit: () => void;
    onCloneToPersonal: () => void;
    onAttachmentUpload: (event: Event) => void;
    onAttachmentDownload: (attachment: VaultAttachment) => void;
    onAttachmentUpgrade: (attachment: VaultAttachment) => void;
    onAttachmentDelete: (attachment: VaultAttachment) => void;
  } = $props();
</script>

<section
  class={cn(
    "absolute inset-0 z-10 w-full flex-col overflow-y-auto border-l bg-background p-4 md:static md:flex md:w-88 md:shrink-0 md:p-6 lg:w-96 xl:w-[26rem]",
    visible ? "flex" : "hidden",
  )}
>
  <div class="mb-4 md:hidden">
    <Button variant="ghost" size="sm" onclick={onBack} disabled={saving}>
      <ArrowLeft data-icon="inline-start" />{m.ui_back_to_list()}
    </Button>
  </div>
  {#key isCreating ? "create" : isEditing ? `edit-${selectedItem?.id ?? "new"}` : (selectedItem?.id ?? (isSyncing ? "syncing" : "empty"))}
    <div class="min-h-0 flex-1" transition:fade={{ duration: 140 }}>
      {#if isCreating || isEditing}
        <VaultEditorForm
          bind:form={editor}
          {isCreating}
          {isEditing}
          {saving}
          restrictFields={Boolean(isEditing && selectedItem?.hidePasswords)}
          {folders}
          {organizations}
          {collections}
          {onSave}
          {onDelete}
          {onCancel}
        />
      {:else if selectedItem}
        <VaultItemDetail
          item={selectedItem}
          {folders}
          {totp}
          {attachmentBusy}
          {onAttachmentDownload}
          actions={{
            canShare: organizations.length > 0,
            cloneBusy,
            onFavorite,
            onArchive,
            onRestore,
            onEdit,
            onCloneToPersonal,
            onShare: onEdit,
            onDelete,
            onAttachmentUpload,
            onAttachmentUpgrade,
            onAttachmentDelete,
          }}
        />
      {:else if isSyncing}
        <div class="flex flex-col gap-6" aria-label={m.ui_loading_item_details()}>
          <div class="flex items-center gap-3">
            <Skeleton class="size-12 shrink-0 rounded-2xl" />
            <div class="flex flex-1 flex-col gap-2">
              <Skeleton class="h-5 w-1/2" /><Skeleton class="h-3 w-1/3" />
            </div>
          </div>
          <Separator />
          <div class="flex flex-col gap-4">
            {#each Array(3) as _}<div class="flex flex-col gap-2">
                <Skeleton class="h-3 w-1/4" /><Skeleton class="h-10 w-full" />
              </div>{/each}
          </div>
        </div>
      {:else}
        <Empty.Root class="h-full">
          <Empty.Media variant="icon"><Lock /></Empty.Media><Empty.Header>
            <Empty.Title>{m.ui_select_an_item_to_view_details()}</Empty.Title><Empty.Description>
              {m.ui_choose_an_item_from_the_list_to_view_its_decrypted_contents()}
            </Empty.Description>
          </Empty.Header>
        </Empty.Root>
      {/if}
    </div>
  {/key}
</section>
