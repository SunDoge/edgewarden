<script lang="ts">
  import { Download, Paperclip, Trash2, Upload } from "@lucide/svelte";
  import { Button } from "#lib/components/ui/button/index.js";
  import { Spinner } from "#lib/components/ui/spinner/index.js";
  import * as m from "#lib/paraglide/messages.js";
  import type { VaultAttachment } from "#lib/services/vault-types.ts";

  let {
    attachments = [],
    deleted = false,
    editable = false,
    attachmentBusy = null,
    onUpload,
    onDownload,
    onUpgrade,
    onDelete,
  }: {
    attachments?: VaultAttachment[] | null;
    deleted?: boolean;
    editable?: boolean;
    attachmentBusy?: string | null;
    onUpload?: (event: Event) => void;
    onDownload: (attachment: VaultAttachment) => void;
    onUpgrade?: (attachment: VaultAttachment) => void;
    onDelete?: (attachment: VaultAttachment) => void;
  } = $props();

  let attachmentInput = $state<HTMLInputElement | null>(null);
  let attachmentList = $derived(attachments ?? []);
</script>

<div class="border-t pt-4">
  <div class="mb-3 flex items-center justify-between gap-2">
    <h4
      class="flex items-center gap-1.5 text-xs font-bold uppercase tracking-wider text-muted-foreground"
    >
      <Paperclip class="size-3.5" />{m.ui_attachments()}
    </h4>
    {#if editable && !deleted && onUpload}
      <input
        bind:this={attachmentInput}
        type="file"
        class="sr-only"
        onchange={onUpload}
        aria-label={m.ui_choose_an_attachment_to_upload()}
      />
      <Button
        type="button"
        size="xs"
        variant="outline"
        disabled={attachmentBusy !== null}
        onclick={() => attachmentInput?.click()}
      >
        <Upload data-icon="inline-start" />{attachmentBusy === "upload"
          ? m.ui_encrypting()
          : m.ui_add_attachment()}
      </Button>
    {/if}
  </div>
  {#if attachmentList.length}
    <div class="flex flex-col gap-2">
      {#each attachmentList as attachment (attachment.id)}
        <div class="flex items-center gap-2 rounded-lg border bg-background p-2">
          <Paperclip class="size-4 shrink-0 text-muted-foreground" />
          <div class="min-w-0 flex-1">
            <p class="truncate text-sm font-medium">{attachment.fileName}</p>
            <p class="text-xs text-muted-foreground">{attachment.sizeName}</p>
          </div>
          {#if editable && !deleted && attachment.key === null && onUpgrade}
            <Button
              type="button"
              variant="outline"
              size="xs"
              disabled={attachmentBusy !== null}
              aria-busy={attachmentBusy === `upgrade:${attachment.id}`}
              aria-label={m.ui_upgrade_attachment_encryption_value({
                value0: attachment.fileName,
              })}
              onclick={() => onUpgrade(attachment)}
            >
              {#if attachmentBusy === `upgrade:${attachment.id}`}
                <Spinner data-icon="inline-start" />
              {/if}
              {m.ui_upgrade_attachment_encryption()}
            </Button>
          {/if}
          <Button
            type="button"
            variant="ghost"
            size="icon-sm"
            disabled={attachmentBusy !== null}
            onclick={() => onDownload(attachment)}
            aria-label={m.ui_download_value({ value0: attachment.fileName })}
          >
            <Download />
          </Button>
          {#if editable && onDelete}
            <Button
              type="button"
              variant="ghost"
              size="icon-sm"
              disabled={attachmentBusy !== null}
              onclick={() => onDelete(attachment)}
              aria-label={m.ui_delete_value({ value0: attachment.fileName })}
              class="text-destructive hover:text-destructive"
            >
              <Trash2 />
            </Button>
          {/if}
        </div>
      {/each}
    </div>
  {:else}
    <p class="text-xs text-muted-foreground">
      {m.ui_no_attachments_file_contents_and_names_are_encrypted_in_your_browser()}
    </p>
  {/if}
</div>
