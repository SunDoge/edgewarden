<script lang="ts">
  import { onDestroy } from "svelte";
  import { ArrowLeft } from "@lucide/svelte";
  import { Button } from "#lib/components/ui/button/index.js";
  import * as Dialog from "#lib/components/ui/dialog/index.js";
  import { Spinner } from "#lib/components/ui/spinner/index.js";
  import VaultItemDetail from "#lib/components/vault/VaultItemDetail.svelte";
  import * as m from "#lib/paraglide/messages.js";
  import { downloadEmergencyAttachmentApi, viewEmergencyAccessApi } from "#lib/services/api-emergency-access.ts";
  import { openEmergencyAccessKey } from "#lib/services/emergency-access-crypto.ts";
  import { errorDetail } from "#lib/services/error-message.ts";
  import { calcTotpNow } from "#lib/services/totp.ts";
  import { openVaultAttachment, saveVaultAttachment } from "#lib/services/vault-attachments.ts";
  import { decryptVaultCipher } from "#lib/services/vault-hydration.ts";
  import type { VaultAttachment, VaultCipher, VaultTotp } from "#lib/services/vault-types.ts";
  import { getVaultOwnerKey, vault } from "#lib/stores/vault.svelte.ts";

  let { grantId, owner }: { grantId: string; owner: string } = $props();
  let open = $state(false);
  let loading = $state(false);
  let items = $state.raw<Array<{ id: string; item: VaultCipher | null }>>([]);
  let selected = $state.raw<VaultCipher | null>(null);
  let attachmentBusy = $state<string | null>(null);
  let error = $state("");
  let totp = $state<VaultTotp | null>(null);
  let session = 0;

  onDestroy(() => { session++; });

  function changeOpen(value: boolean) {
    if (value) {
      void load();
      return;
    }
    open = false;
    session++;
    loading = false;
    selected = null;
    items = [];
    attachmentBusy = null;
    error = "";
  }

  async function load() {
    const userKey = getVaultOwnerKey();
    const privateKey = vault.profile?.privateKey;
    if (!userKey || !privateKey) return;
    const attempt = ++session;
    open = true;
    loading = true;
    error = "";
    try {
      const response = await viewEmergencyAccessApi(grantId);
      const key = await openEmergencyAccessKey(response.keyEncrypted, privateKey, userKey);
      const results = await Promise.allSettled(response.ciphers.map((cipher) => decryptVaultCipher(cipher, key)));
      if (attempt !== session || getVaultOwnerKey() !== userKey) return;
      items = results.map((result, index) => ({
        id: response.ciphers[index].id,
        item: result.status === "fulfilled" ? result.value : null,
      }));
    } catch (cause) {
      if (attempt === session) error = errorDetail(cause);
    } finally {
      if (attempt === session) loading = false;
    }
  }

  async function download(attachment: VaultAttachment) {
    if (!selected || attachmentBusy) return;
    const attempt = session;
    attachmentBusy = attachment.id;
    error = "";
    try {
      const encrypted = await downloadEmergencyAttachmentApi(grantId, selected.id, attachment.id);
      const file = await openVaultAttachment(encrypted, attachment);
      if (attempt === session && vault.isUnlocked) saveVaultAttachment(file);
    } catch (cause) {
      if (attempt === session) {
        error = m.ui_unable_to_download_attachment_value({ value0: errorDetail(cause) });
      }
    } finally {
      if (attempt === session) attachmentBusy = null;
    }
  }

  $effect(() => {
    const secret = selected?.login?.totp;
    totp = null;
    if (!secret) return;
    let active = true;
    async function update(value: string) {
      const next = await calcTotpNow(value).catch(() => null);
      if (active) totp = next;
    }
    void update(secret);
    const timer = setInterval(() => void update(secret), 1000);
    return () => {
      active = false;
      clearInterval(timer);
    };
  });
</script>

<Dialog.Root {open} onOpenChange={changeOpen}>
  <Dialog.Trigger>
    {#snippet child({ props })}
      <Button size="sm" {...props}>{m.ui_view_vault()}</Button>
    {/snippet}
  </Dialog.Trigger>
  <Dialog.Content class="flex max-h-[90dvh] flex-col sm:max-w-xl">
    <Dialog.Header class="pr-8">
      <Dialog.Title>{owner}</Dialog.Title>
      <Dialog.Description>{m.ui_emergency_read_only_vault()}</Dialog.Description>
    </Dialog.Header>
    {#if error}<p role="alert" class="text-destructive">{error}</p>{/if}
    <div class="min-h-0 overflow-y-auto">
      {#if loading}
        <p role="status" class="flex items-center gap-2"><Spinner />{m.ui_loading_item_details()}</p>
      {:else if selected}
        <Button size="sm" variant="ghost" class="mb-3" onclick={() => { selected = null; error = ""; }}>
          <ArrowLeft />{m.ui_back_to_list()}
        </Button>
        <VaultItemDetail item={selected} {totp} {attachmentBusy} showSiteIcon={false} onAttachmentDownload={download} />
      {:else if items.length}
        <ul class="flex flex-col gap-2">
          {#each items as { id, item } (id)}
            <li>
              {#if item}
                <Button variant="outline" class="h-auto w-full justify-start whitespace-normal break-all text-start" onclick={() => (selected = item)}>
                  {item.name}
                </Button>
              {:else}
                <p class="px-3 py-2 text-muted-foreground">{m.ui_emergency_item_decryption_failed()}</p>
              {/if}
            </li>
          {/each}
        </ul>
      {:else if !error}
        <p class="text-muted-foreground">{m.ui_emergency_vault_empty()}</p>
      {/if}
    </div>
  </Dialog.Content>
</Dialog.Root>
