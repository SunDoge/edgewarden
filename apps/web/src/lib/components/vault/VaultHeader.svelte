<script lang="ts">
  import { Menu, RefreshCw, ShieldCheck, TriangleAlert, WifiOff } from "@lucide/svelte";
  import { Button } from "#lib/components/ui/button/index.js";
  import AccountMenu from "#lib/components/vault/AccountMenu.svelte";
  import * as Alert from "#lib/components/ui/alert/index.js";
  import { Badge } from "#lib/components/ui/badge/index.js";
  import { Spinner } from "#lib/components/ui/spinner/index.js";
  import { formatTime } from "#lib/i18n/format.ts";
  import { m } from "#lib/paraglide/messages.js";
  import { syncVaultData, vault } from "#lib/stores/vault.svelte.ts";
  import { cn } from "#lib/utils.ts";
  import LanguageSwitcher from "#lib/components/LanguageSwitcher.svelte";
  import ThemeToggle from "#lib/components/theme-toggle.svelte";

  let {
    onOpenNavigation,
  }: {
    onOpenNavigation: () => void;
  } = $props();

  let syncStatus = $derived.by(() => {
    if (vault.isSyncing) return m.vault_syncing();
    if (vault.status === "error") return m.vault_sync_failed();
    if (vault.isOffline)
      return vault.syncedAt
        ? m.vault_cached_at({ time: formatTime(vault.syncedAt) })
        : m.vault_offline_cache();
    return vault.syncedAt
      ? m.vault_synced_at({ time: formatTime(vault.syncedAt) })
      : m.vault_sync_pending();
  });
</script>

<header
  class="flex h-14 shrink-0 items-center justify-between border-b border-border bg-card/85 px-2 backdrop-blur-md sm:px-4 md:px-6"
>
  <div class="flex items-center gap-2.5">
    <Button
      variant="ghost"
      size="icon"
      class="md:hidden"
      onclick={onOpenNavigation}
      aria-label={m.vault_open_navigation()}
    >
      <Menu />
    </Button>
    <div
      class="flex size-8 items-center justify-center rounded-lg bg-primary text-primary-foreground shadow-sm shadow-primary/25"
    >
      <ShieldCheck class="size-5" />
    </div>
    <div class="min-w-0">
      <span class="hidden text-lg font-bold tracking-tight sm:block">Edgewarden</span><span
        class="block max-w-32 truncate text-xs text-muted-foreground sm:hidden"
      >
        {syncStatus}
      </span>
    </div>
    {#if vault.isOffline}
      <Badge class="hidden md:inline-flex" variant="secondary">
        <WifiOff data-icon="inline-start" />{m.vault_offline_cache()}
      </Badge>
    {:else}
      <Badge class="hidden md:inline-flex" variant="secondary">
        {m.vault_zero_knowledge_protected()}
      </Badge>
    {/if}
  </div>
  <div class="flex items-center gap-2">
    <span class="hidden items-center gap-1.5 text-xs text-muted-foreground sm:inline-flex">
      <span
        class={cn(
          "size-2 shrink-0 rounded-full",
          vault.status === "error"
            ? "bg-destructive"
            : vault.isOffline
              ? "bg-warning"
              : "bg-success",
        )}
        aria-hidden="true"
      ></span>
      <span>{syncStatus}</span>
    </span>
    <Button
      variant="ghost"
      size="sm"
      onclick={() => syncVaultData()}
      disabled={vault.isSyncing}
      aria-label={m.vault_sync()}
    >
      {#if vault.isSyncing}<Spinner />{:else}<RefreshCw />{/if}
    </Button>
    <LanguageSwitcher /><ThemeToggle />
    <AccountMenu mode="header" />
  </div>
</header>

{#if vault.warning}
  <div class="border-b bg-muted/30 p-2 sm:px-4">
    <Alert.Root>
      <TriangleAlert />
      <Alert.Title>{m.vault_sync_warning_title()}</Alert.Title>
      <Alert.Description>{vault.warning}</Alert.Description>
    </Alert.Root>
  </div>
{/if}
