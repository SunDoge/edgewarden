<script lang="ts">
  import { goto } from "$app/navigation";
  import { onMount } from "svelte";
  import { Check, CircleUserRound, LockKeyhole, LogOut, UserPlus, Users } from "@lucide/svelte";
  import { Button } from "#lib/components/ui/button/index.js";
  import * as DropdownMenu from "#lib/components/ui/dropdown-menu/index.js";
  import { m } from "#lib/paraglide/messages.js";
  import { accounts, currentAccountId, type WebAccount } from "#lib/services/web-accounts.ts";
  import { lock, logout, switchAccount } from "#lib/stores/vault.svelte.ts";

  let { mode, disabled = false }: { mode: "header" | "unlock" | "login"; disabled?: boolean } =
    $props();
  let list = $state.raw<WebAccount[]>([]);
  let current = $state<string>();
  let busy = $state(false);
  let active = $derived(list.find((account) => account.id === current));
  onMount(() => {
    const refresh = () => {
      list = accounts();
      current = mode === "login" ? undefined : currentAccountId();
    };
    refresh();
    window.addEventListener("storage", refresh);
    return () => window.removeEventListener("storage", refresh);
  });
  async function signOut(all = false) {
    if (all && !window.confirm(m.account_confirm_all())) return;
    busy = true;
    try {
      await logout(all);
    } finally {
      window.location.replace("/login");
    }
  }
  function lockVault() {
    lock();
    void goto("/vault/unlock", { replaceState: true });
  }
</script>

{#if mode !== "login" || list.length}
  <DropdownMenu.Root>
    <DropdownMenu.Trigger>
      {#snippet child({ props })}
        <Button
          {...props}
          type="button"
          disabled={disabled || busy}
          variant="ghost"
          size={mode === "header" ? "icon" : "sm"}
          aria-label={m.account_switch()}
          title={active?.email ?? m.account_switch()}
        >
          {#if mode === "header" && active}
            <span
              class="flex size-8 items-center justify-center rounded-full bg-primary text-sm font-semibold uppercase text-primary-foreground"
            >
              {active.email.slice(0, 1)}
            </span>
          {:else}
            <CircleUserRound />{#if mode !== "header"}{m.account_switch()}{/if}
          {/if}
        </Button>
      {/snippet}
    </DropdownMenu.Trigger>
    <DropdownMenu.Content
      align={mode === "header" ? "end" : "center"}
      class="w-72 max-w-[calc(100vw-2rem)]"
    >
      {#if active}
        <DropdownMenu.Label class="flex items-center gap-2">
          <Check class="size-4 shrink-0" /><span class="truncate" title={active.email}>
            {active.email}
          </span>
        </DropdownMenu.Label>
        <DropdownMenu.Separator />
      {/if}
      {#each list as account (account.id)}
        {#if account.id !== current}
          <DropdownMenu.Item onclick={() => switchAccount(account.id)}>
            <CircleUserRound /><span class="truncate" title={account.email}>{account.email}</span>
          </DropdownMenu.Item>
        {/if}
      {/each}
      {#if mode !== "login"}
        <DropdownMenu.Item onclick={() => switchAccount()}>
          <UserPlus />{m.account_add()}
        </DropdownMenu.Item>
        <DropdownMenu.Separator />
        {#if mode === "header"}
          <DropdownMenu.Item onclick={lockVault}>
            <LockKeyhole />{m.ui_lock_vault()}
          </DropdownMenu.Item>
        {/if}
        <DropdownMenu.Item onclick={() => signOut()}>
          <LogOut />{m.account_sign_out()}
        </DropdownMenu.Item>
      {/if}
      {#if list.length > 1}
        <DropdownMenu.Item variant="destructive" onclick={() => signOut(true)}>
          <Users />{m.account_sign_out_all()}
        </DropdownMenu.Item>
      {/if}
    </DropdownMenu.Content>
  </DropdownMenu.Root>
{/if}
