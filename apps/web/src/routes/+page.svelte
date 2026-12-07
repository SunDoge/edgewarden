<script lang="ts">
  import { onMount } from "svelte";
  import { goto } from "$app/navigation";
  import { isLoggedIn } from "#lib/services/api-auth.ts";
  import { restoreWebSession } from "#lib/services/rpc.ts";
  import * as Empty from "#lib/components/ui/empty/index.js";
  import { Spinner } from "#lib/components/ui/spinner/index.js";
  import { Button } from "#lib/components/ui/button/index.js";
  import LandingPage from "#lib/components/LandingPage.svelte";
  import { loadLandingSettings } from "#lib/services/landing.ts";
  import { parseSendShareFragment } from "#lib/services/send-link.ts";
  import { m } from "#lib/paraglide/messages.js";

  let landing = $state<{ enabled: boolean; demo: boolean } | null>(null);
  let sendLink = $state.raw<ReturnType<typeof parseSendShareFragment>>(null);
  onMount(() => {
    let controller: AbortController | undefined;
    async function initialize(signal: AbortSignal) {
      const settings = await loadLandingSettings(signal);
      if (signal.aborted) return;
      landing = settings;
      // An enabled landing page is public and must not refresh a session or
      // redirect returning Demo visitors before they choose to enter the vault.
      if (settings.enabled) return;
      try {
        await restoreWebSession();
      } catch {
        // Login stays reachable when a stale session cannot be restored.
      }
      if (!signal.aborted)
        await goto(isLoggedIn() ? "/vault" : "/login", { replace: true });
    }
    function updateEntry() {
      if (window.location.hash === "#/recover-2fa") {
        controller?.abort();
        void goto("/recover-2fa", { replaceState: true });
        return;
      }
      sendLink = parseSendShareFragment(window.location.hash);
      if (sendLink) {
        controller?.abort();
        controller = undefined;
      } else if (!controller) {
        controller = new AbortController();
        void initialize(controller.signal);
      }
    }
    updateEntry();
    window.addEventListener("hashchange", updateEntry);
    return () => {
      controller?.abort();
      window.removeEventListener("hashchange", updateEntry);
    };
  });
</script>

{#if sendLink}
  {#key sendLink}
    {#await import("#lib/components/sends/PublicSend.svelte") then { default: PublicSend }}
      <PublicSend {...sendLink} />
    {/await}
  {/key}
{:else if landing?.enabled}
  <LandingPage demo={landing.demo} />
{:else}
  <div class="flex min-h-screen flex-col items-center justify-center gap-4 bg-muted/30">
    <Empty.Root
      ><Empty.Media variant="icon"><Spinner /></Empty.Media><Empty.Header
        ><Empty.Title>{m.landing_loading()}</Empty.Title><Empty.Description
          >{m.landing_loading_description()}</Empty.Description
        ></Empty.Header
      ></Empty.Root
    >
    <Button href="/login" variant="outline">{m.landing_open_vault()}</Button>
  </div>
{/if}
