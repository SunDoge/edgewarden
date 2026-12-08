<script lang="ts">
  import * as m from "#lib/paraglide/messages.js";
  import { onMount } from "svelte";
  import * as Card from "#lib/components/ui/card/index.js";
  import * as Alert from "#lib/components/ui/alert/index.js";
  import { Button } from "#lib/components/ui/button/index.js";
  import AuthPageShell from "#lib/components/AuthPageShell.svelte";
  import { confirmAccountEmailVerification } from "#lib/services/api-account.ts";

  let verification = $state<{ userId: string; token: string } | null>(null);
  let status = $state<"loading" | "ready" | "working" | "verified" | "failed">("loading");

  onMount(() => {
    const params = new URLSearchParams(location.hash.slice(1));
    const userId = params.get("userId");
    const token = params.get("token");
    history.replaceState(history.state, "", location.pathname + location.search);
    if (userId && token) {
      verification = { userId, token };
      status = "ready";
    } else {
      status = "failed";
    }
  });

  async function verify() {
    if (!verification || status !== "ready") return;
    status = "working";
    try {
      await confirmAccountEmailVerification(verification.userId, verification.token);
      status = "verified";
    } catch {
      status = "failed";
    } finally {
      verification = null;
    }
  }
</script>

<svelte:head><title>{m.ui_account_email_verify()}</title></svelte:head>

<AuthPageShell maxWidth="md">
  <Card.Root>
    <Card.Header><Card.Title>{m.ui_account_email_verify()}</Card.Title></Card.Header>
    <Card.Content class="flex flex-col gap-4">
      {#if status === "verified"}
        <Alert.Root>
          <Alert.Description>{m.ui_account_email_verified()}</Alert.Description>
        </Alert.Root>
      {:else if status === "failed"}
        <Alert.Root variant="destructive">
          <Alert.Description>{m.ui_account_email_link_invalid()}</Alert.Description>
        </Alert.Root>
      {/if}
      {#if status === "ready" || status === "working"}
        <Button onclick={verify} disabled={status === "working"}>
          {m.ui_account_email_verify()}
        </Button>
      {:else if status !== "loading"}
        <Button href="/vault/settings">{m.nav_settings()}</Button>
      {/if}
    </Card.Content>
  </Card.Root>
</AuthPageShell>
