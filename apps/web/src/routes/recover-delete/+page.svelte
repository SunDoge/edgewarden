<script lang="ts">
  import { replaceState } from "$app/navigation";
  import { page } from "$app/state";
  import { onMount } from "svelte";
  import * as m from "#lib/paraglide/messages.js";
  import * as Alert from "#lib/components/ui/alert/index.js";
  import { Button } from "#lib/components/ui/button/index.js";
  import * as Card from "#lib/components/ui/card/index.js";
  import * as Field from "#lib/components/ui/field/index.js";
  import { Input } from "#lib/components/ui/input/index.js";
  import AuthPageShell from "#lib/components/AuthPageShell.svelte";
  import {
    confirmAccountDeletionLink,
    requestAccountDeletionLink,
  } from "#lib/services/api-account.ts";
  import { ApiError } from "#lib/services/rpc.ts";

  let email = $state("");
  let verification = $state<{ userId: string; token: string } | null>(null);
  let status = $state<"loading" | "request" | "sent" | "confirm" | "deleted">("loading");
  let busy = $state(false);
  let error = $state("");

  function readVerificationLink() {
    const hash = window.location.hash;
    if (!hash && status !== "loading") return;
    if (hash) replaceState(window.location.pathname + window.location.search, page.state);
    const params = new URLSearchParams(hash.slice(1));
    const userId = params.get("userId");
    const token = params.get("token");
    if (userId && token) {
      verification = { userId, token };
      status = "confirm";
      error = "";
    } else {
      verification = null;
      status = "request";
      if (hash) error = m.ui_account_delete_link_invalid();
    }
  }

  onMount(readVerificationLink);

  async function requestLink(event: SubmitEvent) {
    event.preventDefault();
    busy = true;
    error = "";
    try {
      await requestAccountDeletionLink(email);
      status = "sent";
    } catch {
      error = m.ui_action_failed();
    } finally {
      busy = false;
    }
  }

  async function confirm() {
    if (!verification) return;
    busy = true;
    error = "";
    try {
      await confirmAccountDeletionLink(verification.userId, verification.token);
      verification = null;
      status = "deleted";
    } catch (cause) {
      switch (cause instanceof ApiError ? cause.status : null) {
        case 400:
          verification = null;
          status = "request";
          error = m.ui_account_delete_link_invalid();
          break;
        case 409:
          error = m.ui_account_delete_last_owner();
          break;
        case 429:
          error = m.ui_account_delete_rate_limit();
          break;
        default:
          error = m.ui_action_failed();
      }
    } finally {
      busy = false;
    }
  }
</script>

<svelte:window onhashchange={readVerificationLink} />
<svelte:head><title>{m.ui_account_delete_by_email()}</title></svelte:head>

<AuthPageShell maxWidth="md">
  <Card.Root>
    <Card.Header>
      <Card.Title>{m.ui_account_delete_by_email()}</Card.Title>
      {#if status === "request"}
        <Card.Description>{m.ui_account_delete_request_description()}</Card.Description>
      {:else if status === "confirm"}
        <Card.Description>{m.ui_account_delete_confirm_description()}</Card.Description>
      {/if}
    </Card.Header>
    {#if status !== "loading"}
      <Card.Content class="flex flex-col gap-4">
        {#if error}
          <Alert.Root variant="destructive">
            <Alert.Description>{error}</Alert.Description>
          </Alert.Root>
        {/if}
        {#if status === "request"}
          <form class="flex flex-col gap-4" onsubmit={requestLink}>
            <Field.Group>
              <Field.Field>
                <Field.Label for="recover-delete-email">{m.login_email()}</Field.Label>
                <Input
                  id="recover-delete-email"
                  type="email"
                  autocomplete="email"
                  bind:value={email}
                  required
                />
              </Field.Field>
            </Field.Group>
            <Button type="submit" disabled={busy}>{m.ui_account_delete_send_link()}</Button>
          </form>
        {:else if status === "confirm"}
          <Button variant="destructive" onclick={confirm} disabled={busy}>
            {m.ui_delete_account()}
          </Button>
        {:else}
          <p role="status">
            {status === "sent" ? m.ui_account_delete_link_sent() : m.ui_account_delete_completed()}
          </p>
        {/if}
      </Card.Content>
    {/if}
    <Card.Footer>
      <Button href="/login" variant="outline" class="w-full">{m.ui_back_to_login()}</Button>
    </Card.Footer>
  </Card.Root>
</AuthPageShell>
