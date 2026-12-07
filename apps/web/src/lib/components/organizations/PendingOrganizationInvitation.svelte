<script lang="ts">
  import * as m from "#lib/paraglide/messages.js";
  import { onMount } from "svelte";
  import * as Alert from "#lib/components/ui/alert/index.js";
  import * as Card from "#lib/components/ui/card/index.js";
  import { Button } from "#lib/components/ui/button/index.js";
  import {
    acceptOrganizationInvitationApi,
    previewOrganizationInvitationApi,
  } from "#lib/services/api-organizations.ts";
  import {
    clearOrganizationInvitation,
    pendingOrganizationInvitation,
    type PendingOrganizationInvitation,
  } from "#lib/services/organization-invitation.ts";

  let invitation = $state<PendingOrganizationInvitation | null>(null);
  let details = $state<Awaited<ReturnType<typeof previewOrganizationInvitationApi>> | null>(null);
  let busy = $state(false);
  let error = $state("");
  let accepted = $state(false);

  onMount(async () => {
    const pending = pendingOrganizationInvitation();
    if (!pending) return;
    invitation = pending;
    busy = true;
    try {
      details = await previewOrganizationInvitationApi(pending.memberId, pending.token);
    } catch {
      error = m.ui_org_invitation_unavailable();
    } finally {
      busy = false;
    }
  });

  function dismiss() {
    clearOrganizationInvitation();
    invitation = null;
  }

  async function accept() {
    if (!invitation || !details || busy) return;
    busy = true;
    error = "";
    try {
      await acceptOrganizationInvitationApi(details.organizationId, invitation.memberId, invitation.token);
      dismiss();
      accepted = true;
    } catch {
      error = m.ui_org_invitation_unavailable();
    } finally {
      busy = false;
    }
  }
</script>

{#if accepted}
  <Alert.Root>
    <Alert.Title>{m.ui_org_invitation_accepted()}</Alert.Title>
    <Alert.Description>{m.ui_org_invitation_wait_for_confirmation()}</Alert.Description>
  </Alert.Root>
{:else if invitation}
  <Card.Root>
    <Card.Header>
      <Card.Title>{m.ui_org_review_invitation()}</Card.Title>
      {#if details}
        <Card.Description>{m.ui_org_invitation_review_description({ name: details.organizationName, email: details.email })}</Card.Description>
      {:else if busy}
        <Card.Description>{m.ui_loading()}</Card.Description>
      {/if}
    </Card.Header>
    {#if error}
      <Card.Content>
        <Alert.Root variant="destructive"><Alert.Description>{error}</Alert.Description></Alert.Root>
      </Card.Content>
    {/if}
    <Card.Footer class="flex flex-wrap gap-2">
      {#if details}
        <Button onclick={accept} disabled={busy}>{m.ui_org_accept_invitation()}</Button>
      {/if}
      <Button variant="outline" onclick={dismiss} disabled={busy}>{m.login_cancel()}</Button>
    </Card.Footer>
  </Card.Root>
{/if}
