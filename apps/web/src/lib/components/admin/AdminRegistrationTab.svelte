<script lang="ts">
  import { Copy, Trash2 } from "@lucide/svelte";
  import { Badge } from "#lib/components/ui/badge/index.js";
  import { Button } from "#lib/components/ui/button/index.js";
  import * as Card from "#lib/components/ui/card/index.js";
  import * as Field from "#lib/components/ui/field/index.js";
  import { Input } from "#lib/components/ui/input/index.js";
  import { Switch } from "#lib/components/ui/switch/index.js";
  import * as Table from "#lib/components/ui/table/index.js";
  import { formatDateTime } from "#lib/i18n/format.ts";
  import * as m from "#lib/paraglide/messages.js";
  import type { AdminInvite } from "#lib/services/admin-types.ts";

  let {
    signupsAllowed = $bindable(false),
    invitationsAllowed = $bindable(true),
    inviteEmail = $bindable(""),
    expiresInHours = $bindable(168),
    invites,
    busy,
    onSavePolicy,
    onCreateInvite,
    onDeleteInvite,
  }: {
    signupsAllowed: boolean;
    invitationsAllowed: boolean;
    inviteEmail: string;
    expiresInHours: number;
    invites: AdminInvite[];
    busy: boolean;
    onSavePolicy: () => void;
    onCreateInvite: () => void;
    onDeleteInvite: (code: string) => void;
  } = $props();
</script>

<div class="flex flex-col gap-6">
  <Card.Root>
    <Card.Header>
      <Card.Title>{m.ui_registration_policy()}</Card.Title>
      <Card.Description>
        {m.ui_changes_are_saved_immediately_and_override_deployment_defaults()}
      </Card.Description>
    </Card.Header>
    <Card.Content>
      <Field.Group>
        <Field.Field orientation="horizontal">
          <Field.Content>
            <Field.Label for="public-signups">{m.ui_allow_public_registration()}</Field.Label>
            <Field.Description>
              {m.ui_new_accounts_can_register_without_an_invitation()}
            </Field.Description>
          </Field.Content>
          <Switch id="public-signups" bind:checked={signupsAllowed} disabled={busy} />
        </Field.Field>
        <Field.Field orientation="horizontal">
          <Field.Content>
            <Field.Label for="invite-signups">{m.ui_allow_invited_registrations()}</Field.Label>
            <Field.Description>
              {m.ui_when_disabled_existing_invitation_codes_cannot_be_used_either()}
            </Field.Description>
          </Field.Content>
          <Switch id="invite-signups" bind:checked={invitationsAllowed} disabled={busy} />
        </Field.Field>
      </Field.Group>
    </Card.Content>
    <Card.Footer>
      <Button onclick={onSavePolicy} disabled={busy}>
        {m.ui_save_registration_policy()}
      </Button>
    </Card.Footer>
  </Card.Root>

  <Card.Root class="min-w-0 overflow-hidden">
    <Card.Header
      class="flex flex-col items-stretch justify-between gap-3 border-b lg:flex-row lg:items-end"
    >
      <div>
        <Card.Title>{m.ui_invitation_codes()}</Card.Title>
        <Card.Description>
          {m.ui_each_invitation_is_restricted_to_its_email_address_its_registration_link_is_copi()}
        </Card.Description>
      </div>
      <div class="grid items-end gap-2 sm:grid-cols-[1fr_7rem_auto]">
        <Field.Field>
          <Field.Label for="invite-email">{m.ui_invitee_email()}</Field.Label>
          <Input
            id="invite-email"
            type="email"
            bind:value={inviteEmail}
            placeholder="name@example.com"
            required
          />
        </Field.Field>
        <Field.Field>
          <Field.Label for="invite-hours">{m.ui_valid_for_hours()}</Field.Label>
          <Input id="invite-hours" type="number" min="1" max="720" bind:value={expiresInHours} />
        </Field.Field>
        <Button onclick={onCreateInvite} disabled={busy || !inviteEmail.trim()}>
          {m.ui_create_and_copy()}
        </Button>
      </div>
    </Card.Header>
    <Card.Content class="p-0">
      <div class="overflow-x-auto">
        <Table.Root>
          <Table.Header>
            <Table.Row>
              <Table.Head>{m.ui_email_2()}</Table.Head>
              <Table.Head>{m.ui_status()}</Table.Head>
              <Table.Head>{m.ui_expires()}</Table.Head>
              <Table.Head>{m.ui_registration_link()}</Table.Head>
              <Table.Head class="text-end">{m.ui_actions()}</Table.Head>
            </Table.Row>
          </Table.Header>
          <Table.Body>
            {#each invites as invite (invite.code)}
              <Table.Row>
                <Table.Cell>{invite.email}</Table.Cell>
                <Table.Cell>
                  <Badge variant={invite.status === "active" ? "secondary" : "outline"}>
                    {invite.status}
                  </Badge>
                </Table.Cell>
                <Table.Cell>{formatDateTime(invite.expiresAt)}</Table.Cell>
                <Table.Cell>
                  <Button
                    size="sm"
                    variant="ghost"
                    onclick={() => navigator.clipboard.writeText(invite.inviteLink)}
                  >
                    <Copy data-icon="inline-start" />{m.ui_copy()}
                  </Button>
                </Table.Cell>
                <Table.Cell class="text-end">
                  <Button
                    size="sm"
                    variant="destructive"
                    disabled={busy}
                    onclick={() => onDeleteInvite(invite.code)}
                  >
                    <Trash2 data-icon="inline-start" />{m.ui_delete()}
                  </Button>
                </Table.Cell>
              </Table.Row>
            {/each}
          </Table.Body>
        </Table.Root>
      </div>
    </Card.Content>
  </Card.Root>
</div>
