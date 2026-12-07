<script lang="ts">
  import * as m from "#lib/paraglide/messages.js";

  import { onMount } from "svelte";
  import { canManageOrganizationMembers } from "@edgewarden/shared";
  import { Building2, Pencil, Plus } from "@lucide/svelte";
  import OrganizationCollectionsCard from "#lib/components/organizations/OrganizationCollectionsCard.svelte";
  import OrganizationDialogs from "#lib/components/organizations/OrganizationDialogs.svelte";
  import PendingOrganizationInvitation from "#lib/components/organizations/PendingOrganizationInvitation.svelte";
  import OrganizationMembersCard from "#lib/components/organizations/OrganizationMembersCard.svelte";
  import * as Alert from "#lib/components/ui/alert/index.js";
  import * as AlertDialog from "#lib/components/ui/alert-dialog/index.js";
  import { Button } from "#lib/components/ui/button/index.js";
  import * as Card from "#lib/components/ui/card/index.js";
  import { Input } from "#lib/components/ui/input/index.js";
  import { Spinner } from "#lib/components/ui/spinner/index.js";
  import VaultPageShell from "#lib/components/vault/VaultPageShell.svelte";
  import { createOrganizationManager } from "#lib/services/organization-manager.svelte.ts";

  const manager = createOrganizationManager();
  const organizationState = manager.state;
  let leaveButton = $state<HTMLElement | null>(null);
  let createButton = $state<HTMLElement | null>(null);

  onMount(manager.load);
</script>

<svelte:head><title>{m.ui_organizations_edgewarden()}</title></svelte:head>

<VaultPageShell
  title={m.nav_organizations()}
  description={m.ui_organization_keys_are_decrypted_only_on_members_devices_the_server_cannot_read_s()}
>
  {#snippet actions()}
    <Button bind:ref={createButton} onclick={() => (organizationState.createOpen = true)}
      ><Plus data-icon="inline-start" />{m.ui_create_organization()}</Button
    >
  {/snippet}
  <PendingOrganizationInvitation />
  {#if organizationState.message}
    <Alert.Root><Alert.Description>{organizationState.message}</Alert.Description></Alert.Root>
  {/if}
  {#if organizationState.error && !organizationState.leaveTarget}
    <Alert.Root variant="destructive">
      <Alert.Title>{m.ui_action_failed()}</Alert.Title>
      <Alert.Description>{organizationState.error}</Alert.Description>
    </Alert.Root>
  {/if}
  {#if organizationState.loading}
    <div class="flex items-center justify-center gap-2 py-12 text-muted-foreground">
      <Spinner />{m.ui_loading()}
    </div>
  {:else}
    <div class="grid gap-6 md:grid-cols-[16rem_1fr]">
      <Card.Root>
        <Card.Header><Card.Title>{m.ui_organization()}</Card.Title></Card.Header>
        <Card.Content class="flex flex-col gap-2">
          {#each organizationState.organizations as organization (organization.id)}
            <Button
              class="w-full justify-start"
              variant={organizationState.selected?.id === organization.id ? "secondary" : "ghost"}
              onclick={() => manager.select(organization)}><Building2 />{organization.name}</Button
            >
          {:else}
            <p class="text-sm text-muted-foreground">
              {m.ui_you_have_not_created_or_joined_an_organization()}
            </p>
          {/each}
        </Card.Content>
      </Card.Root>
      {#if organizationState.selected}
        <div class="flex min-w-0 flex-col gap-6">
          <Card.Root>
            <Card.Header>
              <div class="flex items-center justify-between gap-2">
                <div class="min-w-0">
                  <Card.Title class="truncate">{organizationState.selected.name}</Card.Title>
                  <Card.Description
                    >{m.ui_role_value({ value0: organizationState.selected.role })}</Card.Description
                  >
                </div>
                <div class="flex shrink-0 items-center gap-1">
                  {#if organizationState.selected.role === "owner"}
                    <Button
                      variant="ghost"
                      size="icon-sm"
                      onclick={manager.openRenameOrganization}
                      aria-label={m.ui_rename_organization()}><Pencil data-icon /></Button
                    >
                  {/if}
                  <Button
                    bind:ref={leaveButton}
                    variant="outline"
                    size="sm"
                    aria-haspopup="dialog"
                    onclick={manager.openLeaveOrganization}
                    disabled={!!organizationState.busy}
                  >{m.ui_leave_organization()}</Button>
                </div>
              </div>
            </Card.Header>
          </Card.Root>
          <OrganizationCollectionsCard
            organization={organizationState.selected}
            collections={manager.collectionsFor(organizationState.selected.id)}
            bind:name={organizationState.collectionName}
            busy={organizationState.busy === "collection"}
            onadd={manager.addCollection}
            onrename={manager.openRenameCollection}
            onremove={(collection) =>
              (organizationState.removeTarget = {
                kind: "collection",
                id: collection.id,
                name: collection.name,
              })}
          />
          {#if canManageOrganizationMembers(organizationState.selected.role)}
            <OrganizationMembersCard
              organization={organizationState.selected}
              members={organizationState.members}
              collections={manager.collectionsFor(organizationState.selected.id)}
              bind:email={organizationState.inviteEmail}
              bind:role={organizationState.inviteRole}
              bind:accessAll={organizationState.inviteAccessAll}
              bind:collectionIds={organizationState.inviteCollectionIds}
              busy={organizationState.busy === "invite"}
              oninvite={() => manager.inviteMember("email")}
              onadd={() => manager.inviteMember("direct")}
              onresend={(member) => manager.updateInvitation(member, "resend")}
              onconfirm={(member) => manager.updateInvitation(member, "confirm")}
              onedit={manager.editMember}
              onremove={(member) =>
                (organizationState.removeTarget = {
                  kind: "member",
                  id: member.id,
                  name: member.email,
                })}
            />
          {/if}
          {#if organizationState.selected.role === "owner"}
            <Card.Root class="border-destructive/30">
              <Card.Header>
                <Card.Title>{m.ui_delete_organization()}</Card.Title>
                <Card.Description
                  >{m.ui_this_permanently_deletes_the_organization_s_collections_shared_items_and_members()}</Card.Description
                >
              </Card.Header>
              <Card.Content class="flex flex-col gap-2 sm:flex-row">
                <Input
                  type="password"
                  bind:value={organizationState.deletePassword}
                  autocomplete="current-password"
                  placeholder={m.ui_enter_your_master_password_to_confirm()}
                />
                <Button
                  variant="destructive"
                  onclick={manager.removeOrganization}
                  disabled={!organizationState.deletePassword || organizationState.busy === "delete-org"}
                  >{m.ui_delete_permanently()}</Button
                >
              </Card.Content>
            </Card.Root>
          {/if}
        </div>
      {/if}
    </div>
  {/if}
</VaultPageShell>

<AlertDialog.Root
  open={organizationState.leaveTarget !== null}
  onOpenChange={(open) => {
    if (!open) manager.closeLeaveOrganization();
  }}
>
  <AlertDialog.Content
    onCloseAutoFocus={(event) => {
      event.preventDefault();
      (!organizationState.busy && leaveButton?.isConnected ? leaveButton : createButton)?.focus();
    }}
  >
    <AlertDialog.Header>
      <AlertDialog.Title>
        {m.ui_leave_organization_title({ name: organizationState.leaveTarget?.name ?? "" })}
      </AlertDialog.Title>
      <AlertDialog.Description>{m.ui_leave_organization_description()}</AlertDialog.Description>
    </AlertDialog.Header>
    {#if organizationState.error}
      <Alert.Root variant="destructive">
        <Alert.Description>{organizationState.error}</Alert.Description>
      </Alert.Root>
    {/if}
    <AlertDialog.Footer>
      <AlertDialog.Cancel disabled={organizationState.busy === "leave-org"}>{m.login_cancel()}</AlertDialog.Cancel>
      <Button
        variant="destructive"
        onclick={manager.leaveOrganization}
        disabled={organizationState.busy === "leave-org"}
      >
        {#if organizationState.busy === "leave-org"}<Spinner data-icon="inline-start" />{/if}
        {m.ui_leave_organization()}
      </Button>
    </AlertDialog.Footer>
  </AlertDialog.Content>
</AlertDialog.Root>

<OrganizationDialogs
  bind:createOpen={organizationState.createOpen}
  bind:organizationName={organizationState.organizationName}
  bind:initialCollectionName={organizationState.initialCollectionName}
  busy={organizationState.busy}
  bind:editingMember={organizationState.editingMember}
  actorRole={organizationState.selected?.role ?? null}
  bind:memberRole={organizationState.memberRole}
  bind:memberAccessAll={organizationState.memberAccessAll}
  bind:memberCollectionAccess={organizationState.memberCollectionAccess}
  collections={organizationState.selected ? manager.collectionsFor(organizationState.selected.id) : []}
  bind:renameTarget={organizationState.renameTarget}
  bind:renameName={organizationState.renameName}
  bind:removeTarget={organizationState.removeTarget}
  oncreate={manager.create}
  onSaveMember={manager.saveMember}
  onSaveRename={manager.saveRename}
  onConfirmRemove={manager.confirmRemove}
/>
