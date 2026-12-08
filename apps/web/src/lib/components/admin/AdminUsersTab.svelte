<script lang="ts">
  import { Search, Trash2, UserRoundCog } from "@lucide/svelte";
  import { Badge } from "#lib/components/ui/badge/index.js";
  import { Button } from "#lib/components/ui/button/index.js";
  import * as Card from "#lib/components/ui/card/index.js";
  import * as InputGroup from "#lib/components/ui/input-group/index.js";
  import * as Table from "#lib/components/ui/table/index.js";
  import * as m from "#lib/paraglide/messages.js";
  import type { AdminUser } from "#lib/services/admin-types.ts";

  let {
    users,
    filteredUsers,
    searchQuery = $bindable(""),
    currentUserId,
    busy,
    onToggleStatus,
    onRequestDelete,
  }: {
    users: AdminUser[];
    filteredUsers: AdminUser[];
    searchQuery: string;
    currentUserId?: string;
    busy: boolean;
    onToggleStatus: (user: AdminUser) => void;
    onRequestDelete: (user: AdminUser) => void;
  } = $props();
</script>

<Card.Root class="min-w-0 overflow-hidden">
  <Card.Header class="flex flex-col gap-3 border-b sm:flex-row sm:items-center sm:justify-between">
    <div>
      <Card.Title>{m.ui_users()}</Card.Title>
      <Card.Description>
        {m.ui_accounts_value({
          value0: searchQuery.trim() ? `${filteredUsers.length} / ${users.length}` : users.length,
        })}
      </Card.Description>
    </div>
    <div class="flex items-center gap-2">
      <InputGroup.Root class="min-w-0 sm:w-72">
        <InputGroup.Addon align="inline-start">
          <Search aria-hidden="true" />
        </InputGroup.Addon>
        <InputGroup.Input
          type="search"
          bind:value={searchQuery}
          placeholder={m.ui_search_by_name_email_role_or_status()}
          aria-label={m.ui_search_users()}
        />
      </InputGroup.Root>
      <UserRoundCog class="hidden size-5 shrink-0 text-muted-foreground sm:block" />
    </div>
  </Card.Header>
  <Card.Content class="p-0">
    <div class="overflow-x-auto">
      <Table.Root>
        <Table.Header>
          <Table.Row>
            <Table.Head>{m.ui_account()}</Table.Head>
            <Table.Head>{m.ui_role()}</Table.Head>
            <Table.Head>{m.ui_status()}</Table.Head>
            <Table.Head>{m.ui_two_step_login()}</Table.Head>
            <Table.Head class="text-end">{m.ui_actions()}</Table.Head>
          </Table.Row>
        </Table.Header>
        <Table.Body>
          {#each filteredUsers as user (user.id)}
            <Table.Row>
              <Table.Cell>
                <p class="font-medium">{user.name || m.ui_untitled()}</p>
                <p class="text-xs text-muted-foreground">{user.email}</p>
              </Table.Cell>
              <Table.Cell>
                <Badge variant="outline">{user.role}</Badge>
              </Table.Cell>
              <Table.Cell>
                <Badge variant={user.status === "active" ? "secondary" : "destructive"}>
                  {user.status}
                </Badge>
              </Table.Cell>
              <Table.Cell>
                {user.twoFactorEnabled ? m.ui_enabled() : m.ui_not_enabled()}
              </Table.Cell>
              <Table.Cell class="text-end">
                <div class="flex justify-end gap-2">
                  <Button
                    size="sm"
                    variant="outline"
                    disabled={busy || user.id === currentUserId}
                    onclick={() => onToggleStatus(user)}
                  >
                    {user.status === "active" ? m.ui_suspend() : m.ui_enable()}
                  </Button>
                  <Button
                    size="sm"
                    variant="destructive"
                    disabled={busy || user.id === currentUserId}
                    onclick={() => onRequestDelete(user)}
                  >
                    <Trash2 data-icon="inline-start" />{m.ui_delete()}
                  </Button>
                </div>
              </Table.Cell>
            </Table.Row>
          {:else}
            <Table.Row>
              <Table.Cell colspan={5} class="h-24 text-center text-muted-foreground">
                {m.ui_no_matching_users()}
              </Table.Cell>
            </Table.Row>
          {/each}
        </Table.Body>
      </Table.Root>
    </div>
  </Card.Content>
</Card.Root>
