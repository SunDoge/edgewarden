<script lang="ts">
  import { onMount } from "svelte";
  import * as Alert from "#lib/components/ui/alert/index.js";
  import { Badge } from "#lib/components/ui/badge/index.js";
  import { Button } from "#lib/components/ui/button/index.js";
  import * as Card from "#lib/components/ui/card/index.js";
  import * as Dialog from "#lib/components/ui/dialog/index.js";
  import * as Field from "#lib/components/ui/field/index.js";
  import { Input } from "#lib/components/ui/input/index.js";
  import * as Select from "#lib/components/ui/select/index.js";
  import EmergencyAccessVault from "./EmergencyAccessVault.svelte";
  import * as m from "#lib/paraglide/messages.js";
  import {
    acceptEmergencyInvitationApi,
    approveEmergencyAccessApi,
    confirmEmergencyContactApi,
    deleteEmergencyAccessApi,
    type EmergencyAccessEntry,
    getUserPublicKeyApi,
    initiateEmergencyAccessApi,
    inviteEmergencyContactApi,
    listGrantedEmergencyAccessApi,
    listTrustedEmergencyContactsApi,
    rejectEmergencyAccessApi,
    resendEmergencyInvitationApi,
    setEmergencyAccessPasswordApi,
    takeoverEmergencyAccessApi,
    updateEmergencyContactApi,
  } from "#lib/services/api-emergency-access.ts";
  import {
    clearEmergencyInvitation,
    pendingEmergencyInvitation,
  } from "#lib/services/organization-invitation.ts";
  import {
    importAccountPublicKey,
    wrapAccountUserKey,
  } from "#lib/services/account-key-rsa.ts";
  import {
    openEmergencyAccessKey,
    prepareEmergencyAccessPassword,
  } from "#lib/services/emergency-access-crypto.ts";
  import { getVaultOwnerKey, vault } from "#lib/stores/vault.svelte.ts";

  let {
    onMessage,
    onError,
  }: { onMessage: (value: string) => void; onError: (value: unknown) => void } = $props();
  let trusted = $state<EmergencyAccessEntry[]>([]);
  let granted = $state<EmergencyAccessEntry[]>([]);
  let email = $state("");
  let type = $state<"0" | "1">("0");
  let waitDays = $state("7");
  let busy = $state("");
  let invitation = $state<ReturnType<typeof pendingEmergencyInvitation>>(null);
  let takeoverPasswords = $state<Record<string, string>>({});
  let edit = $state<{
    id: string;
    email: string;
    type: "0" | "1";
    waitTimeDays: number | undefined;
  } | null>(null);
  let editError = $state("");

  const statusLabel = (status: number) =>
    [
      m.ui_emergency_invited(),
      m.ui_awaiting_confirmation(),
      m.ui_ready(),
      m.ui_access_requested(),
      m.ui_access_approved(),
    ][status] ?? String(status);

  async function load() {
    const [a, b] = await Promise.all([
      listTrustedEmergencyContactsApi(),
      listGrantedEmergencyAccessApi(),
    ]);
    trusted = a.data;
    granted = b.data;
  }
  onMount(() => {
    invitation = pendingEmergencyInvitation();
    void load().catch(onError);
  });

  async function refresh() {
    busy = "refresh";
    try {
      await load();
    } catch (error) {
      onError(error);
    } finally {
      busy = "";
    }
  }

  function dismissInvitation() {
    clearEmergencyInvitation();
    invitation = null;
  }

  async function acceptInvitation() {
    const pending = invitation;
    if (!pending) return;
    await action(
      pending.memberId,
      async () => {
        await acceptEmergencyInvitationApi(pending.memberId, pending.token);
        dismissInvitation();
      },
      m.ui_emergency_invitation_accepted(),
    );
  }

  async function action(
    id: string,
    operation: () => Promise<unknown>,
    message: string,
    handleError = onError,
  ) {
    busy = id;
    try {
      await operation();
      await load();
      onMessage(message);
    } catch (error) {
      handleError(error);
    } finally {
      busy = "";
    }
  }
  async function invite() {
    await action(
      "invite",
      () => inviteEmergencyContactApi(email.trim(), Number(type) as 0 | 1, Number(waitDays)),
      m.ui_emergency_contact_added(),
    );
    email = "";
  }
  async function confirm(entry: EmergencyAccessEntry) {
    const granteeId = entry.granteeId;
    const userKey = getVaultOwnerKey();
    if (!granteeId || !userKey) return;
    await action(
      entry.id,
      async () => {
        const { publicKey } = await getUserPublicKeyApi(granteeId);
        const key = await wrapAccountUserKey(await importAccountPublicKey(publicKey), userKey);
        await confirmEmergencyContactApi(entry.id, key);
      },
      m.ui_emergency_contact_confirmed(),
    );
  }
  async function saveContact(event: SubmitEvent) {
    event.preventDefault();
    if (busy || !edit || edit.waitTimeDays === undefined) return;
    const { id, type, waitTimeDays } = edit;
    editError = "";
    await action(
      id,
      async () => {
        await updateEmergencyContactApi(id, type === "0" ? 0 : 1, waitTimeDays);
        edit = null;
      },
      m.ui_settings_updated(),
      (error) => {
        if (edit) editError = error instanceof Error ? error.message : m.ui_action_failed();
        else onError(error);
      },
    );
  }
  async function takeover(entry: EmergencyAccessEntry) {
    const password = takeoverPasswords[entry.id] ?? "";
    const accountKey = getVaultOwnerKey();
    const privateKey = vault.profile?.privateKey;
    if (password.length < 12 || !privateKey || !accountKey) return;
    busy = entry.id;
    try {
      const response = await takeoverEmergencyAccessApi(entry.id);
      const userKey = await openEmergencyAccessKey(response.keyEncrypted, privateKey, accountKey);
      const passwordData = await prepareEmergencyAccessPassword(password, response, userKey);
      await setEmergencyAccessPasswordApi(entry.id, passwordData);
      takeoverPasswords = { ...takeoverPasswords, [entry.id]: "" };
      onMessage(m.ui_account_takeover_completed());
    } catch (error) {
      onError(error);
    } finally {
      busy = "";
    }
  }
</script>

<Card.Root>
  <Card.Header>
    <Card.Title>{m.ui_emergency_access()}</Card.Title><Card.Description>
      {m.ui_emergency_access_description()}
    </Card.Description>
    <Card.Action>
      <Button size="sm" variant="outline" onclick={refresh} disabled={!!busy}>
        {m.ui_refresh()}
      </Button>
    </Card.Action>
  </Card.Header>
  <Card.Content class="flex flex-col gap-6">
    {#if invitation}
      <div class="flex flex-wrap items-center gap-2 rounded-lg border p-3">
        <p class="min-w-0 flex-1 text-sm">
          {m.ui_emergency_invitation_address({ email: invitation.email })}
        </p>
        <Button
          size="sm"
          onclick={acceptInvitation}
          disabled={!!busy || vault.profile?.email.toLowerCase() !== invitation.email.toLowerCase()}
        >
          {m.ui_org_accept_invitation()}
        </Button>
        <Button size="sm" variant="ghost" onclick={dismissInvitation}>{m.login_cancel()}</Button>
      </div>
    {/if}
    <div class="grid gap-3 sm:grid-cols-[1fr_10rem_8rem_auto]">
      <Input type="email" bind:value={email} placeholder={m.ui_email()} />
      <Select.Root type="single" bind:value={type}>
        <Select.Trigger class="w-full">
          {type === "0" ? m.ui_view_only() : m.ui_account_takeover()}
        </Select.Trigger><Select.Content>
          <Select.Item value="0">{m.ui_view_only()}</Select.Item><Select.Item value="1">
            {m.ui_account_takeover()}
          </Select.Item>
        </Select.Content>
      </Select.Root>
      <Input type="number" min="1" max="90" bind:value={waitDays} aria-label={m.ui_wait_days()} />
      <Button onclick={invite} disabled={!email.trim() || busy === "invite"}>{m.ui_add()}</Button>
    </div>
    <div class="flex flex-col gap-3">
      <h3 class="font-medium">{m.ui_your_emergency_contacts()}</h3>
      {#if !trusted.length}<p class="text-sm text-muted-foreground">
          {m.ui_no_emergency_contacts()}
        </p>{/if}
      {#each trusted as entry (entry.id)}
        <div class="flex flex-wrap items-center gap-2 rounded-lg border p-3">
          <div class="min-w-0 flex-1">
            <p class="truncate font-medium">{entry.name || entry.email}</p>
            <p class="text-sm text-muted-foreground">
              {entry.email} · {entry.type === 0 ? m.ui_view_only() : m.ui_account_takeover()} · {entry.waitTimeDays}
              {m.ui_days()}
            </p>
          </div>
          <Badge variant="secondary">{statusLabel(entry.status)}</Badge>
          {#if entry.status === 0}
            <Button
              size="sm"
              variant="outline"
              disabled={!!busy}
              onclick={() =>
                action(
                  entry.id,
                  () => resendEmergencyInvitationApi(entry.id),
                  m.ui_emergency_invitation_resent(),
                )}
            >
              {m.ui_org_resend_invitation()}
            </Button>
          {/if}
          {#if entry.status === 1}<Button
              size="sm"
              onclick={() => confirm(entry)}
              disabled={busy === entry.id}
            >
              {m.ui_confirm()}
            </Button>{/if}
          {#if entry.status === 3}<Button
              size="sm"
              disabled={!!busy}
              onclick={() =>
                action(entry.id, () => approveEmergencyAccessApi(entry.id), m.ui_access_approved())}
            >
              {m.ui_approve()}
            </Button>{/if}
          {#if entry.status === 3 || entry.status === 4}
            <Button
              size="sm"
              variant="outline"
              disabled={!!busy}
              onclick={() =>
                action(
                  entry.id,
                  () => rejectEmergencyAccessApi(entry.id),
                  entry.status === 4 ? m.ui_emergency_access_revoked() : m.ui_access_rejected(),
                )}
            >
              {entry.status === 4 ? m.ui_revoke_emergency_access() : m.ui_reject()}
            </Button>
          {/if}
          <Button
            size="sm"
            variant="ghost"
            disabled={!!busy}
            onclick={() => {
              editError = "";
              edit = {
                id: entry.id,
                email: entry.email,
                type: entry.type === 0 ? "0" : "1",
                waitTimeDays: entry.waitTimeDays,
              };
            }}
          >
            {m.ui_edit()}
          </Button>
          <Button
            size="sm"
            variant="ghost"
            onclick={() =>
              action(
                entry.id,
                () => deleteEmergencyAccessApi(entry.id),
                m.ui_emergency_contact_removed(),
              )}
          >
            {m.ui_remove()}
          </Button>
        </div>
      {/each}
    </div>
    <div class="flex flex-col gap-3">
      <h3 class="font-medium">{m.ui_accounts_you_can_access()}</h3>
      {#if !granted.length}<p class="text-sm text-muted-foreground">
          {m.ui_no_emergency_access_granted()}
        </p>{/if}
      {#each granted as entry (entry.id)}<div class="rounded-lg border p-3">
          <div class="flex flex-wrap items-center gap-2">
            <div class="min-w-0 flex-1">
              <p class="font-medium">{entry.name || entry.email}</p>
              <p class="text-sm text-muted-foreground">
                {entry.type === 0 ? m.ui_view_only() : m.ui_account_takeover()} · {statusLabel(
                  entry.status,
                )}
              </p>
            </div>
            {#if entry.status === 2}<Button
                size="sm"
                onclick={() =>
                  action(
                    entry.id,
                    () => initiateEmergencyAccessApi(entry.id),
                    m.ui_access_requested(),
                  )}
              >
                {m.ui_request_access()}
              </Button>{/if}
            {#if entry.status === 4 && entry.type === 0}
              <EmergencyAccessVault grantId={entry.id} owner={entry.name || entry.email} />
            {/if}
          </div>
          {#if entry.status === 4 && entry.type === 1}<div class="mt-3 flex gap-2">
              <Input
                type="password"
                value={takeoverPasswords[entry.id] ?? ""}
                oninput={(event) =>
                  (takeoverPasswords = {
                    ...takeoverPasswords,
                    [entry.id]: event.currentTarget.value,
                  })}
                placeholder={m.ui_new_master_password()}
              /><Button
                variant="destructive"
                disabled={(takeoverPasswords[entry.id]?.length ?? 0) < 12 || busy === entry.id}
                onclick={() => takeover(entry)}
              >
                {m.ui_complete_takeover()}
              </Button>
            </div>{/if}
        </div>{/each}
    </div>
  </Card.Content>
</Card.Root>

<Dialog.Root open={edit !== null} onOpenChange={(open) => { if (!open) edit = null; }}>
  {#if edit}
    <Dialog.Content
      showCloseButton={!busy}
      escapeKeydownBehavior={busy ? "ignore" : "close"}
      interactOutsideBehavior={busy ? "ignore" : "close"}
    >
      <Dialog.Header>
        <Dialog.Title>{m.ui_edit_settings()}</Dialog.Title>
        <Dialog.Description>{edit.email}</Dialog.Description>
      </Dialog.Header>
      <form class="flex flex-col gap-4" onsubmit={saveContact}>
        <Field.Group>
          <Field.Field>
            <Field.Label for="emergency-edit-type">{m.ui_emergency_access()}</Field.Label>
            <Select.Root type="single" bind:value={edit.type} disabled={!!busy}>
              <Select.Trigger id="emergency-edit-type" class="w-full">
                {edit.type === "0" ? m.ui_view_only() : m.ui_account_takeover()}
              </Select.Trigger>
              <Select.Content>
                <Select.Group>
                  <Select.Item value="0">{m.ui_view_only()}</Select.Item>
                  <Select.Item value="1">{m.ui_account_takeover()}</Select.Item>
                </Select.Group>
              </Select.Content>
            </Select.Root>
          </Field.Field>
          <Field.Field>
            <Field.Label for="emergency-edit-wait">{m.ui_wait_days()}</Field.Label>
            <Input id="emergency-edit-wait" type="number" min="1" max="90" required bind:value={edit.waitTimeDays} disabled={!!busy} />
          </Field.Field>
        </Field.Group>
        {#if editError}
          <Alert.Root variant="destructive"><Alert.Description>{editError}</Alert.Description></Alert.Root>
        {/if}
        <Dialog.Footer>
          <Button type="button" variant="outline" onclick={() => (edit = null)} disabled={!!busy}>
            {m.login_cancel()}
          </Button>
          <Button type="submit" disabled={!!busy}>{m.ui_save_changes()}</Button>
        </Dialog.Footer>
      </form>
    </Dialog.Content>
  {/if}
</Dialog.Root>
