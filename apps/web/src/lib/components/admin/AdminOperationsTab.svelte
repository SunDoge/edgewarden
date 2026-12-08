<script lang="ts">
  import { ShieldAlert } from "@lucide/svelte";
  import * as Alert from "#lib/components/ui/alert/index.js";
  import { Badge } from "#lib/components/ui/badge/index.js";
  import { Button } from "#lib/components/ui/button/index.js";
  import * as Card from "#lib/components/ui/card/index.js";
  import * as Field from "#lib/components/ui/field/index.js";
  import { Input } from "#lib/components/ui/input/index.js";
  import * as Select from "#lib/components/ui/select/index.js";
  import { Switch } from "#lib/components/ui/switch/index.js";
  import * as m from "#lib/paraglide/messages.js";
  import type { AdminPushRelayStatus } from "#lib/services/api-admin.ts";

  const pushOverrideKeys: Record<string, string> = {
    region: "PUSH_REGION",
    installationId: "PUSH_INSTALLATION_ID",
    installationKey: "PUSH_INSTALLATION_KEY",
  };

  let {
    pushRelay = $bindable<AdminPushRelayStatus | null>(null),
    v2Upgrade = $bindable<{ enabled: boolean } | null>(null),
    pushInstallationId = $bindable(""),
    pushInstallationKey = $bindable(""),
    clearPushInstallationId = $bindable(false),
    clearPushInstallationKey = $bindable(false),
    busy,
    onSavePushRelay,
    onTestPushRelay,
    onSaveV2AutoUpgrade,
  }: {
    pushRelay: AdminPushRelayStatus | null;
    v2Upgrade: { enabled: boolean } | null;
    pushInstallationId: string;
    pushInstallationKey: string;
    clearPushInstallationId: boolean;
    clearPushInstallationKey: boolean;
    busy: boolean;
    onSavePushRelay: () => void;
    onTestPushRelay: (storedOnly?: boolean) => void;
    onSaveV2AutoUpgrade: () => void;
  } = $props();
</script>

<div class="flex flex-col gap-6">
  <Card.Root>
    <Card.Header>
      <Card.Title class="flex items-center justify-between gap-3">
        {m.ui_mobile_push_relay()}
        <Badge variant={pushRelay?.enabled ? "secondary" : "outline"}>
          {pushRelay?.enabled ? m.ui_on() : m.ui_off()}
        </Badge>
      </Card.Title>
      <Card.Description>
        {m.ui_background_sync_and_device_login_approval_notifications_for_bitwarden_android_an()}
      </Card.Description>
    </Card.Header>
    {#if pushRelay}
      <Card.Content class="flex flex-col gap-5">
        {#if pushRelay.environmentOverrides.length}
          <Alert.Root>
            <ShieldAlert />
            <Alert.Title>{m.ui_environment_overrides_active()}</Alert.Title>
            <Alert.Description class="break-all font-mono">
              {pushRelay.environmentOverrides
                .map((field) => pushOverrideKeys[field] ?? field)
                .join(", ")}
            </Alert.Description>
          </Alert.Root>
        {/if}
        <Field.Group class="grid gap-4 md:grid-cols-2">
          <Field.Field>
            <Field.Label>{m.ui_region()}</Field.Label>
            <Select.Root
              type="single"
              value={pushRelay.region}
              onValueChange={(value) =>
                (pushRelay!.region = value as AdminPushRelayStatus["region"])}
            >
              <Select.Trigger class="w-full">{pushRelay.region}</Select.Trigger>
              <Select.Content>
                <Select.Group>
                  <Select.Item value="US">US</Select.Item>
                  <Select.Item value="EU">EU</Select.Item>
                </Select.Group>
              </Select.Content>
            </Select.Root>
          </Field.Field>
          <Field.Field>
            <Field.Label for="push-installation-id">Installation ID</Field.Label>
            <Input
              id="push-installation-id"
              bind:value={pushInstallationId}
              autocomplete="off"
              placeholder={pushRelay.installationIdConfigured
                ? m.ui_push_credential_configured_placeholder()
                : "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"}
            />
          </Field.Field>
          <Field.Field class="md:col-span-2">
            <Field.Label for="push-installation-key">Installation Key</Field.Label>
            <Input
              id="push-installation-key"
              type="password"
              bind:value={pushInstallationKey}
              autocomplete="new-password"
              placeholder={pushRelay.installationKeyConfigured
                ? m.ui_push_credential_configured_placeholder()
                : m.ui_enter_push_installation_key()}
            />
          </Field.Field>
          <Field.Field orientation="horizontal">
            <Field.Content>
              <Field.Label for="clear-push-installation-id">
                {m.ui_remove_stored_installation_id()}
              </Field.Label>
            </Field.Content>
            <Switch id="clear-push-installation-id" bind:checked={clearPushInstallationId} />
          </Field.Field>
          <Field.Field orientation="horizontal">
            <Field.Content>
              <Field.Label for="clear-push-installation-key">
                {m.ui_remove_stored_installation_key()}
              </Field.Label>
            </Field.Content>
            <Switch id="clear-push-installation-key" bind:checked={clearPushInstallationKey} />
          </Field.Field>
        </Field.Group>
        {#if pushRelay.reason === "invalid_region"}
          <p class="text-sm text-destructive">{m.ui_push_region_must_be_us_or_eu()}</p>
        {:else if !pushRelay.enabled}
          <p class="text-sm text-muted-foreground">
            {m.ui_enabled_automatically_when_both_push_installation_id_and_push_installation_key_a()}
          </p>
        {/if}
      </Card.Content>
      <Card.Footer class="flex-wrap gap-2">
        <Button onclick={onSavePushRelay} disabled={busy}>
          {m.ui_save_push_relay_settings()}
        </Button>
        <Button
          variant="outline"
          onclick={() => onTestPushRelay()}
          disabled={busy || !pushRelay.enabled}
        >
          {m.ui_test_push_relay_connection()}
        </Button>
        {#if pushRelay.environmentOverrides.length}
          <Button variant="outline" onclick={() => onTestPushRelay(true)} disabled={busy}>
            {m.ui_test_saved_push_relay_settings()}
          </Button>
        {/if}
      </Card.Footer>
    {:else}
      <Card.Content>
        <p class="text-sm text-muted-foreground">{m.ui_loading_push_relay_status()}</p>
      </Card.Content>
    {/if}
  </Card.Root>

  <Card.Root>
    <Card.Header>
      <Card.Title>{m.ui_v2_auto_upgrade()}</Card.Title>
      <Card.Description>{m.ui_v2_auto_upgrade_description()}</Card.Description>
    </Card.Header>
    {#if v2Upgrade}
      <Card.Content>
        <Field.Field orientation="horizontal">
          <Field.Content>
            <Field.Label for="v2-auto-upgrade">{m.ui_v2_auto_upgrade_enabled()}</Field.Label>
          </Field.Content>
          <Switch id="v2-auto-upgrade" bind:checked={v2Upgrade.enabled} disabled={busy} />
        </Field.Field>
      </Card.Content>
      <Card.Footer>
        <Button onclick={onSaveV2AutoUpgrade} disabled={busy}>{m.ui_save()}</Button>
      </Card.Footer>
    {/if}
  </Card.Root>
</div>
