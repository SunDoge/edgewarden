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
  import type { AdminEmailSettings } from "#lib/services/api-admin.ts";

  const emailOverrideKeys: Record<string, string> = {
    from: "EMAIL_FROM",
    provider: "EMAIL_PROVIDER",
    replyTo: "EMAIL_REPLY_TO",
    privacyMode: "EMAIL_PRIVACY_MODE",
    resendApiKey: "RESEND_API_KEY",
  };

  let {
    emailSettings = $bindable<AdminEmailSettings | null>(null),
    resendApiKey = $bindable(""),
    clearResendApiKey = $bindable(false),
    busy,
    onSave,
    onSendTest,
  }: {
    emailSettings: AdminEmailSettings | null;
    resendApiKey: string;
    clearResendApiKey: boolean;
    busy: boolean;
    onSave: () => void;
    onSendTest: (storedOnly?: boolean) => void;
  } = $props();
</script>

<Card.Root>
  <Card.Header>
    <Card.Title class="flex items-center justify-between gap-3">
      {m.ui_transactional_email()}
      {#if emailSettings}
        <Badge variant={emailSettings.activeProvider ? "secondary" : "outline"}>
          {emailSettings.activeProvider ?? m.ui_off()}
        </Badge>
      {/if}
    </Card.Title>
    <Card.Description>{m.ui_email_settings_description()}</Card.Description>
  </Card.Header>
  {#if emailSettings}
    <Card.Content class="flex flex-col gap-5">
      {#if emailSettings.environmentOverrides.length}
        <Alert.Root>
          <ShieldAlert />
          <Alert.Title>{m.ui_environment_overrides_active()}</Alert.Title>
          <Alert.Description class="break-all font-mono">
            {emailSettings.environmentOverrides
              .map((field) => emailOverrideKeys[field] ?? field)
              .join(", ")}
          </Alert.Description>
        </Alert.Root>
      {/if}
      <Field.Group class="grid gap-4 md:grid-cols-2">
        <Field.Field orientation="horizontal" class="md:col-span-2">
          <Field.Content>
            <Field.Label for="email-enabled">{m.ui_enable_email()}</Field.Label>
          </Field.Content>
          <Switch id="email-enabled" bind:checked={emailSettings.enabled} />
        </Field.Field>
        <Field.Field orientation="horizontal" class="md:col-span-2">
          <Field.Content>
            <Field.Label for="email-verify-new-devices">
              {m.ui_new_device_verification()}
            </Field.Label>
            <Field.Description>{m.ui_new_device_verification_description()}</Field.Description>
          </Field.Content>
          <Switch
            id="email-verify-new-devices"
            bind:checked={emailSettings.newDeviceVerification}
          />
        </Field.Field>
        <Field.Field>
          <Field.Label>{m.ui_provider()}</Field.Label>
          <Select.Root
            type="single"
            value={emailSettings.provider}
            onValueChange={(value) =>
              (emailSettings!.provider = value as AdminEmailSettings["provider"])}
          >
            <Select.Trigger class="w-full">{emailSettings.provider}</Select.Trigger>
            <Select.Content>
              <Select.Group>
                <Select.Item value="auto">auto</Select.Item>
                <Select.Item value="cloudflare">Cloudflare</Select.Item>
                <Select.Item value="resend">Resend</Select.Item>
              </Select.Group>
            </Select.Content>
          </Select.Root>
        </Field.Field>
        <Field.Field>
          <Field.Label>{m.ui_privacy_mode()}</Field.Label>
          <Select.Root
            type="single"
            value={emailSettings.privacyMode}
            onValueChange={(value) =>
              (emailSettings!.privacyMode = value as AdminEmailSettings["privacyMode"])}
          >
            <Select.Trigger class="w-full">{emailSettings.privacyMode}</Select.Trigger>
            <Select.Content>
              <Select.Group>
                <Select.Item value="minimal">minimal</Select.Item>
                <Select.Item value="detailed">detailed</Select.Item>
              </Select.Group>
            </Select.Content>
          </Select.Root>
        </Field.Field>
        <Field.Field>
          <Field.Label for="email-from">From</Field.Label>
          <Input
            id="email-from"
            bind:value={emailSettings.from}
            placeholder="Edgewarden <vault@example.com>"
          />
        </Field.Field>
        <Field.Field>
          <Field.Label for="email-reply-to">Reply-To</Field.Label>
          <Input
            id="email-reply-to"
            bind:value={emailSettings.replyTo}
            placeholder="support@example.com"
          />
        </Field.Field>
        <Field.Field class="md:col-span-2">
          <Field.Label for="resend-api-key">Resend API key</Field.Label>
          <Input
            id="resend-api-key"
            type="password"
            bind:value={resendApiKey}
            autocomplete="new-password"
            placeholder={emailSettings.resendApiKeyConfigured
              ? m.ui_resend_key_configured_placeholder()
              : "re_…"}
          />
        </Field.Field>
        <Field.Field orientation="horizontal" class="md:col-span-2">
          <Field.Content>
            <Field.Label for="clear-resend-key">{m.ui_remove_stored_resend_key()}</Field.Label>
          </Field.Content>
          <Switch id="clear-resend-key" bind:checked={clearResendApiKey} />
        </Field.Field>
      </Field.Group>
    </Card.Content>
    <Card.Footer class="flex-wrap gap-2">
      <Button onclick={onSave} disabled={busy}>{m.ui_save_email_settings()}</Button>
      <Button
        variant="outline"
        onclick={() => onSendTest()}
        disabled={busy || !emailSettings.activeProvider}
      >
        {m.ui_send_test_to_my_account()}
      </Button>
      {#if emailSettings.environmentOverrides.length}
        <Button variant="outline" onclick={() => onSendTest(true)} disabled={busy}>
          {m.ui_test_saved_email_settings()}
        </Button>
      {/if}
    </Card.Footer>
  {:else}
    <Card.Content>
      <p class="text-sm text-muted-foreground">{m.ui_loading_email_settings()}</p>
    </Card.Content>
  {/if}
</Card.Root>
