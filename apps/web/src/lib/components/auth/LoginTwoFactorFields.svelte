<script lang="ts">
  import { Fingerprint } from "@lucide/svelte";
  import { match } from "ts-pattern";
  import { Button } from "#lib/components/ui/button/index.js";
  import { Checkbox } from "#lib/components/ui/checkbox/index.js";
  import * as Field from "#lib/components/ui/field/index.js";
  import { Input } from "#lib/components/ui/input/index.js";
  import * as ToggleGroup from "#lib/components/ui/toggle-group/index.js";
  import { m } from "#lib/paraglide/messages.js";

  export type TwoFactorProviderCode = "0" | "1" | "3" | "8";

  let {
    provider = $bindable<TwoFactorProviderCode>("0"),
    token = $bindable(""),
    rememberDevice = $bindable(false),
    availableProviders,
    approvedDeviceLogin,
    hasPasskeyChallenge,
    loading,
    passkeyDisabled,
    onProviderChange,
    onCompletePasskey,
    onCancelDeviceLogin,
  }: {
    provider: TwoFactorProviderCode;
    token: string;
    rememberDevice: boolean;
    availableProviders: string[];
    approvedDeviceLogin: boolean;
    hasPasskeyChallenge: boolean;
    loading: boolean;
    passkeyDisabled: boolean;
    onProviderChange: (next: TwoFactorProviderCode) => void;
    onCompletePasskey: () => void;
    onCancelDeviceLogin: () => void;
  } = $props();
</script>

{#if approvedDeviceLogin}
  <Field.Description>
    {m.login_approved_description()}
  </Field.Description>
{/if}

<Field.Field>
  <Field.Label for="two-factor-token">
    {match(provider)
      .with("0", () => m.login_code())
      .with("1", () => m.login_email_code())
      .with("3", () => "YubiKey OTP")
      .otherwise(() => m.login_recovery_code())}
  </Field.Label>
  <ToggleGroup.Root
    type="single"
    size="sm"
    variant="outline"
    value={provider}
    onValueChange={(value) => {
      if (value) onProviderChange(value as TwoFactorProviderCode);
    }}
  >
    {#if availableProviders.includes("0")}
      <ToggleGroup.Item value="0">{m.login_authenticator()}</ToggleGroup.Item>
    {/if}
    {#if availableProviders.includes("1")}
      <ToggleGroup.Item value="1">{m.ui_email()}</ToggleGroup.Item>
    {/if}
    {#if availableProviders.includes("3")}
      <ToggleGroup.Item value="3">YubiKey</ToggleGroup.Item>
    {/if}
    <ToggleGroup.Item value="8">{m.login_recovery_code()}</ToggleGroup.Item>
  </ToggleGroup.Root>
  <Input
    id="two-factor-token"
    bind:value={token}
    inputmode={provider === "0" || provider === "1" ? "numeric" : "text"}
    autocomplete="one-time-code"
    maxlength={64}
    required
  />
</Field.Field>

<Field.Field orientation="horizontal">
  <Checkbox id="remember-two-factor-device" bind:checked={rememberDevice} disabled={loading} />
  <Field.Label for="remember-two-factor-device">
    {m.login_remember_two_factor_device()}
  </Field.Label>
</Field.Field>

{#if hasPasskeyChallenge}
  <Button
    type="button"
    variant="outline"
    class="w-full"
    onclick={onCompletePasskey}
    disabled={passkeyDisabled}
  >
    <Fingerprint data-icon="inline-start" />{m.login_security_key()}
  </Button>
{/if}

{#if approvedDeviceLogin}
  <Button
    type="button"
    variant="ghost"
    class="w-full"
    onclick={onCancelDeviceLogin}
    disabled={loading}
  >
    {m.login_cancel_device()}
  </Button>
{/if}
