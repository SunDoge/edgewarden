<script lang="ts">
  import { Button } from "#lib/components/ui/button/index.js";
  import * as Field from "#lib/components/ui/field/index.js";
  import PasswordInput from "#lib/components/PasswordInput.svelte";
  import { m } from "#lib/paraglide/messages.js";

  let {
    password = $bindable(""),
    loading,
    onSubmit,
  }: {
    password: string;
    loading: boolean;
    onSubmit: () => void;
  } = $props();
</script>

<form
  class="mt-4 rounded-md border p-3"
  onsubmit={(event) => {
    event.preventDefault();
    onSubmit();
  }}
>
  <Field.Group>
    <Field.Description>
      {m.login_passkey_unlock_description()}
    </Field.Description>
    <Field.Field>
      <Field.Label for="passkey-password">{m.login_master_password()}</Field.Label>
      <PasswordInput
        id="passkey-password"
        bind:value={password}
        autocomplete="current-password"
        disabled={loading}
        required
      />
    </Field.Field>
    <Button class="w-full" type="submit" disabled={loading}>
      {m.login_unlock_vault()}
    </Button>
  </Field.Group>
</form>
