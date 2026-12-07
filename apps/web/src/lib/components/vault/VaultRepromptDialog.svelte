<script lang="ts">
  import { Button } from "#lib/components/ui/button/index.js";
  import * as Dialog from "#lib/components/ui/dialog/index.js";
  import * as Field from "#lib/components/ui/field/index.js";
  import { Input } from "#lib/components/ui/input/index.js";
  import * as m from "#lib/paraglide/messages.js";
  import { verifyVaultMasterPassword } from "#lib/stores/vault.svelte.ts";

  let { onResult }: { onResult: (confirmed: boolean) => void } = $props();
  let password = $state("");
  let verifying = $state(false);
  let incorrect = $state(false);

  async function verify(event: SubmitEvent) {
    event.preventDefault();
    if (!password || verifying) return;
    verifying = true;
    incorrect = false;
    const valid = await verifyVaultMasterPassword(password);
    password = "";
    verifying = false;
    if (valid) onResult(true);
    else incorrect = true;
  }
</script>

<Dialog.Root open onOpenChange={(open) => { if (!open && !verifying) onResult(false); }}>
  <Dialog.Content>
    <Dialog.Header>
      <Dialog.Title>{m.ui_reprompt_title()}</Dialog.Title>
      <Dialog.Description>{m.ui_reprompt_description()}</Dialog.Description>
    </Dialog.Header>
    <form class="flex flex-col gap-4" onsubmit={verify}>
      <Field.Field data-invalid={incorrect}>
        <Field.Label for="item-master-password">{m.ui_current_master_password()}</Field.Label>
        <Input id="item-master-password" type="password" autocomplete="current-password"
          bind:value={password} required disabled={verifying}
          aria-invalid={incorrect} aria-describedby={incorrect ? "item-master-password-error" : undefined} />
      </Field.Field>
      {#if incorrect}<p id="item-master-password-error" role="alert" class="text-sm text-destructive">{m.ui_reprompt_incorrect_password()}</p>{/if}
      <Dialog.Footer>
        <Button type="button" variant="outline" disabled={verifying} onclick={() => onResult(false)}>{m.login_cancel()}</Button>
        <Button type="submit" disabled={verifying || !password}>{m.ui_continue()}</Button>
      </Dialog.Footer>
    </form>
  </Dialog.Content>
</Dialog.Root>
