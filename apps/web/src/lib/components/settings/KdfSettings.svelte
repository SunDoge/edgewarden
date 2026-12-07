<script lang="ts">
  import * as m from "#lib/paraglide/messages.js";
  import { Button } from "#lib/components/ui/button/index.js";
  import * as Card from "#lib/components/ui/card/index.js";
  import * as Dialog from "#lib/components/ui/dialog/index.js";
  import * as Field from "#lib/components/ui/field/index.js";
  import { Input } from "#lib/components/ui/input/index.js";
  import * as Select from "#lib/components/ui/select/index.js";
  import type { AccountProfile } from "#lib/services/account-types.ts";
  import { changeKdfApi, type AccountKdfSettings } from "#lib/services/api-account.ts";

  let {
    profile,
    onSessionRevoked,
  }: {
    profile: AccountProfile;
    onSessionRevoked: (reason: string) => void | Promise<void>;
  } = $props();

  let open = $state(false);
  let saving = $state(false);
  let error = $state("");
  let password = $state("");
  let algorithm = $state("0");
  let iterations = $state<number | undefined>(600_000);
  let memory = $state<number | undefined>(32);
  let parallelism = $state<number | undefined>(4);
  const names = { "0": "PBKDF2-SHA256", "1": "Argon2id" };

  function chooseAlgorithm(value: string) {
    algorithm = value;
    iterations =
      value === String(profile.kdf) ? profile.kdfIterations : value === "1" ? 6 : 600_000;
    memory = profile.kdfMemory ?? 32;
    parallelism = profile.kdfParallelism ?? 4;
  }

  function edit() {
    chooseAlgorithm(String(profile.kdf));
    error = "";
    open = true;
  }

  async function save(event: SubmitEvent) {
    event.preventDefault();
    if (!password || saving || iterations === undefined) return;
    let kdf: AccountKdfSettings;
    if (algorithm === "1") {
      if (memory === undefined || parallelism === undefined) return;
      kdf = { kdfType: 1, iterations, memory, parallelism };
    } else {
      kdf = { kdfType: 0, iterations };
    }
    saving = true;
    error = "";
    try {
      await changeKdfApi(profile, password, kdf);
      open = false;
      password = "";
      await onSessionRevoked("kdf-changed");
    } catch {
      error = m.ui_kdf_update_failed();
    } finally {
      saving = false;
    }
  }
</script>

<Card.Root>
  <Card.Header>
    <Card.Title>{m.ui_key_derivation()}</Card.Title>
    <Card.Description>
      {profile.kdf === 1 ? names["1"] : names["0"]} ·
      {m.ui_kdf_iterations_summary({ count: profile.kdfIterations })}
    </Card.Description>
  </Card.Header>
  <Card.Content>
    <Button variant="outline" onclick={edit}>{m.ui_change_key_derivation()}</Button>
  </Card.Content>
</Card.Root>

<Dialog.Root
  bind:open
  onOpenChange={(value) => {
    if (!value) password = "";
  }}
>
  <Dialog.Content>
    <Dialog.Header>
      <Dialog.Title>{m.ui_change_key_derivation()}</Dialog.Title>
      <Dialog.Description>{m.ui_kdf_session_description()}</Dialog.Description>
    </Dialog.Header>
    <form class="flex flex-col gap-4" onsubmit={save}>
      <Field.Group>
        <Field.Field>
          <Field.Label for="kdf-algorithm">{m.ui_kdf_algorithm()}</Field.Label>
          <Select.Root
            type="single"
            value={algorithm}
            onValueChange={chooseAlgorithm}
            disabled={saving}
          >
            <Select.Trigger id="kdf-algorithm">
              {algorithm === "1" ? names["1"] : names["0"]}
            </Select.Trigger>
            <Select.Content>
              <Select.Group>
                <Select.Item value="0" label={names["0"]} />
                <Select.Item value="1" label={names["1"]} />
              </Select.Group>
            </Select.Content>
          </Select.Root>
        </Field.Field>
        <Field.Field>
          <Field.Label for="kdf-iterations">{m.ui_kdf_iterations()}</Field.Label>
          <Input
            id="kdf-iterations"
            type="number"
            bind:value={iterations}
            min={algorithm === "1" ? 2 : 600_000}
            max={algorithm === "1" ? 10 : 2_000_000}
            required
            disabled={saving}
          />
        </Field.Field>
        {#if algorithm === "1"}
          <Field.Field>
            <Field.Label for="kdf-memory">{m.ui_kdf_memory()}</Field.Label>
            <Input
              id="kdf-memory"
              type="number"
              bind:value={memory}
              min={15}
              max={1024}
              required
              disabled={saving}
            />
          </Field.Field>
          <Field.Field>
            <Field.Label for="kdf-parallelism">{m.ui_kdf_parallelism()}</Field.Label>
            <Input
              id="kdf-parallelism"
              type="number"
              bind:value={parallelism}
              min={1}
              max={16}
              required
              disabled={saving}
            />
          </Field.Field>
        {/if}
        <Field.Field data-invalid={!!error}>
          <Field.Label for="kdf-password">{m.login_master_password()}</Field.Label>
          <Input
            id="kdf-password"
            type="password"
            bind:value={password}
            autocomplete="current-password"
            required
            disabled={saving}
            aria-invalid={!!error}
            aria-describedby={error ? "kdf-error" : undefined}
          />
        </Field.Field>
      </Field.Group>
      {#if error}
        <p id="kdf-error" role="alert" class="text-sm text-destructive">{error}</p>
      {/if}
      <Dialog.Footer>
        <Button variant="outline" type="button" onclick={() => (open = false)} disabled={saving}>
          {m.login_cancel()}
        </Button>
        <Button type="submit" disabled={saving || !password}>
          {saving ? m.ui_saving() : m.ui_change_key_derivation()}
        </Button>
      </Dialog.Footer>
    </form>
  </Dialog.Content>
</Dialog.Root>
