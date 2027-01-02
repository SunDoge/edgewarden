<script lang="ts">
  import * as m from "#lib/paraglide/messages.js";

  import { formatDateTime } from "#lib/i18n/format.ts";
  import { loginPasskeys } from "#lib/services/vault-passkeys.ts";
  import { Badge } from "#lib/components/ui/badge/index.js";
  import { Button } from "#lib/components/ui/button/index.js";
  import * as Field from "#lib/components/ui/field/index.js";
  import { Check, Copy, ExternalLink, Eye, EyeOff, Fingerprint } from "@lucide/svelte";
  import type { VaultLoginData, VaultTotp } from "#lib/services/vault-types.ts";

  let {
    login,
    hidePasswords = false,
    totp,
  }: {
    login: VaultLoginData | null;
    hidePasswords?: boolean;
    totp: VaultTotp | null;
  } = $props();

  let copiedField = $state<string | null>(null);
  let showPassword = $state(false);
  let passkeys = $derived(loginPasskeys(login));
  let uris = $derived(
    Array.isArray(login?.uris) ? login.uris : login?.uri ? [{ uri: login.uri }] : [],
  );

  function copy(text: string, field: string) {
    void navigator.clipboard.writeText(text);
    copiedField = field;
    setTimeout(() => {
      if (copiedField === field) copiedField = null;
    }, 2000);
  }
</script>

<Field.Group>
  {#if login?.username}
    <Field.Field>
      <Field.Label>{m.ui_username()}</Field.Label>
      <div class="flex items-center justify-between rounded-lg border bg-background p-2">
        <span class="truncate pr-2 text-sm font-medium select-all">{login.username}</span>
        <Button
          variant="ghost"
          size="icon-sm"
          onclick={() => copy(login.username ?? "", "username")}
          aria-label={m.ui_copy_username()}
        >
          {#if copiedField === "username"}<Check class="text-primary" />{:else}<Copy />{/if}
        </Button>
      </div>
    </Field.Field>
  {/if}

  {#if login?.password}
    <Field.Field>
      <Field.Label>{m.ui_password()}</Field.Label>
      <div class="flex items-center justify-between rounded-lg border bg-background p-2">
        <span class="truncate pr-2 font-mono text-sm select-all">
          {showPassword && !hidePasswords ? login.password : "••••••••••••"}
        </span>
        {#if !hidePasswords}<div class="flex shrink-0 items-center gap-1">
            <Button
              variant="ghost"
              size="icon-sm"
              onclick={() => (showPassword = !showPassword)}
              aria-label={showPassword ? m.login_hide_password() : m.login_show_password()}
            >
              {#if showPassword}<EyeOff />{:else}<Eye />{/if}
            </Button>
            <Button
              variant="ghost"
              size="icon-sm"
              onclick={() => copy(login.password ?? "", "password")}
              aria-label={m.ui_copy_password()}
            >
              {#if copiedField === "password"}<Check class="text-primary" />{:else}<Copy />{/if}
            </Button>
          </div>{/if}
      </div>
    </Field.Field>
  {/if}

  {#if passkeys.length}
    <Field.Field>
      <Field.Label>{m.ui_passkeys()}</Field.Label>
      {#each passkeys as passkey}
        <div class="flex items-center gap-3 rounded-lg border bg-background p-3">
          <Fingerprint class="size-5 shrink-0 text-primary" />
          <div class="min-w-0 flex-1">
            <p class="text-sm font-medium wrap-anywhere">{passkey.domain || m.vault_passkey()}</p>
            {#if passkey.created}
              <p class="text-xs text-muted-foreground">
                {m.ui_created()}
                <time datetime={passkey.created}>{formatDateTime(passkey.created)}</time>
              </p>
            {/if}
          </div>
          <Badge variant="secondary">
            <Check data-icon="inline-start" />{m.vault_passkey_saved()}
          </Badge>
        </div>
      {/each}
    </Field.Field>
  {:else if login}
    <p class="flex items-center gap-2 text-sm text-muted-foreground">
      <Fingerprint class="size-4" />{m.vault_passkey_absent()}
    </p>
  {/if}

  {#if login?.totp && !hidePasswords}
    <Field.Field>
      <Field.Label>{m.ui_verification_code_totp()}</Field.Label>
      <div class="flex items-center justify-between rounded-lg border bg-background p-2">
        {#if totp}<div class="flex items-center gap-2">
            <span class="font-mono text-sm font-bold tracking-wider text-primary select-all">
              {totp.code.slice(0, 3)}
              {totp.code.slice(3)}
            </span><span class="text-xs text-muted-foreground">({totp.remain}s)</span>
          </div>
          <Button
            variant="ghost"
            size="icon-sm"
            class="shrink-0"
            onclick={() => copy(totp?.code || "", "totp")}
            aria-label={m.ui_copy_verification_code()}
          >
            {#if copiedField === "totp"}<Check class="text-primary" />{:else}<Copy />{/if}
          </Button>{:else}<span class="text-xs text-muted-foreground">
            {m.ui_calculating()}
          </span>{/if}
      </div>
    </Field.Field>
  {/if}

  {#if uris.length > 0}
    <Field.Field>
      <Field.Label>{uris.length > 1 ? m.ui_website_urls() : m.ui_website_url()}</Field.Label>
      <div class="flex flex-col gap-2">
        {#each uris as uriItem, index}
          {#if uriItem.uri}<div
              class="flex items-center justify-between rounded-lg border bg-background p-2"
            >
              <a
                href={uriItem.uri}
                target="_blank"
                rel="noopener noreferrer"
                class="flex truncate pr-2 text-sm font-medium text-primary hover:underline"
              >
                {uriItem.uri}<ExternalLink class="size-3 shrink-0" />
              </a><Button
                variant="ghost"
                size="icon-sm"
                class="shrink-0"
                onclick={() => copy(uriItem.uri ?? "", `uri-${index}`)}
                aria-label={m.ui_copy_website_url()}
              >
                {#if copiedField === `uri-${index}`}<Check class="text-primary" />{:else}<Copy
                  />{/if}
              </Button>
            </div>{/if}
        {/each}
      </div>
    </Field.Field>
  {/if}
</Field.Group>
