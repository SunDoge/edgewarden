<script lang="ts">
  import ChevronRight from "@lucide/svelte/icons/chevron-right";
  import * as m from "#lib/paraglide/messages.js";
  import { Button } from "#lib/components/ui/button/index.js";
  import * as Card from "#lib/components/ui/card/index.js";

  let { showAdminLink = false }: { showAdminLink?: boolean } = $props();

  const keyDescriptions: Partial<Record<string, () => string>> = {
    JWT_SECRET: m.ui_worker_jwt_secret_description,
    DATA_ENCRYPTION_SECRET: m.ui_worker_data_encryption_secret_description,
    BOOTSTRAP_SECRET: m.ui_worker_bootstrap_secret_description,
    CORS_ALLOWED_ORIGINS: m.ui_worker_cors_allowed_origins_description,
    WEBAUTHN_RP_ID: m.ui_worker_webauthn_rp_id_description,
    WEBAUTHN_RP_NAME: m.ui_worker_webauthn_rp_name_description,
    WEBAUTHN_ALLOWED_ORIGINS: m.ui_worker_webauthn_allowed_origins_description,
  };

  const workerSecrets = new Set([
    "JWT_SECRET",
    "DATA_ENCRYPTION_SECRET",
    "BOOTSTRAP_SECRET",
    "TURNSTILE_SECRET_KEY",
    "ADMIN_PASSWORD",
    "RESEND_API_KEY",
    "PUSH_INSTALLATION_ID",
    "PUSH_INSTALLATION_KEY",
    "YUBICO_CLIENT_ID",
    "YUBICO_SECRET_KEY",
  ]);

  type KeySection = {
    title: () => string;
    description?: () => string;
    showWorkerType?: boolean;
    keys: string[];
  };

  const workerSections: KeySection[] = [
    {
      title: m.ui_worker_required_secrets,
      showWorkerType: true,
      keys: ["JWT_SECRET", "DATA_ENCRYPTION_SECRET", "BOOTSTRAP_SECRET"],
    },
    {
      title: m.ui_worker_turnstile,
      description: m.ui_worker_turnstile_description,
      showWorkerType: true,
      keys: ["TURNSTILE_SITE_KEY", "TURNSTILE_SECRET_KEY"],
    },
    {
      title: m.ui_worker_optional_variables,
      showWorkerType: true,
      keys: [
        "CORS_ALLOWED_ORIGINS",
        "WEBAUTHN_RP_ID",
        "WEBAUTHN_RP_NAME",
        "WEBAUTHN_ALLOWED_ORIGINS",
      ],
    },
  ];

  const advancedSections: KeySection[] = [
    {
      title: m.ui_worker_wrangler_variables,
      keys: ["ATTACHMENT_STORAGE", "SIGNUPS_ALLOWED", "INVITATIONS_ALLOWED"],
      description: m.ui_worker_wrangler_variables_description,
    },
    {
      title: m.ui_worker_bindings,
      keys: [
        "DB",
        "ASSETS",
        "ATTACHMENTS_R2",
        "ATTACHMENTS_KV",
        "EMAIL",
        "REALTIME",
        "RL_IP",
        "RL_ACCOUNT",
      ],
      description: m.ui_worker_bindings_description,
    },
    {
      title: m.ui_worker_build_variables,
      keys: ["EDGEWARDEN_HEALTH_URL"],
      description: m.ui_worker_build_variables_description,
    },
    {
      title: m.ui_worker_legacy_overrides,
      description: m.ui_worker_legacy_overrides_description,
      showWorkerType: true,
      keys: [
        "ADMIN_PASSWORD",
        "EMAIL_FROM",
        "EMAIL_PROVIDER",
        "EMAIL_REPLY_TO",
        "EMAIL_PRIVACY_MODE",
        "RESEND_API_KEY",
        "PUSH_REGION",
        "PUSH_INSTALLATION_ID",
        "PUSH_INSTALLATION_KEY",
        "YUBICO_CLIENT_ID",
        "YUBICO_SECRET_KEY",
      ],
    },
  ];

  let copied = $state("");
  let copyError = $state(false);
  async function copy(key: string) {
    copied = "";
    copyError = false;
    try {
      await navigator.clipboard.writeText(key);
      copied = key;
    } catch {
      copyError = true;
    }
  }
</script>

{#snippet keySection(section: KeySection)}
  <section class="flex min-w-0 flex-col gap-2">
    <h3 class="text-sm font-medium">{section.title()}</h3>
    {#if section.description}
      <p class="text-xs text-muted-foreground">{section.description()}</p>
    {/if}
    <ul class="flex flex-col gap-1">
      {#each section.keys as key (key)}
        {@const describe = keyDescriptions[key]}
        <li class="flex items-start justify-between gap-2">
          <div class="flex min-w-0 flex-col gap-1 py-2">
            <div class="flex flex-wrap items-baseline gap-x-2 gap-y-1">
              <code class="break-all text-xs">{key}</code>
              {#if section.showWorkerType}
                <span class="text-xs text-muted-foreground">
                  {workerSecrets.has(key) ? m.ui_worker_secret_type() : m.ui_worker_variable_type()}
                </span>
              {/if}
            </div>
            {#if describe}<p class="text-xs text-muted-foreground">{describe()}</p>{/if}
          </div>
          <Button
            size="sm"
            variant="ghost"
            class="shrink-0"
            onclick={() => copy(key)}
            aria-label={m.ui_copy_value({ value0: key })}
          >
            {copied === key ? m.ui_copied() : m.ui_copy()}
          </Button>
        </li>
      {/each}
    </ul>
  </section>
{/snippet}

<Card.Root>
  <Card.Header>
    <Card.Title>{m.ui_worker_configuration()}</Card.Title>
    <Card.Description>{m.ui_worker_configuration_location()}</Card.Description>
  </Card.Header>
  <Card.Content class="flex flex-col gap-6">
    <div class="grid gap-6 md:grid-cols-2">
      {#each workerSections as section (section.title)}
        {@render keySection(section)}
      {/each}
    </div>
    <details class="group">
      <summary class="flex w-fit cursor-pointer list-none items-center gap-2 rounded-sm text-sm font-medium focus-visible:outline-2 focus-visible:outline-ring [&::-webkit-details-marker]:hidden">
        <ChevronRight class="size-4 group-open:rotate-90" aria-hidden="true" />
        {m.ui_worker_advanced_keys()}
      </summary>
      <div class="mt-4 grid gap-6 md:grid-cols-2">
        {#each advancedSections as section (section.title)}
          {@render keySection(section)}
        {/each}
      </div>
    </details>
    <p class="sr-only" role="status">
      {copied ? m.ui_copied_to_clipboard() : ""}
    </p>
    {#if copyError}<p class="text-sm text-destructive" role="alert">
        {m.ui_worker_copy_failed()}
      </p>{/if}
  </Card.Content>
  {#if showAdminLink}
    <Card.Footer class="flex flex-col items-start gap-2">
      <p class="text-sm text-muted-foreground">{m.ui_worker_d1_settings_location()}</p>
      <Button href="/vault/admin" variant="outline">{m.ui_worker_manage_instance_settings()}</Button>
    </Card.Footer>
  {/if}
</Card.Root>
