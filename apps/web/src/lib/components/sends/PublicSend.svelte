<script lang="ts">
  import * as m from "#lib/paraglide/messages.js";

  import { onMount } from "svelte";
  import {
    accessSendPublicApi,
    requestSendFileDownloadApi,
    SendEmailChallenge,
    SendPasswordChallenge,
  } from "#lib/services/api-sends.ts";
  import { decryptBwFileData } from "#lib/services/crypto.ts";
  import {
    decodeSendShareKey,
    deriveSendPasswordHash,
    decryptPublicSend,
    type DecryptedPublicSend,
    type SendKeys,
  } from "#lib/services/send-crypto.ts";
  import * as Alert from "#lib/components/ui/alert/index.js";
  import { Button } from "#lib/components/ui/button/index.js";
  import * as Card from "#lib/components/ui/card/index.js";
  import * as Empty from "#lib/components/ui/empty/index.js";
  import * as Field from "#lib/components/ui/field/index.js";
  import { Input } from "#lib/components/ui/input/index.js";
  import { Separator } from "#lib/components/ui/separator/index.js";
  import { Spinner } from "#lib/components/ui/spinner/index.js";
  import {
    Share2,
    File,
    Lock,
    Copy,
    Check,
    Eye,
    EyeOff,
    ShieldAlert,
    ArrowDownToLine,
    LockOpen,
  } from "@lucide/svelte";

  let { accessId, shareKey }: { accessId: string; shareKey: string } = $props();

  // Cryptographic states
  let sendEncKey = $state<Uint8Array | null>(null);
  let sendMacKey = $state<Uint8Array | null>(null);
  let sendKeys = $state<SendKeys | null>(null);

  // UI/Data states
  let loading = $state(true);
  let error = $state("");
  let passwordRequired = $state(false);
  let emailStage = $state<"email" | "code" | null>(null);
  let recipientEmail = $state("");
  let recipientCode = $state("");
  let accessPassword = $state("");
  let showPassword = $state(false);

  let sendData = $state<DecryptedPublicSend | null>(null);
  let sendAccessToken = $state("");
  let decryptedText = $state("");
  let decryptedFileName = $state("");
  let decryptedFileSizeName = $state("");
  let fileDownloading = $state(false);
  let copied = $state(false);

  onMount(async () => {
    if (!accessId || !shareKey) {
      error =
        m.ui_invalid_link_the_decryption_key_is_missing_copy_the_entire_link_including_the_ch();
      loading = false;
      return;
    }

    try {
      sendKeys = await decodeSendShareKey(shareKey);
      sendEncKey = sendKeys.enc;
      sendMacKey = sendKeys.mac;
    } catch (e) {
      error = m.ui_unable_to_read_the_key_check_that_the_sharing_link_is_complete();
      loading = false;
      return;
    }

    await loadPublicSend();
  });

  async function loadPublicSend(emailCredentials?: { email: string; otp?: string }) {
    if (loading && emailCredentials) return;
    loading = true;
    error = "";
    try {
      const payload: { passwordHash?: string; email?: string; otp?: string } = {
        ...emailCredentials,
      };
      if (accessPassword && sendKeys)
        payload.passwordHash = await deriveSendPasswordHash(accessPassword, sendKeys.raw);

      const session = await accessSendPublicApi(accessId, payload);
      sendAccessToken = session.accessToken;
      if (!sendKeys) throw new Error(m.ui_send_decryption_key_is_unavailable());
      const decrypted = await decryptPublicSend(session.send, sendKeys);
      sendData = decrypted;
      passwordRequired = false;
      emailStage = null;
      recipientCode = "";

      // Decrypt payload fields
      if (decrypted.type === 0) decryptedText = decrypted.text ?? "";
      if (decrypted.type === 1) {
        decryptedFileName = decrypted.file?.fileName || decrypted.name;
        decryptedFileSizeName = decrypted.file?.sizeName || m.ui_unknown_size();
      }
    } catch (caught) {
      if (caught instanceof SendPasswordChallenge) {
        passwordRequired = true;
        if (accessPassword) {
          error = m.ui_incorrect_password_please_try_again();
        }
      } else if (caught instanceof SendEmailChallenge) {
        passwordRequired = false;
        emailStage = caught.requiresCode ? "code" : "email";
        if (emailCredentials?.otp) error = m.ui_send_invalid_verification_code();
      } else {
        passwordRequired = false;
        error =
          (caught instanceof Error ? caught.message : "") ||
          m.ui_unable_to_retrieve_this_send_it_may_have_expired_been_disabled_or_no_longer_exis();
      }
    } finally {
      loading = false;
    }
  }

  async function handleDownloadFile() {
    if (
      !sendData ||
      sendData.type !== 1 ||
      !sendData.file ||
      !sendEncKey ||
      !sendMacKey ||
      !sendAccessToken
    )
      return;
    const file = sendData.file;
    fileDownloading = true;
    error = "";

    try {
      // 1. Fetch a typed file access ticket through the Hono RPC client.
      const ticket = await requestSendFileDownloadApi(sendAccessToken, file.id);

      // 2. Download encrypted payload bytes
      const fileResp = await fetch(ticket.url);
      if (!fileResp.ok) {
        throw new Error(m.ui_file_download_failed_value({ value0: fileResp.status }));
      }
      const encryptedBuffer = await fileResp.arrayBuffer();

      // 3. Decrypt file payload
      const decryptedBytes = await decryptBwFileData(
        new Uint8Array(encryptedBuffer),
        sendEncKey,
        sendMacKey,
      );

      // 4. Trigger download in browser
      const blob = new Blob([decryptedBytes as BlobPart], {
        type: "application/octet-stream",
      });
      const dlUrl = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = dlUrl;
      a.download = decryptedFileName || "downloaded-file";
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      URL.revokeObjectURL(dlUrl);
    } catch (caught) {
      error = m.ui_unable_to_download_or_decrypt_the_file_value({
        value0: caught instanceof Error ? caught.message : String(caught),
      });
    } finally {
      fileDownloading = false;
    }
  }

  function handleCopyText() {
    navigator.clipboard.writeText(decryptedText);
    copied = true;
    setTimeout(() => (copied = false), 2000);
  }
</script>

<svelte:head>
  <title>{m.ui_secure_sharing_edgewarden_send()}</title>
</svelte:head>

<div class="flex min-h-screen items-center justify-center bg-muted/30 p-4">
  <Card.Root class="w-full max-w-lg shadow-xl">
    <Card.Header class="items-center gap-2 text-center">
      <div class="flex size-12 items-center justify-center rounded-2xl bg-primary/10 text-primary">
        <Share2 />
      </div>
      <Card.Title>Edgewarden Send</Card.Title>
      <Card.Description>{m.ui_end_to_end_encrypted_temporary_sharing()}</Card.Description>
    </Card.Header>
    <Card.Content class="flex flex-col gap-6">
      {#if loading && !emailStage}
        <Empty.Root>
          <Empty.Media variant="icon"><Spinner /></Empty.Media><Empty.Header>
            <Empty.Title>{m.ui_preparing_to_decrypt()}</Empty.Title><Empty.Description>
              {m.ui_retrieving_and_decrypting_the_shared_content()}
            </Empty.Description>
          </Empty.Header>
        </Empty.Root>
      {:else if error && !passwordRequired && !emailStage}
        <Alert.Root variant="destructive">
          <ShieldAlert /><Alert.Title>{m.ui_unable_to_open_send()}</Alert.Title><Alert.Description>
            {error}
          </Alert.Description>
        </Alert.Root>
      {:else if emailStage}
        <form
          onsubmit={(event) => {
            event.preventDefault();
            loadPublicSend({
              email: recipientEmail,
              ...(emailStage === "code" ? { otp: recipientCode } : {}),
            });
          }}
        >
          <Field.Group>
            <Field.Field>
              <Field.Label for="recipient-email">{m.login_email()}</Field.Label>
              <Input
                id="recipient-email"
                type="email"
                autocomplete="email"
                bind:value={recipientEmail}
                required
                disabled={loading || emailStage === "code"}
              />
            </Field.Field>
            {#if emailStage === "code"}
              <Field.Field>
                <Field.Label for="recipient-code">{m.ui_send_verification_code()}</Field.Label>
                <Input
                  id="recipient-code"
                  inputmode="numeric"
                  pattern="[0-9]{6}"
                  maxlength={6}
                  autocomplete="one-time-code"
                  bind:value={recipientCode}
                  required
                  disabled={loading}
                  aria-invalid={!!error}
                />
                <Field.Description>{m.ui_send_check_email_for_code()}</Field.Description>
              </Field.Field>
            {/if}
            {#if error}
              <Alert.Root variant="destructive">
                <Alert.Description>{error}</Alert.Description>
              </Alert.Root>
            {/if}
            <Button type="submit" class="w-full" disabled={loading}>
              {#if loading}<Spinner data-icon="inline-start" />{/if}
              {emailStage === "code" ? m.ui_send_verify_code() : m.ui_send_email_code()}
            </Button>
            {#if emailStage === "code"}
              <div class="flex flex-wrap justify-between gap-2">
                <Button
                  variant="ghost"
                  size="sm"
                  type="button"
                  disabled={loading}
                  onclick={() => {
                    emailStage = "email";
                    error = "";
                    recipientCode = "";
                  }}
                >
                  {m.ui_send_change_recipient_email()}
                </Button>
                <Button
                  variant="ghost"
                  size="sm"
                  type="button"
                  disabled={loading}
                  onclick={() => {
                    recipientCode = "";
                    loadPublicSend({ email: recipientEmail });
                  }}
                >
                  {m.ui_send_resend_code()}
                </Button>
              </div>
            {/if}
          </Field.Group>
        </form>
      {:else if passwordRequired}
        <form
          onsubmit={(e) => {
            e.preventDefault();
            loadPublicSend();
          }}
        >
          <Field.Group>
            <Alert.Root>
              <Lock /><Alert.Title>
                {m.ui_this_send_is_password_protected()}
              </Alert.Title><Alert.Description>
                {m.ui_enter_the_access_password_provided_by_the_sender_to_continue()}
              </Alert.Description>
            </Alert.Root>

            {#if error}
              <Alert.Root variant="destructive">
                <ShieldAlert /><Alert.Description>{error}</Alert.Description>
              </Alert.Root>
            {/if}

            <Field.Field>
              <Field.Label for="send-password">{m.ui_access_password()}</Field.Label>
              <div class="relative">
                <Input
                  id="send-password"
                  type={showPassword ? "text" : "password"}
                  bind:value={accessPassword}
                  placeholder={m.ui_enter_access_password()}
                  class="pr-10"
                  required
                />
                <Button
                  type="button"
                  variant="ghost"
                  size="icon-xs"
                  class="absolute right-2 top-1/2 -translate-y-1/2"
                  onclick={() => (showPassword = !showPassword)}
                  aria-label={showPassword ? m.login_hide_password() : m.login_show_password()}
                >
                  {#if showPassword}<EyeOff />{:else}<Eye />{/if}
                </Button>
              </div>
            </Field.Field>

            <Button type="submit" class="w-full font-semibold">
              {m.ui_verify_password_and_unlock()}
            </Button>
          </Field.Group>
        </form>
      {:else if sendData}
        <div class="flex flex-col gap-4">
          <Alert.Root>
            <LockOpen /><Alert.Title>
              {m.ui_decrypted_successfully()}
            </Alert.Title><Alert.Description>
              {m.ui_the_key_stays_in_your_browser_s_memory_access_is_subject_to_the_sender_s_limits_()}
            </Alert.Description>
          </Alert.Root>

          {#if sendData.type === 0}
            <!-- Text Send payload -->
            <div class="flex flex-col gap-2">
              <div class="flex items-center justify-between text-xs text-muted-foreground">
                <span>{m.ui_shared_content()}</span>
                <Button
                  variant="ghost"
                  size="sm"
                  onclick={handleCopyText}
                  class="h-7 text-xs gap-1"
                >
                  {#if copied}
                    <Check data-icon="inline-start" class="text-success" />{m.ui_copied()}{:else}
                    <Copy data-icon="inline-start" />{m.ui_copy_text()}{/if}
                </Button>
              </div>
              <pre
                class="w-full select-all whitespace-pre-wrap break-all rounded-xl border bg-muted/50 p-4 font-mono text-sm leading-relaxed">{decryptedText}</pre>
            </div>
          {:else if sendData.type === 1}
            <!-- File Send payload -->
            <div
              class="flex flex-col items-center gap-4 rounded-2xl border bg-muted/30 p-5 text-center"
            >
              <div
                class="flex size-14 items-center justify-center rounded-2xl bg-primary/10 text-primary"
              >
                <File />
              </div>
              <div class="flex max-w-full flex-col gap-1">
                <h4 class="max-w-xs truncate text-base font-bold">{decryptedFileName}</h4>
                <p class="text-xs text-muted-foreground">{decryptedFileSizeName}</p>
              </div>
              <Button
                onclick={handleDownloadFile}
                disabled={fileDownloading}
                class="w-full font-semibold"
              >
                {#if fileDownloading}
                  <Spinner data-icon="inline-start" />{m.ui_decrypting_file()}{:else}
                  <ArrowDownToLine data-icon="inline-start" />{m.ui_download_file()}{/if}
              </Button>
            </div>
          {/if}

          {#if sendData.creatorIdentifier}
            <Separator />
            <p class="text-center text-xs text-muted-foreground">
              {m.ui_shared_using_value({ value0: sendData.creatorIdentifier })}
            </p>
          {/if}
        </div>
      {/if}
    </Card.Content>
  </Card.Root>
</div>
