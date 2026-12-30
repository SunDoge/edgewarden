<script lang="ts">
  import { Eye, EyeOff } from "@lucide/svelte";
  import { Button } from "#lib/components/ui/button/index.js";
  import { Input } from "#lib/components/ui/input/index.js";
  import { Textarea } from "#lib/components/ui/textarea/index.js";
  import { m } from "#lib/paraglide/messages.js";

  let { value = $bindable(""), hidden }: { value: string; hidden: boolean } = $props();
  let revealed = $state(false);
  let expanded = $state(false);
  let multiline = $derived(/[\r\n]/.test(value));

  // Single-line inputs strip line breaks before the input event fires.
  function paste(event: ClipboardEvent & { currentTarget: HTMLInputElement }) {
    const text = event.clipboardData?.getData("text/plain");
    if (!text || !/[\r\n]/.test(text)) return;
    event.preventDefault();
    expanded = true;
    const { selectionStart, selectionEnd } = event.currentTarget;
    value =
      value.slice(0, selectionStart ?? 0) +
      text.replace(/\r\n?/g, "\n") +
      value.slice(selectionEnd ?? value.length);
  }
</script>

<div class="flex min-w-0 items-start gap-1">
  {#if revealed || (!hidden && (expanded || multiline))}
    <Textarea
      bind:value
      onfocus={() => (expanded = true)}
      placeholder={m.ui_field_value()}
      aria-label={m.ui_field_value()}
      autocomplete="off"
      spellcheck={false}
      class="max-h-48 font-mono"
    />
  {:else if multiline}
    <span
      class="flex h-8 min-w-0 flex-1 items-center rounded-md border border-input px-2.5"
      aria-hidden="true"
    >
      ••••••••
    </span>
  {:else}
    <Input
      bind:value
      type={hidden ? "password" : "text"}
      placeholder={m.ui_field_value()}
      aria-label={m.ui_field_value()}
      autocomplete="off"
      spellcheck={false}
      onpaste={paste}
    />
  {/if}
  {#if hidden}
    <Button
      type="button"
      variant="ghost"
      size="icon-sm"
      onclick={() => (revealed = !revealed)}
      aria-label={revealed ? m.ui_hide_field() : m.ui_show_field()}
    >
      {#if revealed}<EyeOff />{:else}<Eye />{/if}
    </Button>
  {/if}
</div>
