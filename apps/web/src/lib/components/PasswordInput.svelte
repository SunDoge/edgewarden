<script lang="ts">
  import type { Component } from "svelte";
  import type { HTMLInputAttributes } from "svelte/elements";
  import { Eye, EyeOff } from "@lucide/svelte";
  import { Button } from "#lib/components/ui/button/index.js";
  import * as InputGroup from "#lib/components/ui/input-group/index.js";
  import { m } from "#lib/paraglide/messages.js";
  import { cn } from "#lib/utils.ts";

  let {
    value = $bindable(""),
    show = $bindable(false),
    leadingIcon: LeadingIcon = undefined,
    class: className = undefined,
    inputClass = undefined,
    disabled = false,
    ...restProps
  }: Omit<HTMLInputAttributes, "type" | "value"> & {
    value?: string;
    show?: boolean;
    leadingIcon?: Component;
    inputClass?: string;
  } = $props();
</script>

<InputGroup.Root class={cn(className)}>
  {#if LeadingIcon}
    <InputGroup.Addon align="inline-start">
      <LeadingIcon aria-hidden="true" />
    </InputGroup.Addon>
  {/if}
  <InputGroup.Input
    type={show ? "text" : "password"}
    bind:value
    {disabled}
    class={inputClass}
    {...restProps}
  />
  <InputGroup.Addon align="inline-end">
    <Button
      type="button"
      variant="ghost"
      size="icon-xs"
      {disabled}
      onclick={() => (show = !show)}
      aria-label={show ? m.login_hide_password() : m.login_show_password()}
    >
      {#if show}
        <EyeOff />
      {:else}
        <Eye />
      {/if}
    </Button>
  </InputGroup.Addon>
</InputGroup.Root>
