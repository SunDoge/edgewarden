<script lang="ts">
  import type { HTMLInputAttributes } from "svelte/elements";
  import { cn, type WithElementRef } from "#lib/utils.js";

  let {
    ref = $bindable(null),
    value = $bindable(),
    class: className,
    ...restProps
  }: WithElementRef<HTMLInputAttributes> = $props();
</script>

<input
  bind:this={ref}
  data-slot="input-group-control"
  class={cn(
    "placeholder:text-muted-foreground selection:bg-primary selection:text-primary-foreground h-full w-full min-w-0 flex-1 border-0 bg-transparent px-3 py-1 text-base shadow-none outline-none focus-visible:ring-0 disabled:cursor-not-allowed md:text-sm",
    className,
  )}
  bind:value
  {...restProps}
/>
