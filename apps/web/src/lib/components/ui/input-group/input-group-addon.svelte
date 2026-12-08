<script lang="ts" module>
  import { tv, type VariantProps } from "tailwind-variants";

  export const inputGroupAddonVariants = tv({
    base: "text-muted-foreground flex h-auto shrink-0 items-center justify-center gap-1.5 text-sm font-medium select-none [&>svg:not([class*='size-'])]:size-4",
    variants: {
      align: {
        "inline-start": "order-first pl-3 has-[>button]:pl-1.5",
        "inline-end": "order-last pr-3 has-[>button]:pr-1.5",
      },
    },
    defaultVariants: {
      align: "inline-start",
    },
  });

  export type InputGroupAddonAlign = VariantProps<typeof inputGroupAddonVariants>["align"];
</script>

<script lang="ts">
  import type { HTMLAttributes } from "svelte/elements";
  import { cn, type WithElementRef } from "#lib/utils.js";

  let {
    ref = $bindable(null),
    class: className,
    align = "inline-start",
    children,
    ...restProps
  }: WithElementRef<HTMLAttributes<HTMLDivElement>> & {
    align?: InputGroupAddonAlign;
  } = $props();
</script>

<div
  bind:this={ref}
  data-slot="input-group-addon"
  data-align={align}
  class={cn(inputGroupAddonVariants({ align }), className)}
  {...restProps}
>
  {@render children?.()}
</div>
