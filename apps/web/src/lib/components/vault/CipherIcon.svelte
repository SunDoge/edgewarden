<script lang="ts">
  import { cipherDomain, cipherTypeIcon } from "#lib/services/vault-item-display.ts";
  import type { VaultCipher } from "#lib/services/vault-types.ts";
  import { cn } from "#lib/utils.ts";

  let {
    item,
    size = "md",
    showSiteIcon = true,
  }: {
    item: VaultCipher;
    size?: "md" | "lg";
    showSiteIcon?: boolean;
  } = $props();

  let Icon = $derived(cipherTypeIcon(item.type));
  let domain = $derived(showSiteIcon ? cipherDomain(item) : null);

  function revealIcon(event: Event) {
    (event.currentTarget as HTMLImageElement).style.opacity = "1";
  }

  function hideBrokenIcon(event: Event) {
    const image = event.currentTarget as HTMLImageElement;
    image.style.display = "none";
    image.nextElementSibling?.classList.remove("invisible");
  }
</script>

<div
  class={cn(
    "relative flex shrink-0 items-center justify-center overflow-hidden border bg-card text-primary/80 shadow-xs",
    size === "lg" ? "size-12 rounded-2xl" : "size-10 rounded-xl",
  )}
>
  {#if domain}
    <img
      src="/icons/{encodeURIComponent(domain)}/icon.png"
      alt=""
      class={cn("rounded-md object-contain", size === "lg" ? "size-6.5" : "size-5.5")}
      onload={revealIcon}
      onerror={hideBrokenIcon}
      style="opacity: 0; transition: opacity 0.2s;"
    />
    <div class="invisible absolute inset-0 flex items-center justify-center">
      <Icon class={size === "lg" ? "size-6" : "size-5"} />
    </div>
  {:else}
    <Icon class={size === "lg" ? "size-6" : "size-5"} />
  {/if}
</div>
