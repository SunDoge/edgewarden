<script lang="ts">
  import type { Snippet } from "svelte";
  import { ShieldCheck } from "@lucide/svelte";
  import LanguageSwitcher from "#lib/components/LanguageSwitcher.svelte";
  import ThemeToggle from "#lib/components/theme-toggle.svelte";
  import { cn } from "#lib/utils.ts";

  let {
    maxWidth = "md",
    children,
  }: {
    maxWidth?: "sm" | "md" | "lg";
    children: Snippet;
  } = $props();

  const widthClass = $derived(
    maxWidth === "sm" ? "max-w-sm" : maxWidth === "lg" ? "max-w-lg" : "max-w-md",
  );
</script>

<div class="flex min-h-screen flex-col bg-muted/30">
  <header class="flex items-center justify-between px-4 py-4 sm:px-6">
    <a
      href="/"
      class="inline-flex items-center gap-2 text-sm font-semibold text-foreground transition-opacity hover:opacity-80"
    >
      <span
        class="flex size-8 items-center justify-center rounded-lg bg-primary text-primary-foreground"
      >
        <ShieldCheck class="size-4" aria-hidden="true" />
      </span>
      <span>Edgewarden</span>
    </a>
    <div class="flex items-center gap-1">
      <LanguageSwitcher />
      <ThemeToggle />
    </div>
  </header>

  <main class="flex flex-1 items-center justify-center p-4 pb-12">
    <div class={cn("w-full", widthClass)}>
      {@render children()}
    </div>
  </main>
</div>
