<script lang="ts">
  import { Button } from "#lib/components/ui/button/index.js";
  import { Spinner } from "#lib/components/ui/spinner/index.js";
  import { m } from "#lib/paraglide/messages.js";

  let {
    fingerprintPhrase,
    onCancel,
  }: {
    fingerprintPhrase: string;
    onCancel: () => void;
  } = $props();
</script>

<div class="mt-4 flex flex-col items-center gap-3 rounded-md border bg-muted/30 p-4 text-center">
  <div class="flex flex-col gap-1">
    <p class="text-sm font-medium">{m.login_approve_elsewhere()}</p>
    <p class="text-xs text-muted-foreground">{m.login_compare_phrase()}</p>
  </div>
  <code class="block break-words text-sm font-semibold">
    {fingerprintPhrase}
  </code>
  <div class="flex items-center justify-center gap-2 text-xs text-muted-foreground">
    <Spinner class="size-3.5" />{m.login_wait_approval()}
  </div>
  <Button type="button" size="sm" variant="ghost" onclick={onCancel}>
    {m.login_cancel()}
  </Button>
</div>
