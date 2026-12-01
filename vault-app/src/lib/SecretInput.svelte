<script lang="ts">
  import { vault } from "./state.svelte";

  let {
    label,
    value = $bindable(""),
    minlength = 0,
  }: { label: string; value?: string; minlength?: number } = $props();

  let shown = $state(false);
  let timer: ReturnType<typeof setTimeout> | undefined;

  function hide(): void {
    shown = false;
    clearTimeout(timer);
  }

  function toggle(): void {
    shown = !shown;
    clearTimeout(timer);
    if (shown) {
      timer = setTimeout(hide, 15_000);
    }
  }

  $effect(() => {
    vault.generation;
    hide();
  });
</script>

<label>
  {label}
  <span class="row">
    <input
      type={shown ? "text" : "password"}
      autocomplete="off"
      spellcheck="false"
      autocapitalize="off"
      autocorrect="off"
      {minlength}
      bind:value
    />
    <button type="button" onclick={toggle}>{shown ? "Hide" : "Show"}</button>
  </span>
</label>
