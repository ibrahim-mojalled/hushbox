<script lang="ts">
  import { vault } from "./state.svelte";
  import Icon from "./Icon.svelte";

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

<label class="secret-field">
  <span class="secret-label">
    {label}
    {#if shown}<span class="tag">Hides after 15 s</span>{/if}
  </span>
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
    <button type="button" class="quiet" onclick={toggle}>
      <Icon name="eye" />
      {shown ? "Hide" : "Show"}
    </button>
  </span>
</label>
