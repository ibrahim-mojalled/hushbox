<script lang="ts">
  import { call } from "./api";
  import Icon from "./Icon.svelte";
  import { report } from "./state.svelte";

  let { license, onaccepted }: { license: string; onaccepted: () => void } = $props();

  let agreed = $state(false);

  async function accept(): Promise<void> {
    if (!agreed) {
      return;
    }
    try {
      await call("accept_eula");
      onaccepted();
    } catch (error) {
      report(error);
    }
  }
</script>

<section class="gate">
  <div class="panel wide">
    <div class="brand"><Icon name="lock" /> Hushbox</div>
    <div>
      <h1>License</h1>
      <p class="lede">Read the license and agree to it before you create or open a Hushbox file.</p>
    </div>
    {#if license}
      <pre class="notice">{license}</pre>
      <label class="check">
        <input type="checkbox" bind:checked={agreed} />
        I have read this license and I agree to it
      </label>
      <button type="button" class="primary" disabled={!agreed} onclick={accept}>Continue</button>
    {:else}
      <p class="hint">Loading the license.</p>
    {/if}
  </div>
</section>
