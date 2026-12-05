<script lang="ts">
  import { call } from "./api";
  import SecretInput from "./SecretInput.svelte";
  import { report, vault } from "./state.svelte";
  import type { Generated } from "./types";

  let length = $state(20);
  let words = $state(6);
  let value = $state("");
  let entropy = $state(0);
  let mode = $state<"password" | "passphrase">("passphrase");

  $effect(() => {
    vault.generation;
    value = "";
    entropy = 0;
  });

  async function generate(): Promise<void> {
    vault.error = "";
    try {
      const generated =
        mode === "password"
          ? await call<Generated>("generate_password", {
              options: {
                length,
                lowercase: true,
                uppercase: true,
                digits: true,
                symbols: true,
                exclude_lookalikes: false,
              },
            })
          : await call<Generated>("generate_passphrase", {
              options: { words, separator: "-" },
            });
      value = generated.value;
      entropy = generated.entropy_bits;
    } catch (error) {
      report(error);
    }
  }

  async function copy(): Promise<void> {
    try {
      await call("copy_text", { text: value });
    } catch (error) {
      report(error);
    }
  }
</script>

<section class="page">
  <h2>Generator</h2>
  <div class="card">
    <div class="choices" role="radiogroup" aria-label="Generator type">
      <label class="check">
        <input type="radio" bind:group={mode} value="passphrase" />
        Passphrase
      </label>
      <label class="check">
        <input type="radio" bind:group={mode} value="password" />
        Password
      </label>
    </div>
    {#if mode === "passphrase"}
      <label>
        Words
        <input type="number" min="6" max="64" bind:value={words} />
      </label>
    {:else}
      <label>
        Length
        <input type="number" min="12" max="128" bind:value={length} />
      </label>
    {/if}
    <button type="button" class="primary" onclick={generate}>Generate</button>
    {#if value}
      <SecretInput label="Result" bind:value />
      <p class="muted">{entropy.toFixed(1)} bits</p>
      <button type="button" onclick={copy}>Copy</button>
    {/if}
  </div>
</section>
