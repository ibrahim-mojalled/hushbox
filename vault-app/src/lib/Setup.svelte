<script lang="ts">
  import { call } from "./api";
  import SecretInput from "./SecretInput.svelte";
  import Icon from "./Icon.svelte";
  import { report, vault } from "./state.svelte";

  let password = $state("");
  let confirm = $state("");
  let useKeyFile = $state(false);

  $effect(() => {
    vault.generation;
    password = "";
    confirm = "";
    useKeyFile = false;
  });

  async function create(event: SubmitEvent): Promise<void> {
    event.preventDefault();
    vault.error = "";
    if (password.length < 12) {
      vault.error = "Use at least 12 characters.";
      return;
    }
    if (password !== confirm) {
      vault.error = "The passwords do not match.";
      return;
    }
    try {
      vault.recovery = await call<string>("create_vault", { password, useKeyFile });
      password = "";
      confirm = "";
    } catch (error) {
      report(error);
    }
  }

  function saved(): void {
    vault.recovery = "";
    vault.screen = "vault";
  }
</script>

<section class="gate">
  <div class="panel">
    <div class="brand"><Icon name="lock" /> Hushbox</div>
    <div>
      <h1>{vault.recovery ? "Save the recovery key" : "Create master password"}</h1>
      <p class="lede">
        {#if vault.recovery}
          This recovery key is shown once. It opens Hushbox without the password and without the key file.
        {:else}
          At least 12 characters. A key file is optional.
        {/if}
      </p>
    </div>
    {#if vault.recovery}
      <SecretInput label="Recovery key" bind:value={vault.recovery} />
      <button type="button" class="primary" onclick={saved}>I have written it down</button>
    {:else}
      <form onsubmit={create}>
        <SecretInput label="Master password" bind:value={password} minlength={12} />
        <SecretInput label="Confirm password" bind:value={confirm} minlength={12} />
        <label class="check">
          <input type="checkbox" bind:checked={useKeyFile} />
          Also create a key file
        </label>
        <button type="submit" class="primary">Create Hushbox</button>
      </form>
      <button type="button" class="quiet" onclick={() => { vault.error = ""; vault.screen = "login"; }}>Open an existing Hushbox</button>
    {/if}
    {#if vault.error}
      <p class="error">
        <span>{vault.error}</span>
        <button type="button" class="dismiss" aria-label="Dismiss" onclick={() => (vault.error = "")}>×</button>
      </p>
    {/if}
  </div>
</section>
