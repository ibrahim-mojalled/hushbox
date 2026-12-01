<script lang="ts">
  import { call } from "./api";
  import SecretInput from "./SecretInput.svelte";
  import { report, vault } from "./state.svelte";

  let password = $state("");
  let keyFile = $state(false);
  let useRecovery = $state(false);
  let recovery = $state("");

  $effect(() => {
    vault.generation;
    password = "";
    keyFile = false;
    useRecovery = false;
    recovery = "";
  });

  async function open(event: SubmitEvent): Promise<void> {
    event.preventDefault();
    vault.error = "";
    if (!useRecovery && password.length < 12) {
      vault.error = "Use at least 12 characters.";
      return;
    }
    try {
      await call("unlock", {
        password: useRecovery ? "" : password,
        keyFile: useRecovery ? false : keyFile,
        recovery: useRecovery ? recovery : null,
      });
      password = "";
      recovery = "";
      vault.screen = "vault";
    } catch (error) {
      report(error);
    }
  }
</script>

<section class="panel">
  <h1>Vault</h1>
  <form onsubmit={open}>
    {#if useRecovery}
      <SecretInput label="Recovery key" bind:value={recovery} />
    {:else}
      <SecretInput label="Master password" bind:value={password} minlength={12} />
      <label class="check">
        <input type="checkbox" bind:checked={keyFile} />
        This vault uses a key file
      </label>
    {/if}
    <button type="submit">Unlock</button>
  </form>
  <button type="button" class="quiet" onclick={() => (useRecovery = !useRecovery)}>
    {useRecovery ? "Use the master password" : "Use the recovery key"}
  </button>
  <button type="button" class="quiet" onclick={() => { vault.error = ""; vault.screen = "setup"; }}>Create a new vault</button>
  {#if vault.error}<p class="error">{vault.error}</p>{/if}
</section>
