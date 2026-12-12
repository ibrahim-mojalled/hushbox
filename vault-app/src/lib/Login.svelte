<script lang="ts">
  import { call } from "./api";
  import SecretInput from "./SecretInput.svelte";
  import Icon from "./Icon.svelte";
  import { report, vault } from "./state.svelte";

  let password = $state("");
  let keyFile = $state(false);
  let useRecovery = $state(false);
  let recovery = $state("");
  let busy = $state(false);

  $effect(() => {
    vault.generation;
    password = "";
    keyFile = false;
    useRecovery = false;
    recovery = "";
  });

  async function open(event: SubmitEvent): Promise<void> {
    event.preventDefault();
    if (busy) {
      return;
    }
    vault.error = "";
    if (!useRecovery && password.length < 12) {
      vault.error = "Use at least 12 characters.";
      return;
    }
    busy = true;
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
    } finally {
      busy = false;
    }
  }
</script>

<section class="gate">
  <div class="panel">
    <div class="brand"><Icon name="lock" /> Hushbox</div>
    <div>
      <h1>Hushbox</h1>
      <p class="lede">
        {useRecovery ? "Enter the recovery key to unlock." : "Enter your master password to unlock."}
      </p>
    </div>
    <form onsubmit={open}>
      {#if useRecovery}
        <SecretInput label="Recovery key" bind:value={recovery} />
      {:else}
        <SecretInput label="Master password" bind:value={password} minlength={12} />
        <label class="check">
          <input type="checkbox" bind:checked={keyFile} />
          This Hushbox uses a key file
        </label>
      {/if}
      <button type="submit" class="primary" disabled={busy}>Unlock</button>
    </form>
    {#if vault.error}
      <p class="error">
        <span>{vault.error}</span>
        <button type="button" class="dismiss" aria-label="Dismiss" onclick={() => (vault.error = "")}>×</button>
      </p>
    {/if}
    <button type="button" class="quiet" onclick={() => (useRecovery = !useRecovery)}>
      {useRecovery ? "Use the master password" : "Use the recovery key"}
    </button>
    <button type="button" class="quiet" onclick={() => { vault.error = ""; vault.screen = "setup"; }}>Create a new Hushbox</button>
  </div>
</section>
