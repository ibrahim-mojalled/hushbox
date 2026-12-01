<script lang="ts">
  import { call } from "./api";
  import SecretInput from "./SecretInput.svelte";
  import { report, vault, wipe } from "./state.svelte";
  import type { LockSettings } from "./types";

  let minutes = $state(5);
  let lockOnMinimize = $state(false);
  let current = $state("");
  let next = $state("");
  let keyFile = $state(false);
  let shown = $state("");

  $effect(() => {
    vault.generation;
    current = "";
    next = "";
    shown = "";
  });

  async function savePolicy(event: SubmitEvent): Promise<void> {
    event.preventDefault();
    try {
      const settings = await call<LockSettings>("set_lock_policy", {
        timeoutSecs: minutes * 60,
        lockOnMinimize,
      });
      minutes = Math.round(settings.timeout_secs / 60);
      lockOnMinimize = settings.lock_on_minimize;
    } catch (error) {
      report(error);
    }
  }

  async function changePassword(event: SubmitEvent): Promise<void> {
    event.preventDefault();
    if (next.length < 12) {
      vault.error = "Use at least 12 characters.";
      return;
    }
    try {
      await call("change_password", { current, keyFile, newPassword: next });
      current = "";
      next = "";
      vault.error = "";
    } catch (error) {
      report(error);
    }
  }

  async function rotate(): Promise<void> {
    if (next.length < 12) {
      vault.error = "Use at least 12 characters.";
      return;
    }
    try {
      shown = await call("rotate_password", { current, keyFile, newPassword: next });
      current = "";
      next = "";
    } catch (error) {
      report(error);
    }
  }

  async function newRecovery(): Promise<void> {
    try {
      shown = await call<string>("regenerate_recovery");
    } catch (error) {
      report(error);
    }
  }

  async function rotateRecovery(): Promise<void> {
    try {
      shown = await call("rotate_recovery", { current, keyFile });
      current = "";
    } catch (error) {
      report(error);
    }
  }

  async function deleteOld(): Promise<void> {
    try {
      const removed = await call<number>("delete_old_backups");
      vault.error = "";
      shown = "";
      alert(`Removed ${removed} old snapshots.`);
    } catch (error) {
      report(error);
    }
  }

  async function exportVault(event: SubmitEvent): Promise<void> {
    event.preventDefault();
    if (next.length < 12) {
      vault.error = "Use at least 12 characters.";
      return;
    }
    try {
      await call("export_vault", { password: next });
      next = "";
    } catch (error) {
      report(error);
    }
  }

  async function lock(): Promise<void> {
    try {
      await call("lock_vault");
      wipe();
    } catch (error) {
      report(error);
    }
  }
</script>

<section>
  <h2>Settings</h2>
  <form onsubmit={savePolicy}>
    <label>
      Lock after minutes
      <input type="number" min="0" max="1440" bind:value={minutes} />
    </label>
    <label class="check">
      <input type="checkbox" bind:checked={lockOnMinimize} />
      Lock when minimized
    </label>
    <button type="submit">Save lock settings</button>
  </form>
  <form onsubmit={changePassword}>
    <SecretInput label="Current password" bind:value={current} />
    <SecretInput label="New password" bind:value={next} minlength={12} />
    <label class="check">
      <input type="checkbox" bind:checked={keyFile} />
      Key file required
    </label>
    <button type="submit">Change password</button>
  </form>
  <div class="actions">
    <button type="button" onclick={rotate}>Rotate data key</button>
    <button type="button" onclick={newRecovery}>New recovery key</button>
    <button type="button" onclick={rotateRecovery}>Rotate and replace recovery key</button>
    <button type="button" onclick={deleteOld}>Delete old snapshots</button>
  </div>
  <form onsubmit={exportVault}>
    <p>Export writes a new vault. The export password is not this vault's password.</p>
    <button type="submit">Export</button>
  </form>
  {#if shown}
    <SecretInput label="New recovery key" bind:value={shown} />
    <button type="button" onclick={() => (shown = "")}>Clear</button>
  {/if}
  <button type="button" onclick={lock}>Lock</button>
</section>
