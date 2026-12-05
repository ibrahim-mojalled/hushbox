<script lang="ts">
  import { onMount } from "svelte";

  import { call } from "./api";
  import SecretInput from "./SecretInput.svelte";
  import { report, vault, wipe } from "./state.svelte";
  import type { LockSettings } from "./types";

  type StatusLine = { name: string; state: string; detail: string };
  type SecurityStatus = { version: string; commit: string; lines: StatusLine[] };

  let status = $state<SecurityStatus | null>(null);
  let notice = $state("");
  let noticeText = $state("");

  let minutes = $state(5);
  let lockOnMinimize = $state(false);
  let current = $state("");
  let next = $state("");
  let keyFile = $state(false);
  let shown = $state("");
  let lastGroup = $state("");
  let confirmCommand = $state("");

  $effect(() => {
    vault.generation;
    current = "";
    next = "";
    shown = "";
    lastGroup = "";
    confirmCommand = "";
  });

  onMount(() => {
    call<SecurityStatus>("security_status")
      .then((value) => {
        status = value;
      })
      .catch(report);
  });

  async function showNotice(kind: "license" | "third"): Promise<void> {
    if (notice === kind) {
      notice = "";
      noticeText = "";
      return;
    }
    try {
      noticeText = await call<string>(kind === "license" ? "license_text" : "third_party_notices");
      notice = kind;
    } catch (error) {
      report(error);
    }
  }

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

  function showRecoveryKey(value: string, command: string): void {
    shown = value;
    lastGroup = "";
    confirmCommand = command;
    vault.error = "";
  }

  async function rotate(): Promise<void> {
    if (next.length < 12) {
      vault.error = "Use at least 12 characters.";
      return;
    }
    try {
      const key = await call<string>("begin_rotate_password", {
        current,
        keyFile,
        newPassword: next,
      });
      showRecoveryKey(key, "commit_rotate_password");
      current = "";
      next = "";
    } catch (error) {
      report(error);
    }
  }

  async function newRecovery(): Promise<void> {
    try {
      const key = await call<string>("begin_regenerate_recovery");
      showRecoveryKey(key, "commit_regenerate_recovery");
    } catch (error) {
      report(error);
    }
  }

  async function rotateRecovery(): Promise<void> {
    try {
      const key = await call<string>("begin_rotate_recovery", { current, keyFile });
      showRecoveryKey(key, "commit_rotate_recovery");
      current = "";
    } catch (error) {
      report(error);
    }
  }

  async function confirmRecovery(event: SubmitEvent): Promise<void> {
    event.preventDefault();
    try {
      await call(confirmCommand, { confirmation: lastGroup });
      lastGroup = "";
      confirmCommand = "";
      vault.error = "";
    } catch (error) {
      report(error);
    }
  }

  async function deleteOld(): Promise<void> {
    try {
      const removed = await call<number>("delete_old_backups");
      vault.error = "";
      shown = "";
      lastGroup = "";
      confirmCommand = "";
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

<section class="page">
  <h2>Settings</h2>
  <section>
    <h3>About</h3>
    {#if status}
      <p>Version {status.version}</p>
      <p class="hint">Build {status.commit}</p>
      <div class="actions">
        <button type="button" class="quiet" onclick={() => showNotice("license")}>License</button>
        <button type="button" class="quiet" onclick={() => showNotice("third")}>Third-party notices</button>
      </div>
      {#if noticeText}<pre class="notice">{noticeText}</pre>{/if}
      <dl class="status-list">
        {#each status.lines as row (row.name)}
          <div>
            <dt>{row.name}</dt>
            <dd>{row.state}</dd>
            <p class="hint">{row.detail}</p>
          </div>
        {/each}
      </dl>
    {:else}
      <p class="hint">Security status is loading.</p>
    {/if}
  </section>
  <form onsubmit={savePolicy}>
    <h3>Security</h3>
    <label>
      Lock after minutes
      <input type="number" min="0" max="1440" bind:value={minutes} />
    </label>
    <p class="hint">0 leaves Hushbox unlocked until you lock it.</p>
    <label class="check">
      <input type="checkbox" bind:checked={lockOnMinimize} />
      Lock when the window is minimized
    </label>
    <button type="submit" class="primary">Save lock settings</button>
  </form>
  <form onsubmit={changePassword}>
    <h3>Master password</h3>
    <SecretInput label="Current password" bind:value={current} />
    <SecretInput label="New password" bind:value={next} minlength={12} />
    <label class="check">
      <input type="checkbox" bind:checked={keyFile} />
      Key file required
    </label>
    <button type="submit" class="primary">Change password</button>
  </form>
  <section>
    <h3>Backups and recovery</h3>
    <div class="actions">
      <button type="button" onclick={rotate}>Rotate data key</button>
      <button type="button" onclick={newRecovery}>New recovery key</button>
      <button type="button" onclick={rotateRecovery}>Rotate and replace recovery key</button>
      <button type="button" onclick={deleteOld}>Delete old snapshots</button>
    </div>
  </section>
  <form onsubmit={exportVault}>
    <h3>Export</h3>
    <p class="hint">Export writes a new Hushbox file. The export password is not the password for the open file.</p>
    <button type="submit" class="primary">Export</button>
  </form>
  {#if shown}
    <SecretInput label="New recovery key" bind:value={shown} />
    {#if confirmCommand}
      <form onsubmit={confirmRecovery}>
        <p class="hint">Type the last group to confirm. The file is not changed until it matches.</p>
        <SecretInput label="Last group" bind:value={lastGroup} />
        <button type="submit" class="primary">Confirm recovery key</button>
      </form>
    {/if}
    <button type="button" class="quiet" onclick={() => { shown = ""; lastGroup = ""; confirmCommand = ""; }}>Clear</button>
  {/if}
  <button type="button" onclick={lock}>Lock Hushbox</button>
</section>
