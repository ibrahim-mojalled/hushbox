<script lang="ts">
  import { listen } from "@tauri-apps/api/event";
  import { onMount } from "svelte";

  import { call, ping, refreshBackup } from "./lib/api";
  import EntryDetail from "./lib/EntryDetail.svelte";
  import EntryEditor from "./lib/EntryEditor.svelte";
  import EntryList from "./lib/EntryList.svelte";
  import Generator from "./lib/Generator.svelte";
  import Icon from "./lib/Icon.svelte";
  import LicenseGate from "./lib/LicenseGate.svelte";
  import Login from "./lib/Login.svelte";
  import Settings from "./lib/Settings.svelte";
  import Setup from "./lib/Setup.svelte";
  import { report, vault, wipe } from "./lib/state.svelte";
  import type { EntrySummary } from "./lib/types";

  type Filter = "all" | "favorite" | "login" | "note" | "file";

  let filter = $state<Filter>("all");
  let group = $state("");
  let seen = vault.generation;
  let backupSeen = $state("");
  let accepted = $state<boolean | null>(null);
  let license = $state("");

  $effect(() => {
    if (vault.generation === seen) {
      return;
    }
    seen = vault.generation;
    filter = "all";
    group = "";
  });

  $effect(() => {
    if (vault.screen !== "vault") {
      backupSeen = "";
      return;
    }
    if (backupSeen === "vault") {
      return;
    }
    backupSeen = "vault";
    void refreshBackup();
  });

  const groups = $derived(groupNames(vault.entries));

  onMount(() => {
    let unlisten = () => {};
    void (async () => {
      try {
        accepted = await call<boolean>("eula_accepted");
      } catch {
        accepted = false;
      }
      if (!accepted) {
        try {
          license = await call<string>("license_text");
        } catch (error) {
          report(error);
        }
      }
      listen("vault-locked", () => wipe())
        .then((stop) => {
          unlisten = stop;
        })
        .catch(() => {});
    })();
    return () => unlisten();
  });

  function showEntries(next: Filter): void {
    vault.pane = "entries";
    filter = next;
    group = "";
  }

  function showGroup(name: string): void {
    vault.pane = "entries";
    filter = "all";
    group = name;
  }

  function groupNames(entries: EntrySummary[]): string[] {
    const seen = new Map<string, string>();
    for (const entry of entries) {
      for (const tag of entry.tags) {
        const trimmed = tag.trim();
        if (!trimmed) {
          continue;
        }
        const key = trimmed.toLocaleLowerCase();
        if (!seen.has(key)) {
          seen.set(key, trimmed);
        }
      }
    }
    return [...seen.values()].sort((left, right) =>
      left.localeCompare(right, undefined, { sensitivity: "base" }),
    );
  }

  function openBackupSettings(): void {
    vault.pane = "settings";
    vault.backupFocus = true;
  }

  async function dismissBackupNotice(): Promise<void> {
    try {
      vault.backup = await call("dismiss_backup_notice");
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

<main class="app" onpointerdown={() => ping().catch(report)}>
  {#if accepted !== true}
    <LicenseGate {license} onaccepted={() => (accepted = true)} />
  {:else if vault.screen === "setup"}
    <Setup />
  {:else if vault.screen === "login"}
    <Login />
  {:else}
    <div class="shell">
      <aside class="sidebar">
        <div class="brand"><Icon name="lock" /> Hushbox</div>
        <nav class="nav">
          <button type="button" class="nav-btn" class:selected={vault.pane === "entries" && filter === "all" && !group} onclick={() => showEntries("all")}>
            <Icon name="list" /> All items
          </button>
          <button type="button" class="nav-btn" class:selected={vault.pane === "entries" && filter === "favorite" && !group} onclick={() => showEntries("favorite")}>
            <Icon name="star" /> Favorites
          </button>
          <button type="button" class="nav-btn" class:selected={vault.pane === "entries" && filter === "login" && !group} onclick={() => showEntries("login")}>
            <Icon name="key" /> Logins
          </button>
          <button type="button" class="nav-btn" class:selected={vault.pane === "entries" && filter === "note" && !group} onclick={() => showEntries("note")}>
            <Icon name="note" /> Notes
          </button>
          <button type="button" class="nav-btn" class:selected={vault.pane === "entries" && filter === "file" && !group} onclick={() => showEntries("file")}>
            <Icon name="file" /> Files
          </button>
          <p class="nav-label">Groups</p>
          {#each groups as name (name)}
            <button type="button" class="nav-btn" class:selected={vault.pane === "entries" && group === name} onclick={() => showGroup(name)}>
              <Icon name="folder" /> {name}
            </button>
          {:else}
            <p class="hint nav-hint">Add a group when you edit an item.</p>
          {/each}
          <button type="button" class="nav-btn" class:selected={vault.pane === "generator"} onclick={() => (vault.pane = "generator")}>
            <Icon name="key" /> Generator
          </button>
        </nav>
        <div class="sidebar-foot">
          <p class="status"><span class="dot"></span> Unlocked · Offline</p>
          {#if vault.backup && !vault.backup.enabled}
            <p class="status">Backups are off</p>
          {:else if vault.backup?.path_missing}
            <p class="status">Backup folder missing</p>
          {/if}
          <button type="button" class="nav-btn" class:selected={vault.pane === "settings"} onclick={() => (vault.pane = "settings")}>
            <Icon name="settings" /> Settings
          </button>
          <button type="button" class="nav-btn" onclick={lock}>
            <Icon name="lock" /> Lock Hushbox
          </button>
        </div>
      </aside>
      <div class="workspace">
        {#if vault.backup?.path_missing}
          <div class="backup-notice" role="status">
            <p>The backup folder is missing, so copies were not written.</p>
            <button type="button" onclick={openBackupSettings}>Choose a folder</button>
          </div>
        {:else if vault.backup?.show_disabled_notice && !vault.backupNoticeHidden}
          <div class="backup-notice" role="status">
            <p>Backups are off.</p>
            <button type="button" onclick={openBackupSettings}>Configure</button>
            <button type="button" class="quiet" onclick={dismissBackupNotice}>Don't show this again</button>
            <button type="button" class="dismiss" aria-label="Close notice" onclick={() => (vault.backupNoticeHidden = true)}>×</button>
          </div>
        {/if}
        {#if vault.error}
          <p class="error banner">
            <span>{vault.error}</span>
            <button type="button" class="dismiss" aria-label="Dismiss" onclick={() => (vault.error = "")}>×</button>
          </p>
        {/if}
        {#if vault.pane === "generator"}
          <Generator />
        {:else if vault.pane === "settings"}
          <Settings />
        {:else}
          <div class="split">
            <EntryList {filter} {group} />
            {#if vault.editing}
              {#key vault.generation}
                <EntryEditor />
              {/key}
            {:else}
              <EntryDetail />
            {/if}
          </div>
        {/if}
      </div>
    </div>
  {/if}
</main>
