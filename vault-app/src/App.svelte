<script lang="ts">
  import { listen } from "@tauri-apps/api/event";
  import { onMount } from "svelte";

  import { call, ping } from "./lib/api";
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

  type Filter = "all" | "favorite" | "login" | "note" | "file";

  let filter = $state<Filter>("all");
  let seen = vault.generation;
  let accepted = $state<boolean | null>(null);
  let license = $state("");

  $effect(() => {
    if (vault.generation === seen) {
      return;
    }
    seen = vault.generation;
    filter = "all";
  });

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
          <button type="button" class="nav-btn" class:selected={vault.pane === "entries" && filter === "all"} onclick={() => showEntries("all")}>
            <Icon name="list" /> All items
          </button>
          <button type="button" class="nav-btn" class:selected={vault.pane === "entries" && filter === "favorite"} onclick={() => showEntries("favorite")}>
            <Icon name="star" /> Favorites
          </button>
          <button type="button" class="nav-btn" class:selected={vault.pane === "entries" && filter === "login"} onclick={() => showEntries("login")}>
            <Icon name="key" /> Logins
          </button>
          <button type="button" class="nav-btn" class:selected={vault.pane === "entries" && filter === "note"} onclick={() => showEntries("note")}>
            <Icon name="note" /> Notes
          </button>
          <button type="button" class="nav-btn" class:selected={vault.pane === "entries" && filter === "file"} onclick={() => showEntries("file")}>
            <Icon name="file" /> Files
          </button>
          <button type="button" class="nav-btn" class:selected={vault.pane === "generator"} onclick={() => (vault.pane = "generator")}>
            <Icon name="key" /> Generator
          </button>
        </nav>
        <div class="sidebar-foot">
          <p class="status"><span class="dot"></span> Unlocked · Offline</p>
          <button type="button" class="nav-btn" class:selected={vault.pane === "settings"} onclick={() => (vault.pane = "settings")}>
            <Icon name="settings" /> Settings
          </button>
          <button type="button" class="nav-btn" onclick={lock}>
            <Icon name="lock" /> Lock Hushbox
          </button>
        </div>
      </aside>
      <div class="workspace">
        {#if vault.error}<p class="error banner">{vault.error}</p>{/if}
        {#if vault.pane === "generator"}
          <Generator />
        {:else if vault.pane === "settings"}
          <Settings />
        {:else}
          <div class="split">
            <EntryList {filter} />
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
