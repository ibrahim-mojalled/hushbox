<script lang="ts">
  import { listen } from "@tauri-apps/api/event";
  import { onMount } from "svelte";

  import { ping } from "./lib/api";
  import EntryDetail from "./lib/EntryDetail.svelte";
  import EntryEditor from "./lib/EntryEditor.svelte";
  import EntryList from "./lib/EntryList.svelte";
  import Generator from "./lib/Generator.svelte";
  import Login from "./lib/Login.svelte";
  import Settings from "./lib/Settings.svelte";
  import Setup from "./lib/Setup.svelte";
  import { report, vault, wipe } from "./lib/state.svelte";

  onMount(() => {
    let unlisten = () => {};
    listen("vault-locked", () => wipe())
      .then((stop) => {
        unlisten = stop;
      })
      .catch(() => {});
    return () => unlisten();
  });
</script>

<main class="app" onpointerdown={() => ping().catch(report)}>
  {#if vault.screen === "setup"}
    <Setup />
  {:else if vault.screen === "login"}
    <Login />
  {:else}
    <header class="bar">
      <strong>Vault</strong>
      <nav>
        <button type="button" onclick={() => (vault.pane = "entries")}>Entries</button>
        <button type="button" onclick={() => (vault.pane = "generator")}>Generator</button>
        <button type="button" onclick={() => (vault.pane = "settings")}>Settings</button>
      </nav>
    </header>
    {#if vault.error}<p class="error">{vault.error}</p>{/if}
    {#if vault.pane === "generator"}
      <Generator />
    {:else if vault.pane === "settings"}
      <Settings />
    {:else}
      <div class="split">
        <EntryList />
        {#if vault.editing}
          {#key vault.generation}
            <EntryEditor />
          {/key}
        {:else}
          <EntryDetail />
        {/if}
      </div>
    {/if}
  {/if}
</main>
