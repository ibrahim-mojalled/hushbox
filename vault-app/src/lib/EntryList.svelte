<script lang="ts">
  import { onMount } from "svelte";

  import { call } from "./api";
  import { report, vault } from "./state.svelte";
  import { blankEntry, type EntrySummary } from "./types";

  let query = $state("");

  async function refresh(): Promise<void> {
    try {
      vault.entries = query.trim()
        ? await call<EntrySummary[]>("search_entries", { query })
        : await call<EntrySummary[]>("list_entries");
    } catch (error) {
      report(error);
    }
  }

  onMount(() => {
    void refresh();
  });

  function add(): void {
    vault.draft = blankEntry();
    vault.view = null;
    vault.selected = null;
    vault.editing = true;
  }

  async function choose(id: string): Promise<void> {
    vault.selected = id;
    vault.editing = false;
    try {
      vault.view = await call("read_entry", { id });
    } catch (error) {
      report(error);
    }
  }
</script>

<div class="list">
  <form
    onsubmit={(event) => {
      event.preventDefault();
      void refresh();
    }}
  >
    <input type="search" placeholder="Search" autocomplete="off" spellcheck="false" bind:value={query} />
  </form>
  <button type="button" onclick={add}>New entry</button>
  <ul>
    {#each vault.entries as entry (entry.id)}
      <li>
        <button type="button" class:selected={vault.selected === entry.id} onclick={() => choose(entry.id)}>
          <strong>{entry.name}</strong>
          <span>{entry.username}</span>
        </button>
      </li>
    {/each}
  </ul>
</div>
