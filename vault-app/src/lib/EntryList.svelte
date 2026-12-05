<script lang="ts">
  import { onMount } from "svelte";

  import { call } from "./api";
  import Icon from "./Icon.svelte";
  import { report, vault } from "./state.svelte";
  import { blankEntry, type EntrySummary } from "./types";

  let { filter = "all" }: { filter?: "all" | "favorite" | "login" | "note" | "file" } = $props();
  let query = $state("");

  const visible = $derived(
    vault.entries.filter((entry) => {
      if (filter === "all") return true;
      if (filter === "favorite") return entry.favorite;
      return entry.kind === filter;
    }),
  );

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
    const draft = blankEntry();
    if (filter === "login" || filter === "note" || filter === "file") {
      draft.kind = filter;
    }
    vault.draft = draft;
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

  function subtitle(entry: EntrySummary): string {
    return entry.username || entry.websites[0] || entry.app || entry.kind;
  }
</script>

<div class="list">
  <div class="list-head">
    <form
      class="search"
      onsubmit={(event) => {
        event.preventDefault();
        void refresh();
      }}
    >
      <Icon name="search" />
      <input type="search" placeholder="Search" autocomplete="off" spellcheck="false" bind:value={query} />
    </form>
    <button type="button" class="primary" onclick={add}><Icon name="plus" /> New</button>
  </div>
  <ul>
    {#each visible as entry (entry.id)}
      <li>
        <button type="button" class="item" class:selected={vault.selected === entry.id} onclick={() => choose(entry.id)}>
          <strong>{entry.name}</strong>
          <span>{subtitle(entry)}</span>
        </button>
      </li>
    {:else}
      <li><p class="muted">No items in this list.</p></li>
    {/each}
  </ul>
</div>
