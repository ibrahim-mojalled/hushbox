<script lang="ts">
  import { onMount } from "svelte";

  import { call } from "./api";
  import Icon from "./Icon.svelte";
  import { report, vault } from "./state.svelte";
  import { blankEntry, type EntrySummary } from "./types";

  let {
    filter = "all",
    group = "",
  }: { filter?: "all" | "favorite" | "login" | "note" | "file"; group?: string } = $props();
  let query = $state("");
  type ImportHeader = { index: number; name: string };
  type ImportPreview = {
    source: string;
    accepted: number;
    skipped: number;
    needs_mapping?: boolean;
    headers?: ImportHeader[];
  };
  let preview = $state<ImportPreview | null>(null);
  let roles = $state<string[]>([]);
  let imported = $state("");
  const canMap = $derived(roles.includes("username") || roles.includes("password"));

  $effect(() => {
    vault.generation;
    preview = null;
    roles = [];
    imported = "";
  });

  const visible = $derived(
    vault.entries.filter((entry) => {
      if (group) {
        const wanted = group.trim().toLocaleLowerCase();
        return entry.tags.some((tag) => tag.trim().toLocaleLowerCase() === wanted);
      }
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

  async function beginImport(): Promise<void> {
    imported = "";
    try {
      const next = await call<ImportPreview>("begin_import_logins");
      if (next.needs_mapping) {
        roles = (next.headers ?? []).map(() => "ignore");
        preview = next;
        return;
      }
      if (next.accepted === 0) {
        await call("cancel_import_logins");
        preview = null;
        imported = "No logins were found in that file.";
        return;
      }
      preview = next;
    } catch (error) {
      report(error);
    }
  }

  function assign(index: number, role: string): void {
    roles = roles.map((current, position) => {
      if (position === index) {
        return role;
      }
      if (role !== "ignore" && current === role) {
        return "ignore";
      }
      return current;
    });
  }

  function chosen(role: string): number | null {
    const index = roles.indexOf(role);
    return index === -1 ? null : index;
  }

  async function applyMapping(): Promise<void> {
    try {
      const next = await call<ImportPreview>("map_import_logins", {
        mapping: {
          name: chosen("name"),
          url: chosen("url"),
          username: chosen("username"),
          password: chosen("password"),
          notes: chosen("notes"),
          otpauth: chosen("otpauth"),
          totp: chosen("totp"),
        },
      });
      roles = [];
      if (next.accepted === 0) {
        await call("cancel_import_logins");
        preview = null;
        imported = "No logins were found in that file.";
        return;
      }
      preview = next;
    } catch (error) {
      report(error);
    }
  }

  async function confirmImport(): Promise<void> {
    try {
      const result = await call<{ saved: number; skipped: number }>("commit_import_logins");
      preview = null;
      imported = `Saved ${result.saved}. Skipped ${result.skipped}. Delete the exported CSV from disk.`;
      await refresh();
    } catch (error) {
      report(error);
    }
  }

  async function cancelImport(): Promise<void> {
    try {
      await call("cancel_import_logins");
      preview = null;
      roles = [];
    } catch (error) {
      report(error);
    }
  }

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
    <div class="actions">
      <button type="button" onclick={() => void beginImport()}>Import</button>
      <button type="button" class="primary" onclick={add}><Icon name="plus" /> New</button>
    </div>
  </div>
  {#if preview?.needs_mapping}
    <div class="card">
      <p>Choose what each column is.</p>
      {#each preview.headers ?? [] as header (header.index)}
        <label class="row">
          <span>{header.name}</span>
          <select
            value={roles[header.index] ?? "ignore"}
            onchange={(event) => assign(header.index, event.currentTarget.value)}
          >
            <option value="ignore">Skip</option>
            <option value="name">Name</option>
            <option value="url">URL</option>
            <option value="username">Username</option>
            <option value="password">Password</option>
            <option value="notes">Notes</option>
            <option value="otpauth">One-time password link</option>
            <option value="totp">TOTP secret</option>
          </select>
        </label>
      {/each}
      <div class="actions">
        <button type="button" class="primary" disabled={!canMap} onclick={() => void applyMapping()}>Use these columns</button>
        <button type="button" onclick={() => void cancelImport()}>Cancel</button>
      </div>
    </div>
  {:else if preview}
    <div class="card">
      <p>{preview.source}: save {preview.accepted} {preview.accepted === 1 ? "login" : "logins"}. {preview.skipped} {preview.skipped === 1 ? "row" : "rows"} skipped.</p>
      <p class="hint">Delete the exported CSV after it is imported. It stays an ordinary file on disk.</p>
      <div class="actions">
        <button type="button" class="primary" onclick={() => void confirmImport()}>Save logins</button>
        <button type="button" onclick={() => void cancelImport()}>Cancel</button>
      </div>
    </div>
  {/if}
  {#if imported}<p class="hint">{imported}</p>{/if}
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
