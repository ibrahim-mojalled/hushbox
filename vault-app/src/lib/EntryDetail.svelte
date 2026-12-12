<script lang="ts">
  import { call } from "./api";
  import { report, vault } from "./state.svelte";
  import type { EntryView, SecretField, TotpCode } from "./types";

  let revealed = $state("");
  let code = $state("");
  let shown = $state<"password" | "notes" | "code" | null>(null);
  let timer: ReturnType<typeof setTimeout> | undefined;

  function clearShown(): void {
    revealed = "";
    code = "";
    shown = null;
    clearTimeout(timer);
  }

  $effect(() => {
    vault.generation;
    vault.selected;
    clearShown();
  });

  function showForAMoment(text: string, which: "password" | "notes" | "code"): void {
    revealed = text;
    shown = which;
    if (which !== "code") {
      code = "";
    }
    clearTimeout(timer);
    timer = setTimeout(() => {
      clearShown();
    }, 15_000);
  }

  async function reveal(which: "password" | "notes"): Promise<void> {
    if (!vault.view) return;
    if (shown === which) {
      clearShown();
      return;
    }
    const field: SecretField = { field: which };
    try {
      showForAMoment(await call<string>("reveal_field", { id: vault.view.id, field }), which);
    } catch (error) {
      report(error);
    }
  }

  async function copy(field: SecretField): Promise<void> {
    if (!vault.view) return;
    try {
      await call("copy_field", { id: vault.view.id, field });
    } catch (error) {
      report(error);
    }
  }

  async function showCode(): Promise<void> {
    if (!vault.view) return;
    if (shown === "code") {
      clearShown();
      return;
    }
    try {
      const totp = await call<TotpCode>("entry_totp", {
        id: vault.view.id,
        unixTime: Math.floor(Date.now() / 1000),
      });
      code = `${totp.code} (${totp.seconds_remaining}s)`;
      showForAMoment(code, "code");
    } catch (error) {
      report(error);
    }
  }

  function close(): void {
    clearShown();
    vault.view = null;
    vault.selected = null;
    vault.editing = false;
  }

  async function edit(view: EntryView): Promise<void> {
    const started = vault.generation;
    const draft = {
      id: view.id,
      kind: view.kind,
      name: view.name,
      username: view.username,
      password: "",
      websites: view.websites,
      app: view.app,
      totp: null,
      recovery_codes: [] as string[],
      notes: "",
      custom_fields: view.custom_fields.map((field) => ({
        label: field.label,
        value: field.hidden ? "" : (field.value ?? ""),
        hidden: field.hidden,
      })),
      attachments: view.attachments,
      tags: view.tags,
      favorite: view.favorite,
      created_at: view.created_at,
      updated_at: view.updated_at,
    };
    try {
      if (view.has_password) {
        draft.password = await call("reveal_field", { id: view.id, field: { field: "password" } });
      }
      if (view.has_notes) {
        draft.notes = await call("reveal_field", { id: view.id, field: { field: "notes" } });
      }
      if (view.has_totp) {
        const secret = await call<string>("reveal_field", {
          id: view.id,
          field: { field: "totp_secret" },
        });
        draft.totp = {
          secret,
          algorithm: "sha1",
          digits: view.totp_digits ?? 6,
          period: view.totp_period ?? 30,
          issuer: null,
          account: view.username || view.name,
        };
      }
      for (let index = 0; index < view.recovery_code_count; index += 1) {
        draft.recovery_codes.push(
          await call("reveal_field", { id: view.id, field: { field: "recovery_code", index } }),
        );
      }
      for (let index = 0; index < view.custom_fields.length; index += 1) {
        if (view.custom_fields[index]?.hidden) {
          const field = draft.custom_fields[index];
          if (field) {
            field.value = await call("reveal_field", {
              id: view.id,
              field: { field: "custom", index },
            });
          }
        }
      }
    } catch (error) {
      report(error);
      return;
    }
    if (vault.generation !== started) {
      return;
    }
    vault.draft = draft;
    vault.editing = true;
  }

  async function remove(): Promise<void> {
    if (!vault.view) return;
    try {
      await call("delete_entry", { id: vault.view.id });
      vault.view = null;
      vault.selected = null;
      vault.entries = await call("list_entries");
    } catch (error) {
      report(error);
    }
  }

  async function attach(): Promise<void> {
    if (!vault.view) return;
    try {
      await call("import_attachment", { entryId: vault.view.id });
      vault.view = await call("read_entry", { id: vault.view.id });
    } catch (error) {
      report(error);
    }
  }

  async function download(blobId: string): Promise<void> {
    if (!confirm("This writes the attachment as a normal file on disk.")) return;
    try {
      await call("export_attachment", { blobId });
    } catch (error) {
      report(error);
    }
  }

  async function detach(blobId: string): Promise<void> {
    if (!vault.view) return;
    try {
      await call("remove_attachment", { entryId: vault.view.id, blobId });
      vault.view = await call("read_entry", { id: vault.view.id });
    } catch (error) {
      report(error);
    }
  }
</script>

{#if vault.view}
  <article class="detail">
    <header class="detail-head">
      <div>
        <h2>{vault.view.name}</h2>
        {#if vault.view.kind === "login" && vault.view.username}<p class="muted">{vault.view.username}</p>{/if}
      </div>
      <div class="actions">
        <button type="button" onclick={() => vault.view && edit(vault.view)}>Edit</button>
        <button type="button" class="danger" onclick={remove}>Delete</button>
        <button type="button" onclick={close}>Close</button>
      </div>
    </header>
    {#if vault.view.tags.length}
      <div class="tags">
        {#each vault.view.tags as tag (tag)}
          <span class="tag">{tag}</span>
        {/each}
      </div>
    {/if}
    <section class="card">
      {#if vault.view.kind === "login"}
        {#if vault.view.username}
          <p class="muted">Username</p>
          <p>{vault.view.username}</p>
        {/if}
        {#if vault.view.websites.length}
          <p class="muted">Websites</p>
          <p>{vault.view.websites.join(", ")}</p>
        {/if}
        {#if vault.view.app}
          <p class="muted">App</p>
          <p>{vault.view.app}</p>
        {/if}
      {:else if vault.view.kind === "file"}
        <p class="muted">File</p>
        {#if !vault.view.attachments.length}
          <p>No file attached yet.</p>
        {/if}
      {/if}
      {#if revealed}
        <p class="muted">Shown secret <span class="tag">Hides after 15 s</span></p>
        <p class="secret">{revealed}</p>
      {/if}
      <div class="actions">
        {#if vault.view.kind === "login" && vault.view.has_password}
          <button type="button" onclick={() => reveal("password")}>{shown === "password" ? "Hide password" : "Show password"}</button>
          <button type="button" onclick={() => copy({ field: "password" })}>Copy password</button>
        {/if}
        {#if vault.view.kind === "login" && vault.view.has_totp}
          <button type="button" onclick={showCode}>{shown === "code" ? "Hide code" : "Show code"}</button>
        {/if}
        {#if vault.view.has_notes}
          <button type="button" onclick={() => reveal("notes")}>{shown === "notes" ? (vault.view.kind === "file" ? "Hide description" : "Hide notes") : (vault.view.kind === "file" ? "Show description" : "Show notes")}</button>
        {/if}
        {#if vault.view.kind === "file" || vault.view.attachments.length}
          <button type="button" onclick={attach}>Attach a file</button>
        {/if}
      </div>
    </section>
    {#if vault.view.attachments.length}
      <ul>
        {#each vault.view.attachments as file (file.blob_id)}
          <li>
            {file.filename}
            <button type="button" onclick={() => download(file.blob_id)}>Export</button>
            <button type="button" onclick={() => detach(file.blob_id)}>Remove</button>
          </li>
        {/each}
      </ul>
    {/if}
  </article>
{:else}
  <div class="detail">
    <p class="muted">Select an entry, or create one.</p>
  </div>
{/if}
