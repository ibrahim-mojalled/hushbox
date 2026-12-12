<script lang="ts">
  import { call } from "./api";
  import SecretInput from "./SecretInput.svelte";
  import { report, vault } from "./state.svelte";
  import { blankEntry } from "./types";

  let websites = $state(vault.draft.websites.join(", "));
  let tags = $state(vault.draft.tags.join(", "));
  let totpSecret = $state(vault.draft.totp?.secret ?? "");
  let recovery = $state(vault.draft.recovery_codes.join("\n"));
  let seen = vault.generation;

  $effect(() => {
    if (vault.generation === seen) {
      return;
    }
    seen = vault.generation;
    websites = "";
    tags = "";
    totpSecret = "";
    recovery = "";
  });

  function split(value: string): string[] {
    return value
      .split(",")
      .map((part) => part.trim())
      .filter((part) => part.length > 0);
  }

  async function save(event: SubmitEvent): Promise<void> {
    event.preventDefault();
    vault.error = "";
    const kind = vault.draft.kind;
    const login = kind === "login";
    const entry = {
      ...vault.draft,
      username: login ? vault.draft.username : "",
      password: login ? vault.draft.password : "",
      websites: login ? split(websites) : [],
      app: login ? vault.draft.app : "",
      tags: split(tags),
      recovery_codes: login
        ? recovery
            .split("\n")
            .map((line) => line.trim())
            .filter((line) => line.length > 0)
        : [],
      totp:
        login && totpSecret
          ? {
              secret: totpSecret,
              algorithm: vault.draft.totp?.algorithm ?? "sha1",
              digits: vault.draft.totp?.digits ?? 6,
              period: vault.draft.totp?.period ?? 30,
              issuer: vault.draft.totp?.issuer ?? null,
              account: vault.draft.totp?.account || vault.draft.name,
            }
          : null,
    };
    try {
      const id = await call<string>("save_entry", { entry });
      vault.editing = false;
      vault.draft = blankEntry();
      totpSecret = "";
      recovery = "";
      vault.entries = await call("list_entries");
      vault.selected = id;
      vault.view = await call("read_entry", { id });
    } catch (error) {
      report(error);
    }
  }

  function cancel(): void {
    vault.editing = false;
    vault.draft = blankEntry();
    totpSecret = "";
    recovery = "";
  }
</script>

<form class="editor detail" onsubmit={save}>
  <h2>
    {vault.draft.id ? "Edit" : "New"}
    {vault.draft.kind === "note" ? "note" : vault.draft.kind === "file" ? "file" : "login"}
  </h2>
  <label>
    Kind
    <select bind:value={vault.draft.kind}>
      <option value="login">Login</option>
      <option value="note">Note</option>
      <option value="file">File</option>
    </select>
  </label>
  <label>
    Name
    <input type="text" autocomplete="off" spellcheck="false" required bind:value={vault.draft.name} />
  </label>
  {#if vault.draft.kind === "login"}
    <label>
      Username
      <input type="text" autocomplete="off" spellcheck="false" bind:value={vault.draft.username} />
    </label>
    <SecretInput label="Password" bind:value={vault.draft.password} />
    <label>
      Websites
      <input type="text" autocomplete="off" spellcheck="false" placeholder="Comma separated" bind:value={websites} />
    </label>
    <SecretInput label="TOTP secret" bind:value={totpSecret} />
    <SecretInput label="Recovery codes" bind:value={recovery} />
    <SecretInput label="Notes" bind:value={vault.draft.notes} />
  {:else if vault.draft.kind === "note"}
    <label>
      Notes
      <textarea autocomplete="off" spellcheck="false" rows="8" bind:value={vault.draft.notes}></textarea>
    </label>
  {:else}
    <p class="hint">Save this item, then attach a file from its page.</p>
    <label>
      Description
      <textarea autocomplete="off" spellcheck="false" rows="4" bind:value={vault.draft.notes}></textarea>
    </label>
  {/if}
  <label>
    Groups
    <input type="text" autocomplete="off" spellcheck="false" placeholder="Work, Banking" bind:value={tags} />
  </label>
  <p class="hint">Comma separated. Each name is a group in the sidebar. An item can be in more than one.</p>
  <label class="check">
    <input type="checkbox" bind:checked={vault.draft.favorite} />
    Favorite
  </label>
  <div class="actions">
    <button type="submit" class="primary">Save</button>
    <button type="button" class="quiet" onclick={cancel}>Cancel</button>
  </div>
</form>
