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
    const entry = {
      ...vault.draft,
      websites: split(websites),
      tags: split(tags),
      recovery_codes: recovery
        .split("\n")
        .map((line) => line.trim())
        .filter((line) => line.length > 0),
      totp: totpSecret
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

<form class="editor" onsubmit={save}>
  <label>
    Name
    <input type="text" autocomplete="off" spellcheck="false" required bind:value={vault.draft.name} />
  </label>
  <label>
    Username
    <input type="text" autocomplete="off" spellcheck="false" bind:value={vault.draft.username} />
  </label>
  <SecretInput label="Password" bind:value={vault.draft.password} />
  <SecretInput label="Notes" bind:value={vault.draft.notes} />
  <SecretInput label="TOTP secret" bind:value={totpSecret} />
  <SecretInput label="Recovery codes" bind:value={recovery} />
  <label>
    Websites
    <input type="text" autocomplete="off" spellcheck="false" bind:value={websites} />
  </label>
  <label>
    Tags
    <input type="text" autocomplete="off" spellcheck="false" bind:value={tags} />
  </label>
  <div class="actions">
    <button type="submit">Save</button>
    <button type="button" onclick={cancel}>Cancel</button>
  </div>
</form>
