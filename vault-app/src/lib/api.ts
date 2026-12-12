import { invoke } from "@tauri-apps/api/core";

import { vault, wipe } from "./state.svelte";
import type { BackupStatus } from "./types";

const LOCKED = "Hushbox is locked";

const WRITES = new Set([
  "save_entry",
  "delete_entry",
  "commit_import_logins",
  "import_attachment",
  "remove_attachment",
  "change_password",
  "commit_rotate_password",
  "commit_regenerate_recovery",
  "commit_rotate_recovery",
  "export_vault",
  "delete_old_backups",
  "set_backup_policy",
  "choose_backup_directory",
  "clear_backup_directory",
  "dismiss_backup_notice",
]);

export async function call<T>(command: string, args?: Record<string, unknown>): Promise<T> {
  try {
    const value = await invoke<T>(command, args);
    if (WRITES.has(command)) {
      void refreshBackup();
    }
    return value;
  } catch (error) {
    const message = typeof error === "string" ? error : "the Hushbox file could not be used";
    if (message === LOCKED) {
      wipe();
    }
    throw new Error(message);
  }
}

export async function refreshBackup(): Promise<void> {
  if (vault.screen !== "vault") {
    return;
  }
  try {
    const status = await invoke<BackupStatus>("backup_status");
    if (status && typeof status.enabled === "boolean") {
      vault.backup = status;
    }
  } catch (error) {
    const message = typeof error === "string" ? error : "";
    if (message === LOCKED) {
      wipe();
    }
  }
}

export async function ping(): Promise<void> {
  if (vault.screen !== "vault") {
    return;
  }
  await call("note_activity");
}
