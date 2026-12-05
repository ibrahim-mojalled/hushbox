import { invoke } from "@tauri-apps/api/core";

import { vault, wipe } from "./state.svelte";

const LOCKED = "Hushbox is locked";

export async function call<T>(command: string, args?: Record<string, unknown>): Promise<T> {
  try {
    return await invoke<T>(command, args);
  } catch (error) {
    const message = typeof error === "string" ? error : "the Hushbox file could not be used";
    if (message === LOCKED) {
      wipe();
    }
    throw new Error(message);
  }
}

export async function ping(): Promise<void> {
  if (vault.screen !== "vault") {
    return;
  }
  await call("note_activity");
}
