import { blankEntry, type Entry, type EntrySummary, type EntryView } from "./types";

export type Screen = "login" | "setup" | "vault";
export type Pane = "entries" | "generator" | "settings";

export const vault = $state({
  generation: 0,
  screen: "login" as Screen,
  pane: "entries" as Pane,
  error: "",
  recovery: "",
  entries: [] as EntrySummary[],
  selected: null as string | null,
  view: null as EntryView | null,
  editing: false,
  draft: blankEntry(),
});

export function wipe(): void {
  vault.generation += 1;
  vault.screen = "login";
  vault.pane = "entries";
  vault.error = "";
  vault.recovery = "";
  vault.entries = [];
  vault.selected = null;
  vault.view = null;
  vault.editing = false;
  vault.draft = blankEntry();
}

export function report(error: unknown): void {
  vault.error = error instanceof Error ? error.message : "the Hushbox file could not be used";
}
