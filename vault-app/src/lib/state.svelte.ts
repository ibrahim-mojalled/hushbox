import { blankEntry, type BackupStatus, type Entry, type EntrySummary, type EntryView } from "./types";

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
  backup: null as BackupStatus | null,
  backupFocus: false,
  backupNoticeHidden: false,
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
  vault.backup = null;
  vault.backupFocus = false;
  vault.backupNoticeHidden = false;
}

export function report(error: unknown): void {
  vault.error = error instanceof Error ? error.message : "the Hushbox file could not be used";
}
