import { cleanup, fireEvent, render } from "@testing-library/svelte";
import { tick } from "svelte";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import App from "./App.svelte";
import SecretInput from "./lib/SecretInput.svelte";
import { vault, wipe } from "./lib/state.svelte";
import { blankEntry, type EntrySummary, type EntryView } from "./lib/types";

const tauri = vi.hoisted(() => ({
  listen: vi.fn(async (_name: string, _handler: () => void) => () => {}),
  invoke: vi.fn(async (_command: string, _args?: Record<string, unknown>) => undefined as unknown),
}));

vi.mock("@tauri-apps/api/event", () => ({ listen: tauri.listen }));
vi.mock("@tauri-apps/api/core", () => ({ invoke: tauri.invoke }));

const summary: EntrySummary = {
  id: "a".repeat(32),
  kind: "login",
  name: "Mail",
  username: "ada",
  websites: [],
  app: "",
  tags: [],
  favorite: false,
  updated_at: 1,
};

const view: EntryView = {
  id: summary.id,
  kind: "login",
  name: "Mail",
  username: "ada",
  websites: [],
  app: "",
  tags: [],
  favorite: false,
  created_at: 1,
  updated_at: 1,
  has_password: true,
  has_notes: true,
  has_totp: false,
  totp_digits: null,
  totp_period: null,
  recovery_code_count: 1,
  custom_fields: [],
  attachments: [],
};

function shownSecret(): string | null {
  return document.querySelector("p.secret")?.textContent ?? null;
}

describe("vault interface", () => {
  afterEach(() => {
    cleanup();
  });

  beforeEach(() => {
    wipe();
    tauri.listen.mockReset();
    tauri.invoke.mockReset();
    tauri.listen.mockImplementation(async () => () => {});
    tauri.invoke.mockImplementation(async (command: string) => {
      if (command === "reveal_field") {
        return "revealed-secret-value";
      }
      if (command === "list_entries") {
        return [summary];
      }
      if (command === "read_entry") {
        return view;
      }
      return undefined;
    });
  });

  it("wipes every visible secret when the vault locks", async () => {
    let onLock: (() => void) | undefined;
    tauri.listen.mockImplementation(async (_name: string, handler: () => void) => {
      onLock = handler;
      return () => {};
    });
    vault.screen = "vault";
    vault.pane = "entries";
    vault.error = "visible error";
    vault.recovery = "RECOVERY-KEY-SHOULD-NOT-REMAIN";
    vault.entries = [summary];
    vault.selected = summary.id;
    vault.view = view;
    vault.editing = false;
    vault.draft = { ...blankEntry(), password: "draft-secret-value", notes: "draft-note-value" };

    render(App);
    await vi.waitFor(() => {
      if (!onLock) {
        throw new Error("lock listener was not registered");
      }
    });
    const show = Array.from(document.querySelectorAll("button")).find(
      (button) => button.textContent === "Show password",
    );
    expect(show).toBeTruthy();
    await fireEvent.click(show as HTMLButtonElement);
    await vi.waitFor(() => {
      expect(shownSecret()).toBe("revealed-secret-value");
    });

    onLock?.();
    await tick();

    expect(vault.screen).toBe("login");
    expect(vault.pane).toBe("entries");
    expect(vault.error).toBe("");
    expect(vault.recovery).toBe("");
    expect(vault.entries).toEqual([]);
    expect(vault.selected).toBeNull();
    expect(vault.view).toBeNull();
    expect(vault.editing).toBe(false);
    expect(vault.draft.password).toBe("");
    expect(vault.draft.notes).toBe("");
    expect(document.body.textContent).not.toContain("revealed-secret-value");
    expect(document.body.textContent).not.toContain("RECOVERY-KEY-SHOULD-NOT-REMAIN");
    expect(document.body.textContent).not.toContain("draft-secret-value");
    expect(document.body.textContent).not.toContain("Mail");
    expect(tauri.invoke).toHaveBeenCalled();
  });

  it("masks a revealed field again after 15 seconds", async () => {
    vi.useFakeTimers();
    try {
      const { container } = render(SecretInput, {
        props: { label: "Password", value: "secret-value" },
      });
      const input = container.querySelector("input");
      expect(input?.getAttribute("type")).toBe("password");
      const show = Array.from(container.querySelectorAll("button")).find(
        (button) => button.textContent === "Show",
      );
      await fireEvent.click(show as HTMLButtonElement);
      expect(input?.getAttribute("type")).toBe("text");
      expect(input?.value).toBe("secret-value");
      await vi.advanceTimersByTimeAsync(14_999);
      expect(input?.getAttribute("type")).toBe("text");
      await vi.advanceTimersByTimeAsync(1);
      expect(input?.getAttribute("type")).toBe("password");
      expect(input?.value).toBe("secret-value");
    } finally {
      vi.useRealTimers();
    }
  });

  it("does not write localStorage, sessionStorage, or IndexedDB", async () => {
    const localWrites = vi.spyOn(Storage.prototype, "setItem");
    const opens: string[] = [];
    vi.stubGlobal("indexedDB", {
      open(name: string) {
        opens.push(name);
        throw new Error("indexedDB.open");
      },
    });
    try {
      const view = render(App);
      const input = view.container.querySelector("input");
      expect(input).toBeTruthy();
      await fireEvent.input(input as HTMLInputElement, { target: { value: "correct horse" } });
      const show = Array.from(view.container.querySelectorAll("button")).find(
        (button) => button.textContent === "Show",
      );
      await fireEvent.click(show as HTMLButtonElement);
      await fireEvent.click(view.getByRole("button", { name: "Create a new vault" }));
      expect(localWrites).not.toHaveBeenCalled();
      expect(opens).toEqual([]);
      expect(localStorage.length).toBe(0);
      expect(sessionStorage.length).toBe(0);
    } finally {
      localWrites.mockRestore();
      vi.unstubAllGlobals();
    }
  });
});
