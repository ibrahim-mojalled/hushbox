import { cleanup, fireEvent, render } from "@testing-library/svelte";
import { tick } from "svelte";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import App from "./App.svelte";
import SecretInput from "./lib/SecretInput.svelte";
import Settings from "./lib/Settings.svelte";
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
      if (command === "security_status") {
        return {
          version: "0.1.0",
          commit: "abc123",
          lines: [
            {
              name: "screen_lock",
              state: "clock-jump fallback",
              detail: "Screen lock does not lock the vault on this OS.",
            },
          ],
        };
      }
      if (command === "eula_accepted") {
        return true;
      }
      if (command === "license_text") {
        return "personal, non-commercial license";
      }
      if (command === "third_party_notices") {
        return "MIT\nApache-2.0";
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
    const show = await vi.waitFor(() => {
      const button = Array.from(document.querySelectorAll("button")).find(
        (item) => item.textContent === "Show password",
      );
      if (!button) {
        throw new Error("password control was not shown");
      }
      return button;
    });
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
      const show = Array.from(container.querySelectorAll("button")).find((button) =>
        button.textContent?.includes("Show"),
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

  it("shows the security status without a secret", async () => {
    const view = render(Settings);
    await vi.waitFor(() => {
      expect(document.body.textContent).toContain("Version 0.1.0");
    });
    expect(document.body.textContent).toContain("abc123");
    expect(document.body.textContent).toContain("Screen lock does not lock the vault on this OS.");
    expect(document.body.textContent).not.toContain("hushbox-selftest");
    expect(tauri.invoke).toHaveBeenCalledWith("security_status", undefined);
    await fireEvent.click(view.getByRole("button", { name: "License" }));
    await vi.waitFor(() => {
      expect(document.body.textContent).toContain("personal, non-commercial license");
    });
    await fireEvent.click(view.getByRole("button", { name: "Third-party notices" }));
    await vi.waitFor(() => {
      expect(document.body.textContent).toContain("Apache-2.0");
    });
    expect(document.body.textContent).not.toContain("personal, non-commercial license");
  });

  it("confirms the new recovery key before rotating", async () => {
    const recovery = "AAAA-BBBB-CCCC-DDDD-EEEE-FFFF-GGGG-HHHH-JJJJ-KKKK-LLLL-MMMM-NNNN-PPPP-QQQQ";
    tauri.invoke.mockImplementation(async (command: string) => {
      if (command === "security_status") {
        return {
          version: "0.1.0",
          commit: "abc123",
          lines: [],
        };
      }
      if (command === "begin_rotate_recovery") {
        return recovery;
      }
      return undefined;
    });
    const view = render(Settings);
    await vi.waitFor(() => {
      expect(document.body.textContent).toContain("Version 0.1.0");
    });
    await fireEvent.click(view.getByRole("button", { name: "Rotate and replace recovery key" }));
    await vi.waitFor(() => {
      expect(document.body.textContent).toContain("Type the last group to confirm");
    });
    expect(tauri.invoke).toHaveBeenCalledWith("begin_rotate_recovery", {
      current: "",
      keyFile: false,
    });
    expect(tauri.invoke.mock.calls.map((call) => call[0])).not.toContain("commit_rotate_recovery");
    await fireEvent.input(view.getByLabelText("Last group"), { target: { value: "QQQQ" } });
    await fireEvent.click(view.getByRole("button", { name: "Confirm recovery key" }));
    await vi.waitFor(() => {
      expect(tauri.invoke).toHaveBeenCalledWith("commit_rotate_recovery", {
        confirmation: "QQQQ",
      });
    });
  });

  it("confirms the new recovery key before changing the password and rotating", async () => {
    const recovery = "AAAA-BBBB-CCCC-DDDD-EEEE-FFFF-GGGG-HHHH-JJJJ-KKKK-LLLL-MMMM-NNNN-PPPP-QQQQ";
    tauri.invoke.mockImplementation(async (command: string) => {
      if (command === "security_status") {
        return { version: "0.1.0", commit: "abc123", lines: [] };
      }
      if (command === "begin_rotate_password") {
        return recovery;
      }
      return undefined;
    });
    const view = render(Settings);
    await vi.waitFor(() => {
      expect(document.body.textContent).toContain("Version 0.1.0");
    });
    await fireEvent.input(view.getByLabelText("New password"), {
      target: { value: "new-password-value" },
    });
    await fireEvent.click(view.getByRole("button", { name: "Rotate data key" }));
    await vi.waitFor(() => {
      expect(document.body.textContent).toContain("Type the last group to confirm");
    });
    expect(tauri.invoke.mock.calls.map((call) => call[0])).not.toContain("commit_rotate_password");
    await fireEvent.input(view.getByLabelText("Last group"), { target: { value: "QQQQ" } });
    await fireEvent.click(view.getByRole("button", { name: "Confirm recovery key" }));
    await vi.waitFor(() => {
      expect(tauri.invoke).toHaveBeenCalledWith("commit_rotate_password", {
        confirmation: "QQQQ",
      });
    });
  });

  it("confirms the new recovery key before replacing it", async () => {
    const recovery = "AAAA-BBBB-CCCC-DDDD-EEEE-FFFF-GGGG-HHHH-JJJJ-KKKK-LLLL-MMMM-NNNN-PPPP-QQQQ";
    tauri.invoke.mockImplementation(async (command: string) => {
      if (command === "security_status") {
        return { version: "0.1.0", commit: "abc123", lines: [] };
      }
      if (command === "begin_regenerate_recovery") {
        return recovery;
      }
      return undefined;
    });
    const view = render(Settings);
    await vi.waitFor(() => {
      expect(document.body.textContent).toContain("Version 0.1.0");
    });
    await fireEvent.click(view.getByRole("button", { name: "New recovery key" }));
    await vi.waitFor(() => {
      expect(document.body.textContent).toContain("Type the last group to confirm");
    });
    expect(tauri.invoke.mock.calls.map((call) => call[0])).not.toContain(
      "commit_regenerate_recovery",
    );
    await fireEvent.input(view.getByLabelText("Last group"), { target: { value: "QQQQ" } });
    await fireEvent.click(view.getByRole("button", { name: "Confirm recovery key" }));
    await vi.waitFor(() => {
      expect(tauri.invoke).toHaveBeenCalledWith("commit_regenerate_recovery", {
        confirmation: "QQQQ",
      });
    });
  });

  it("requires the license before a vault can be created", async () => {
    tauri.invoke.mockImplementation(async (command: string) => {
      if (command === "eula_accepted") {
        return false;
      }
      if (command === "license_text") {
        return "personal, non-commercial license";
      }
      return undefined;
    });
    const view = render(App);
    const button = await vi.waitFor(() => view.getByRole("button", { name: "Continue" }));
    expect(document.body.textContent).toContain("personal, non-commercial license");
    expect(view.container.querySelector("input[type='password']")).toBeNull();
    expect((button as HTMLButtonElement).disabled).toBe(true);
    await fireEvent.click(view.getByRole("checkbox"));
    expect((button as HTMLButtonElement).disabled).toBe(false);
    await fireEvent.click(button);
    expect(tauri.invoke).toHaveBeenCalledWith("accept_eula", undefined);
    await vi.waitFor(() => {
      expect(document.body.textContent).toContain("Create a new Hushbox");
    });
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
      const input = await vi.waitFor(() => {
        const field = view.container.querySelector("input");
        if (!field) {
          throw new Error("the login form was not shown");
        }
        return field;
      });
      await fireEvent.input(input as HTMLInputElement, { target: { value: "correct horse" } });
      const show = Array.from(view.container.querySelectorAll("button")).find((button) =>
        button.textContent?.includes("Show"),
      );
      await fireEvent.click(show as HTMLButtonElement);
      await fireEvent.click(view.getByRole("button", { name: "Create a new Hushbox" }));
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
