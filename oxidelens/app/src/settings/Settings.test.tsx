import { readFileSync } from "node:fs";
import { act, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";
import * as dialogs from "../dialogs";
import { mockCall } from "../mock/backend";
import { callsOf, emitEvent, overrideCommand } from "../test/backend";
import Shell from "../shell/Shell";
import type { Settings as SettingsData } from "../contract/generated/Settings";

vi.mock("../dialogs", () => ({
  pickNewCasePath: vi.fn(),
  pickCaseFile: vi.fn(),
  pickRunFolder: vi.fn(),
  pickCsvFile: vi.fn(),
  pickSuiteBinary: vi.fn(),
  pickConfigFile: vi.fn(),
  pickConfigSavePath: vi.fn(),
}));

const root = document.documentElement;
beforeEach(() => {
  localStorage.clear();
  root.setAttribute("data-theme", "dark");
  root.style.removeProperty("--row-h");
  root.style.removeProperty("--cell-size");
  vi.mocked(dialogs.pickCsvFile).mockReset();
  vi.mocked(dialogs.pickSuiteBinary).mockReset();
  vi.mocked(dialogs.pickConfigFile).mockReset();
  vi.mocked(dialogs.pickConfigSavePath).mockReset();
  // jsdom has no layout; the grid's scroller needs a size to draw rows.
  Object.defineProperty(HTMLElement.prototype, "offsetHeight", { configurable: true, get: () => 440 });
  Object.defineProperty(HTMLElement.prototype, "offsetWidth", { configurable: true, get: () => 1200 });
});

/** Holds the first `settings_update` until `release()`; later ones go straight to the mock backend. */
function holdFirstWrite() {
  let release!: () => void;
  const gate = new Promise<void>((r) => (release = r));
  let first = true;
  overrideCommand("settings_update", async (args) => {
    if (first) {
      first = false;
      await gate;
    }
    return mockCall("settings_update", args);
  });
  return release;
}

async function openSettings() {
  const user = userEvent.setup();
  render(<Shell />);
  await user.click(await screen.findByRole("button", { name: /^\/cases\/acme\.case\.duckdb$/ }));
  await screen.findByRole("tab", { name: "Overview" });
  const gear = screen.getByRole("button", { name: "Settings" });
  await user.click(gear);
  const dialog = await screen.findByRole("dialog", { name: "Settings" });
  return { user, gear, dialog };
}

const lastSent = () => {
  const calls = callsOf("settings_update");
  return (calls[calls.length - 1].args as { settings: Record<string, unknown> }).settings;
};

describe("settings dialog", () => {
  it("theme_toggle_sets_data_theme_and_persists", async () => {
    const { user } = await openSettings();
    await user.click(screen.getByRole("radio", { name: "Light" }));
    expect(root.getAttribute("data-theme")).toBe("light");
    await waitFor(() => expect(callsOf("settings_update")).toHaveLength(1));
    expect(lastSent().theme).toBe("light");
    await user.click(screen.getByRole("radio", { name: "Dark" }));
    expect(root.getAttribute("data-theme")).toBe("dark");
    await waitFor(() => expect(lastSent().theme).toBe("dark"));
  });

  it("font_size_scales_rows", async () => {
    const { user, dialog } = await openSettings();
    // A dataset grid behind the dialog: its virtual rows follow the font size, not a fixed 22 px.
    await user.click(within(screen.getByRole("complementary", { name: "Case" })).getByRole("button", { name: /mock_events/ }));
    const metrics = async (rowH: number) => {
      const el = await waitFor(() => {
        const found = document.querySelector<HTMLElement>(".grid-body");
        expect(found).not.toBeNull();
        expect(found!.querySelectorAll(".grid-row").length).toBeGreaterThan(1);
        expect(parseFloat(found!.style.height) % rowH).toBe(0);
        return found!;
      });
      const second = el.querySelectorAll<HTMLElement>(".grid-row")[1];
      return { total: parseFloat(el.style.height), secondTop: second.style.transform, rowHeight: second.style.height };
    };
    const size = screen.getByRole("combobox", { name: "Cell font size" });
    expect(root.style.getPropertyValue("--row-h")).toBe("22px");
    const at12 = await metrics(22);
    expect(at12.rowHeight).toBe("22px");
    expect(at12.secondTop).toBe("translateY(22px)");

    await user.selectOptions(size, "16");
    expect(root.style.getPropertyValue("--cell-size")).toBe("16px");
    expect(root.style.getPropertyValue("--row-h")).toBe("26px");
    await waitFor(() => expect(lastSent().font_size).toBe(16));
    await waitFor(() => expect(document.querySelector<HTMLElement>(".grid-row")!.style.height).toBe("26px"));
    const at16 = await metrics(26);
    expect(at16.secondTop).toBe("translateY(26px)");
    expect(at16.total * 22).toBe(at12.total * 26);

    await user.selectOptions(size, "10");
    expect(root.style.getPropertyValue("--row-h")).toBe("20px");
    expect(dialog).toBeInTheDocument();
  });

  it("analyst_name_is_saved_and_rejected_names_show_the_reason", async () => {
    const { user, dialog } = await openSettings();
    const field = screen.getByRole("textbox", { name: "Analyst name" });
    expect(field).toHaveValue("analyst01");
    expect(dialog).toHaveTextContent("analyst:analyst01");

    await user.clear(field);
    await user.type(field, "jdoe");
    await user.click(screen.getByRole("button", { name: "Save name" }));
    await waitFor(() => expect(lastSent().analyst).toBe("jdoe"));
    await waitFor(() => expect(dialog).toHaveTextContent("analyst:jdoe"));
    expect(screen.queryByRole("alert")).toBeNull();

    // A refusal is shown next to the field, through displaySafe, and the file keeps the old name.
    overrideCommand("settings_update", () => {
      throw { code: "invalid", message: "analyst name is not valid‮" };
    });
    await user.clear(field);
    await user.type(field, "bad name");
    await user.click(screen.getByRole("button", { name: "Save name" }));
    const alert = await screen.findByRole("alert");
    expect(alert).toHaveTextContent("analyst name is not valid\\u{202E}");
    expect(dialog).toHaveTextContent("analyst:jdoe");
  });

  it("a_refused_name_does_not_drop_a_plain_change_queued_beside_it", async () => {
    const { user } = await openSettings();
    const release = holdFirstWrite();
    await user.click(screen.getByRole("radio", { name: "Light" })); // write 1, held
    const field = screen.getByRole("textbox", { name: "Analyst name" });
    await user.clear(field);
    await user.type(field, "bad name");
    await user.click(screen.getByRole("button", { name: "Save name" })); // queued behind it, alone
    await user.click(screen.getByRole("checkbox", { name: "Show the histogram" })); // a plain entry after it
    release();
    const alert = await screen.findByRole("alert");
    expect(alert).toHaveTextContent("an analyst name is 1 to 64 characters");
    await waitFor(() => expect(callsOf("settings_update")).toHaveLength(3));
    const sent = callsOf("settings_update").map((c) => (c.args as { settings: { theme: string; histogram: boolean; analyst: string | null } }).settings);
    expect(sent[0].theme).toBe("light");
    expect(sent[1].analyst).toBe("bad name");
    expect(sent[2]).toMatchObject({ theme: "light", histogram: false, analyst: "analyst01" });
    expect(screen.queryByText(/^invalid:/)).toBeNull(); // not also reported as a global error
  });

  it("a_refused_settings_write_restores_the_confirmed_settings", async () => {
    const { user } = await openSettings();
    overrideCommand("settings_update", () => {
      throw { code: "io", message: "the settings file is read-only" };
    });
    const light = screen.getByRole("radio", { name: "Light" });
    await user.click(light); // shown at once
    await waitFor(() => expect(callsOf("settings_update")).toHaveLength(1));
    await waitFor(() => expect(light).not.toBeChecked()); // the file kept the old theme, so does the window
    expect(screen.getByRole("radio", { name: "Dark" })).toBeChecked();
    expect(root.getAttribute("data-theme")).toBe("dark");
  });

  it("queued_name_saves_each_get_their_own_writes_outcome", async () => {
    const { user, dialog } = await openSettings();
    const release = holdFirstWrite();
    await user.click(screen.getByRole("radio", { name: "Light" }));
    const field = screen.getByRole("textbox", { name: "Analyst name" });
    await user.clear(field);
    await user.type(field, "alice");
    await user.click(screen.getByRole("button", { name: "Save name" }));
    await user.clear(field);
    await user.type(field, "bad name");
    await user.click(screen.getByRole("button", { name: "Save name" }));
    release();
    await screen.findByRole("alert");
    await waitFor(() => expect(callsOf("settings_update")).toHaveLength(3));
    expect(dialog).toHaveTextContent("analyst:alice"); // alice's write stood; the refused one dropped only itself
    const names = callsOf("settings_update").map((c) => (c.args as { settings: { analyst: string | null } }).settings.analyst);
    expect(names).toEqual(["analyst01", "alice", "bad name"]);
  });

  it("only_the_latest_name_save_decides_the_alert", async () => {
    const { user, dialog } = await openSettings();
    const release = holdFirstWrite();
    await user.click(screen.getByRole("radio", { name: "Light" }));
    const field = screen.getByRole("textbox", { name: "Analyst name" });
    await user.clear(field);
    await user.type(field, "bad name");
    await user.click(screen.getByRole("button", { name: "Save name" }));
    await user.clear(field);
    await user.type(field, "carol");
    await user.click(screen.getByRole("button", { name: "Save name" }));
    release();
    await waitFor(() => expect(dialog).toHaveTextContent("analyst:carol"));
    await waitFor(() => expect(callsOf("settings_update")).toHaveLength(3));
    await new Promise((r) => setTimeout(r, 50));
    expect(screen.queryByRole("alert")).toBeNull();
    expect(field).not.toHaveAttribute("aria-invalid", "true");
  });

  it("the_mock_refuses_a_name_with_a_trailing_newline", async () => {
    const { mockCall: call } = await import("../mock/backend");
    const s = (await call("settings_get", {})) as { settings: Record<string, unknown> };
    await expect(call("settings_update", { settings: { ...s.settings, analyst: "alice\n" } })).rejects.toMatchObject({ code: "invalid" });
  });

  it("the_name_is_sent_as_typed_and_the_backends_reason_is_shown", async () => {
    const { user } = await openSettings();
    const field = screen.getByRole("textbox", { name: "Analyst name" });
    for (const typed of [" jdoe ", "a".repeat(65)]) {
      await user.clear(field);
      await user.type(field, typed);
      await user.click(screen.getByRole("button", { name: "Save name" }));
      await waitFor(() => expect(lastSent().analyst).toBe(typed));
      expect(await screen.findByRole("alert")).toHaveTextContent("1 to 64 characters");
      await user.clear(field);
      await user.type(field, "ok");
      await user.click(screen.getByRole("button", { name: "Save name" }));
      await waitFor(() => expect(screen.queryByRole("alert")).toBeNull());
    }
  });

  it("an_empty_analyst_name_clears_it", async () => {
    const { user } = await openSettings();
    await user.clear(screen.getByRole("textbox", { name: "Analyst name" }));
    await user.click(screen.getByRole("button", { name: "Save name" }));
    await waitFor(() => expect(lastSent().analyst).toBeNull());
  });

  it("the_histogram_switch_is_written", async () => {
    const { user } = await openSettings();
    const box = screen.getByRole("checkbox", { name: "Show the histogram" });
    expect(box).toBeChecked();
    await user.click(box);
    await waitFor(() => expect(lastSent().histogram).toBe(false));
  });

  it("forget_recent_cases_calls_recent_clear_not_the_settings_queue", async () => {
    const { user } = await openSettings();
    const forget = screen.getByRole("button", { name: "Forget recent cases" });
    await user.click(forget);
    // The recent list is the backend's: emptied by its own command, never by a whole-settings write.
    await waitFor(() => expect(callsOf("recent_clear")).toHaveLength(1));
    expect(callsOf("recent_clear")[0].args ?? {}).toEqual({});
    expect(callsOf("settings_update")).toHaveLength(0);
    await waitFor(() => expect(forget).toBeDisabled());
    const reply = await mockCall<{ settings: { recent: string[] } }>("settings_get");
    expect(reply.settings.recent).toEqual([]);
  });

  it("a_write_answered_before_the_forget_but_delivered_after_does_not_bring_the_case_back", async () => {
    // The backend answers the histogram write (with the old recent list), then the forget; the write's
    // reply reaches the window last.
    let release!: () => void;
    const gate = new Promise<void>((r) => (release = r));
    let delivered = false;
    overrideCommand("settings_update", async (args) => {
      const reply = await mockCall("settings_update", args);
      await gate;
      delivered = true;
      return reply;
    });
    const { user } = await openSettings();
    const forget = screen.getByRole("button", { name: "Forget recent cases" });
    await user.click(screen.getByRole("checkbox", { name: "Show the histogram" }));
    await waitFor(() => expect(callsOf("settings_update")).toHaveLength(1));
    await user.click(forget);
    await waitFor(() => expect(forget).toBeDisabled());
    release();
    await waitFor(() => expect(delivered).toBe(true));
    await new Promise((r) => setTimeout(r, 50));
    expect(forget).toBeDisabled();
    expect(screen.getByRole("checkbox", { name: "Show the histogram" })).not.toBeChecked();
  });

  it("focus_moves_in_returns_to_the_gear_and_escape_closes", async () => {
    const { user, gear, dialog } = await openSettings();
    expect(dialog.contains(document.activeElement)).toBe(true);
    await user.keyboard("{Escape}");
    expect(screen.queryByRole("dialog", { name: "Settings" })).toBeNull();
    expect(document.activeElement).toBe(gear);
  });
});

/** Puts `processing` into the mock's settings file before the window reads it. */
async function presetProcessing(processing: Partial<SettingsData["processing"]>) {
  const s = await mockCall<{ settings: SettingsData }>("settings_get");
  await mockCall("settings_update", { settings: { ...s.settings, processing: { ...s.settings.processing, ...processing } } });
}

const lastProcessing = () => lastSent().processing as SettingsData["processing"];
const configArgs = () => callsOf("processing_check_config").map((c) => c.args as { binary: string; config: string; profile: string | null });

describe("settings: processing", () => {
  it("binary_check_shows_version_or_too_old", async () => {
    const { user } = await openSettings();
    const binary = screen.getByRole("textbox", { name: "TriageSuite binary" });
    const status = screen.getByRole("status", { name: "Binary check" });
    expect(callsOf("processing_check_binary")).toHaveLength(0); // nothing configured, nothing checked
    await user.type(binary, "/tools/TriageSuite");
    // Typed text is saved and checked once it settles, not per keystroke.
    await waitFor(() => expect(status).toHaveTextContent("TriageSuite 0.3.0-mock"), { timeout: 3000 });
    expect(lastProcessing().binary).toBe("/tools/TriageSuite");
    expect(callsOf("processing_check_binary").map((c) => c.args)).toEqual([{ path: "/tools/TriageSuite" }]);

    // Too old: the backend's copy, shown as it is (through displaySafe), with no version.
    const tooOld = "TriageSuite at /tools/TriageSuite is too old for this OxideLens; rebuild it";
    overrideCommand("processing_check_binary", () => ({ ok: false, version: "0.1.0", protocol: 0, message: tooOld + "\u202e" }));
    await user.click(screen.getByRole("button", { name: "Check TriageSuite binary" }));
    await waitFor(() => expect(status).toHaveTextContent(tooOld + "\\u{202E}"));
    expect(status).not.toHaveTextContent("TriageSuite 0.1.0");
    expect(callsOf("processing_check_binary")).toHaveLength(2);

    // A binary that cannot be asked at all: the command's own refusal.
    overrideCommand("processing_check_binary", () => {
      throw { code: "invalid", message: "the TriageSuite binary path is 1 to 4096 characters" };
    });
    await user.click(screen.getByRole("button", { name: "Check TriageSuite binary" }));
    await waitFor(() => expect(status).toHaveTextContent("1 to 4096 characters"));
  });

  it("config_check_lists_errors_and_warnings_inline", async () => {
    await presetProcessing({ binary: "/tools/TriageSuite", config: "/mock/triage.toml" });
    overrideCommand("processing_check_config", (a) => ({
      config: (a as { config: string }).config, profile: null, profiles: ["quick"], tools: [],
      findings: [
        { severity: "error", code: "threads_zero", tool: "hayabusa", key: "threads", message: "threads = 0 is passed through as --threads 0" },
        { severity: "warning", code: "rules_old", tool: "hayabusa", key: "rules", message: "the rules are 400 days old\u202e" },
        { severity: "info", code: "tool_version", tool: "takajo", key: null, message: "takajo 2.8.0" },
        { severity: "unknown", code: "from_the_future", tool: null, key: null, message: "a finding this build does not know" },
      ],
    }));
    await openSettings();
    const list = await screen.findByRole("list", { name: "Config findings" });
    const items = await waitFor(() => {
      const found = within(list).getAllByRole("listitem");
      expect(found).toHaveLength(4);
      return found;
    });
    expect(items[0]).toHaveTextContent("Error");
    expect(items[0]).toHaveTextContent("threads = 0 is passed through as --threads 0");
    expect(items[0]).toHaveTextContent("hayabusa.threads");
    expect(items[0]).toHaveClass("is-error");
    expect(items[1]).toHaveTextContent("Warning");
    expect(items[1]).toHaveTextContent("the rules are 400 days old\\u{202E}");
    expect(items[1]).toHaveClass("is-warning");
    expect(items[2]).toHaveClass("is-info");
    expect(items[3]).toHaveClass("is-unknown");
    expect(items[3]).not.toHaveTextContent(/Error|Warning/);
    const status = screen.getByRole("status", { name: "Config check" });
    expect(status).toHaveTextContent("1 error, 1 warning");

    // A clean config says so, and lists nothing.
    overrideCommand("processing_check_config", () => ({ config: "/mock/triage.toml", profile: null, profiles: [], findings: [], tools: [] }));
    await userEvent.setup().click(screen.getByRole("button", { name: "Check config" }));
    await waitFor(() => expect(status).toHaveTextContent("No problems found"));
    expect(screen.queryByRole("list", { name: "Config findings" })).toBeNull();
  });

  it("changing_binary_config_or_profile_rechecks", async () => {
    await presetProcessing({ binary: "/tools/TriageSuite", config: "/mock/triage.toml" });
    const { user } = await openSettings();
    await waitFor(() => expect(configArgs()).toEqual([{ binary: "/tools/TriageSuite", config: "/mock/triage.toml", profile: null }]));
    expect(callsOf("processing_check_binary")).toHaveLength(1);

    // The profile picker offers the TOML's profiles; choosing one saves it and checks the config under it.
    const profile = screen.getByRole("combobox", { name: "Default profile" });
    await waitFor(() => expect(within(profile).getByRole("option", { name: "quick" })).toBeInTheDocument());
    await user.selectOptions(profile, "quick");
    await waitFor(() => expect(configArgs()).toHaveLength(2));
    expect(configArgs()[1]).toEqual({ binary: "/tools/TriageSuite", config: "/mock/triage.toml", profile: "quick" });
    await waitFor(() => expect(lastProcessing().profile).toBe("quick"));
    expect(callsOf("processing_check_binary")).toHaveLength(1); // the binary did not change

    // A typed config path: one check once it settles, not one per keystroke.
    const config = screen.getByRole("textbox", { name: "Config (TOML)" });
    await user.clear(config);
    await user.type(config, "/cases/acme.toml");
    await waitFor(() => expect(configArgs()).toHaveLength(3), { timeout: 3000 });
    expect(configArgs()[2]).toEqual({ binary: "/tools/TriageSuite", config: "/cases/acme.toml", profile: "quick" });
    expect(lastProcessing().config).toBe("/cases/acme.toml");
    await new Promise((r) => setTimeout(r, 700));
    expect(configArgs()).toHaveLength(3);

    // A binary chosen with the picker: the binary is checked, and the config again with it.
    vi.mocked(dialogs.pickSuiteBinary).mockResolvedValue("/tools/v2/TriageSuite");
    await user.click(screen.getByRole("button", { name: "Choose TriageSuite binary" }));
    await waitFor(() => expect(callsOf("processing_check_binary")).toHaveLength(2));
    expect(callsOf("processing_check_binary")[1].args).toEqual({ path: "/tools/v2/TriageSuite" });
    await waitFor(() => expect(configArgs()).toHaveLength(4));
    expect(configArgs()[3].binary).toBe("/tools/v2/TriageSuite");
    expect(lastProcessing()).toMatchObject({ binary: "/tools/v2/TriageSuite", config: "/cases/acme.toml", profile: "quick" });

    // Emptying the profile goes back to none.
    await user.selectOptions(profile, "");
    await waitFor(() => expect(configArgs()).toHaveLength(5));
    expect(configArgs()[4].profile).toBeNull();
    await waitFor(() => expect(lastProcessing().profile).toBeNull());
  });

  it("open_in_editor_calls_processing_open_config", async () => {
    const { user } = await openSettings();
    const open = screen.getByRole("button", { name: "Open in editor" });
    expect(open).toBeDisabled(); // no TOML configured
    await user.type(screen.getByRole("textbox", { name: "Config (TOML)" }), "/mock/triage.toml");
    await waitFor(() => expect(open).toBeEnabled(), { timeout: 3000 });
    await user.click(open);
    await waitFor(() => expect(callsOf("processing_open")).toHaveLength(1));
    // The window names what to open, never a path: Rust resolves the configured TOML.
    expect(callsOf("processing_open")[0].args).toEqual({ kind: "config", id: null });

    overrideCommand("processing_open", () => {
      throw { code: "not_found", message: "the TOML at /mock/triage.toml is not there" };
    });
    await user.click(open);
    const status = screen.getByRole("status", { name: "Config check" });
    await waitFor(() => expect(status).toHaveTextContent("the TOML at /mock/triage.toml is not there"));
  });

  it("create_from_example_refuses_an_existing_file", async () => {
    const { user } = await openSettings();
    const create = screen.getByRole("button", { name: "Create from example" });
    const status = screen.getByRole("status", { name: "Config check" });

    // The mock already holds /mock/triage.toml: refused, and the setting is not changed.
    vi.mocked(dialogs.pickConfigSavePath).mockResolvedValue("/mock/triage.toml");
    await user.click(create);
    await waitFor(() => expect(status).toHaveTextContent("already exists"));
    expect(callsOf("processing_create_config_from_example").map((c) => c.args)).toEqual([{ path: "/mock/triage.toml" }]);
    expect(callsOf("settings_update")).toHaveLength(0);
    expect(screen.getByRole("textbox", { name: "Config (TOML)" })).toHaveValue("");

    // Cancelling the dialog does nothing.
    vi.mocked(dialogs.pickConfigSavePath).mockResolvedValue(null);
    await user.click(create);
    expect(callsOf("processing_create_config_from_example")).toHaveLength(1);

    // A new file: written, made the configured TOML, and checked once a binary is set.
    vi.mocked(dialogs.pickConfigSavePath).mockResolvedValue("/cases/new-triage.toml");
    await user.click(create);
    await waitFor(() => expect(lastProcessing().config).toBe("/cases/new-triage.toml"));
    expect(screen.getByRole("textbox", { name: "Config (TOML)" })).toHaveValue("/cases/new-triage.toml");
    expect(status).not.toHaveTextContent("already exists");
    // ...and a second time it is refused, since it is there now.
    await user.click(create);
    await waitFor(() => expect(status).toHaveTextContent("already exists"));
    expect(lastProcessing().config).toBe("/cases/new-triage.toml");
  });

  it("open_in_editor_waits_for_the_typed_path", async () => {
    await presetProcessing({ config: "/mock/triage.toml" });
    const { user } = await openSettings();
    // The settings write the typed path rides is held: Open must not ask the backend before it has landed.
    let release!: () => void;
    const gate = new Promise<void>((r) => (release = r));
    overrideCommand("settings_update", async (args) => {
      await gate;
      return mockCall("settings_update", args);
    });
    let configWhenOpened: string | null = "(not opened)";
    overrideCommand("processing_open", async (args) => {
      configWhenOpened = (await mockCall<{ settings: SettingsData }>("settings_get")).settings.processing.config;
      return mockCall("processing_open", args);
    });
    const field = screen.getByRole("textbox", { name: "Config (TOML)" });
    await user.clear(field);
    await user.type(field, "/cases/new-triage.toml");
    await user.click(screen.getByRole("button", { name: "Open in editor" })); // the blur saves; the write is held
    await new Promise((r) => setTimeout(r, 50));
    expect(callsOf("processing_open")).toHaveLength(0);
    release();
    await waitFor(() => expect(callsOf("processing_open")).toHaveLength(1));
    expect(configWhenOpened).toBe("/cases/new-triage.toml");
  });

  it("a_refused_path_write_is_shown_and_not_opened", async () => {
    await presetProcessing({ config: "/mock/triage.toml" });
    const { user } = await openSettings();
    overrideCommand("settings_update", () => {
      throw { code: "invalid", message: "the TriageSuite config path is 1 to 4096 characters" };
    });
    const field = screen.getByRole("textbox", { name: "Config (TOML)" });
    await user.clear(field);
    await user.type(field, "/cases/too-long.toml");
    await user.click(screen.getByRole("button", { name: "Open in editor" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("1 to 4096 characters");
    await new Promise((r) => setTimeout(r, 50));
    expect(callsOf("processing_open")).toHaveLength(0); // the path typed was not saved, so nothing is opened
    await waitFor(() => expect(field).toHaveValue("/mock/triage.toml")); // the saved path is put back
    expect(screen.getByRole("alert", { name: "Processing settings not saved" })).toBeInTheDocument();

    // The refusal does not stick: Open now opens the saved path, once.
    await user.click(screen.getByRole("button", { name: "Open in editor" }));
    await waitFor(() => expect(callsOf("processing_open")).toHaveLength(1));
    await new Promise((r) => setTimeout(r, 50));
    expect(callsOf("processing_open")).toHaveLength(1);
  });

  it("a_refused_path_typed_just_before_closing_is_reported", async () => {
    const { user } = await openSettings();
    overrideCommand("settings_update", () => {
      throw { code: "invalid", message: "the TriageSuite config path is 1 to 4096 characters" };
    });
    await user.type(screen.getByRole("textbox", { name: "Config (TOML)" }), "/cases/too-long.toml");
    await user.keyboard("{Escape}"); // closes before the path settles: the close saves it
    expect(screen.queryByRole("dialog", { name: "Settings" })).toBeNull();
    await waitFor(() => expect(callsOf("settings_update")).toHaveLength(1));
    // The section is gone, so the shell reports the refusal.
    expect(await screen.findByText(/1 to 4096 characters/)).toBeInTheDocument();
  });

  it("create_from_example_rechecks_the_new_config", async () => {
    await presetProcessing({ binary: "/tools/TriageSuite", config: "/mock/triage.toml" });
    const { user } = await openSettings();
    await waitFor(() => expect(configArgs()).toHaveLength(1));
    vi.mocked(dialogs.pickConfigSavePath).mockResolvedValue("/cases/new-triage.toml");
    await user.click(screen.getByRole("button", { name: "Create from example" }));
    await waitFor(() => expect(configArgs()).toHaveLength(2));
    expect(configArgs()[1]).toEqual({ binary: "/tools/TriageSuite", config: "/cases/new-triage.toml", profile: null });
    await waitFor(() => expect(screen.getByRole("status", { name: "Config check" })).toHaveTextContent("No problems found"));
  });

  it("an_older_check_answer_does_not_replace_a_newer_one", async () => {
    await presetProcessing({ binary: "/tools/TriageSuite", config: "/mock/triage.toml" });
    let release!: () => void;
    const gate = new Promise<void>((r) => (release = r));
    let first = true;
    const report = (message: string | null) => ({
      config: "/mock/triage.toml", profile: null, profiles: [], tools: [],
      findings: message === null ? [] : [{ severity: "error", code: "old_answer", tool: null, key: null, message }],
    });
    overrideCommand("processing_check_config", async () => {
      if (first) {
        first = false;
        await gate;
        return report("the first check's answer");
      }
      return report(null);
    });
    const { user } = await openSettings();
    await waitFor(() => expect(configArgs()).toHaveLength(1)); // held
    await user.click(screen.getByRole("button", { name: "Check config" }));
    const status = screen.getByRole("status", { name: "Config check" });
    await waitFor(() => expect(status).toHaveTextContent("No problems found"));
    release();
    await new Promise((r) => setTimeout(r, 50));
    expect(status).toHaveTextContent("No problems found");
    expect(screen.queryByText("the first check's answer")).toBeNull();
  });
});

describe("settings: an install outlives the dialog", () => {
  const outcome = (tool: string, more: object) => ({ tool, status: "installed", version: null, previous: null, bin: null, sha256: null, message: null, ...more });
  const installResult = () => screen.getByRole("status", { name: "Hayabusa and Takajo install" });
  const installButton = () => screen.findByRole("button", { name: /^(Install|Update) Hayabusa and Takajo$/ });

  /** Starts an install that waits for `finish`, and closes the dialog. */
  async function installThenClose() {
    let finish!: (report: object) => void;
    const answer = new Promise<object>((r) => (finish = r));
    overrideCommand("tools_install", () => answer);
    await presetProcessing({ binary: "/tools/TriageSuite" });
    const { user, gear } = await openSettings();
    await user.click(await installButton());
    await waitFor(() => expect(installResult()).toHaveTextContent("Installing…"));
    await waitFor(() => expect(callsOf("tools_install")).toHaveLength(1));
    await user.keyboard("{Escape}");
    expect(screen.queryByRole("dialog", { name: "Settings" })).toBeNull();
    return { user, gear, finish };
  }

  it("reopening_during_an_install_shows_it_running_and_refreshes_when_it_ends", async () => {
    const { user, gear, finish } = await installThenClose();
    act(() => emitEvent("tools-progress", { line: "downloading hayabusa" })); // while closed

    await user.click(gear);
    expect(await installButton()).toBeDisabled();
    expect(screen.getByRole("button", { name: "Import zips…" })).toBeDisabled();
    expect(installResult()).toHaveTextContent("Installing…");
    expect(installResult()).toHaveTextContent("downloading hayabusa");
    act(() => emitEvent("tools-progress", { line: "downloading takajo" }));
    expect(installResult()).toHaveTextContent("downloading takajo");

    const rows = screen.getByRole("list", { name: "Hayabusa and Takajo" });
    await waitFor(() => expect(rows).toHaveTextContent("Hayabusanot installed"));
    const checks = configArgs().length;
    await mockCall("tools_install", { binary: "/tools/TriageSuite", from: null }); // the tools are there now
    finish({ tools: [outcome("hayabusa", { version: "3.4.0" })], rules: null, refused: [], findings: [] });
    await waitFor(() => expect(installResult()).toHaveTextContent("Hayabusa 3.4.0 installed"));
    await waitFor(() => expect(rows).toHaveTextContent("3.4.0, managed install"));
    expect(configArgs()).toHaveLength(checks + 1);
    expect(await installButton()).toBeEnabled();
    expect(screen.getByRole("button", { name: "Import zips…" })).toBeEnabled();
    expect(callsOf("tools_install")).toHaveLength(1);
  });

  it("an_install_that_fails_while_closed_is_reported_and_shown_once_on_reopening", async () => {
    const { user, gear, finish } = await installThenClose();
    finish({ tools: [outcome("hayabusa", { status: "failed", message: "the download stopped" })], rules: null, refused: [], findings: [] });
    expect(await screen.findByText(/Hayabusa was not installed: the download stopped/)).toBeInTheDocument();

    await user.click(gear);
    expect(await installButton()).toBeEnabled();
    expect(installResult()).toHaveTextContent("the download stopped");
    await user.keyboard("{Escape}");
    await user.click(gear);
    await installButton();
    expect(installResult()).toBeEmptyDOMElement();
  });
});

describe("the light theme", () => {
  const css = readFileSync("src/theme/tokens.css", "utf8");
  const block = (sel: string) => {
    const m = css.match(new RegExp(`:root\\[data-theme="${sel}"\\]\\s*\\{([^}]*)\\}`));
    if (!m) throw new Error(`no ${sel} block`);
    const props = new Map<string, string>();
    for (const x of m[1].matchAll(/(--[\w-]+)\s*:\s*([^;]+);/g)) props.set(x[1], x[2].trim());
    return props;
  };

  it("light_tokens_define_every_dark_token", () => {
    const dark = [...block("dark").keys()].sort();
    const light = [...block("light").keys()].sort();
    expect(dark.length).toBeGreaterThan(30);
    expect(light).toEqual(dark);
  });

  it("accent_and_reserved_colours_hold_in_light", () => {
    const light = block("light");
    const lum = (hex: string) => {
      const c = [1, 3, 5].map((i) => parseInt(hex.slice(i, i + 2), 16) / 255).map((v) => (v <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4));
      return 0.2126 * c[0] + 0.7152 * c[1] + 0.0722 * c[2];
    };
    const ratio = (a: string, b: string) => {
      const [x, y] = [lum(a), lum(b)].sort((p, q) => q - p);
      return (x + 0.05) / (y + 0.05);
    };
    for (const name of ["--suspicious", "--malicious", "--agent"]) {
      for (const bg of ["--bg", "--surface", "--card"]) {
        expect(ratio(light.get(name)!, light.get(bg)!), `${name} on ${bg}`).toBeGreaterThanOrEqual(3);
      }
    }
    expect(light.get("--accent")).toBe(block("dark").get("--accent"));
    // The marks (suspicious, malicious) and the agent keep their hue; only lightness changes.
    const hue = (hex: string) => {
      const [r, g, b] = [1, 3, 5].map((i) => parseInt(hex.slice(i, i + 2), 16) / 255);
      const max = Math.max(r, g, b), d = max - Math.min(r, g, b);
      const h = max === r ? ((g - b) / d) % 6 : max === g ? (b - r) / d + 2 : (r - g) / d + 4;
      return (h * 60 + 360) % 360;
    };
    const dark = block("dark");
    for (const name of ["--suspicious", "--malicious", "--agent"]) {
      const diff = Math.abs(hue(light.get(name)!) - hue(dark.get(name)!));
      expect(Math.min(diff, 360 - diff), `${name} hue`).toBeLessThanOrEqual(12);
    }
  });
});
