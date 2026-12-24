// Hayabusa and Takajo in the settings dialog's Processing section: the tool rows and the install buttons. The rest of
// the section is tested through the whole dialog, in `Settings.test.tsx`.
import { act, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";
import type { BinaryCheck } from "../contract/generated/BinaryCheck";
import type { ConfigFinding } from "../contract/generated/ConfigFinding";
import type { ConfigReport } from "../contract/generated/ConfigReport";
import type { ConfigTool } from "../contract/generated/ConfigTool";
import type { InstallReport } from "../contract/generated/InstallReport";
import type { ToolOutcome } from "../contract/generated/ToolOutcome";
import * as dialogs from "../dialogs";
import { callsOf, emitEvent, overrideCommand } from "../test/backend";
import ProcessingSettings from "./ProcessingSettings";
import { ToolsInstall } from "./toolsInstall";

vi.mock("../dialogs", () => ({
  pickSuiteBinary: vi.fn(),
  pickConfigFile: vi.fn(),
  pickConfigSavePath: vi.fn(),
  pickToolZips: vi.fn(),
}));

beforeEach(() => {
  vi.mocked(dialogs.pickToolZips).mockReset();
});

const BINARY = "/tools/TriageSuite";
const TOML = "/cases/triage.toml";

const tool = (name: string, more: Partial<ConfigTool> = {}): ConfigTool => ({
  tool: name, enabled: true, bin: null, bin_source: null, version: null, rules: null, rules_newest_utc: null, ...more,
});
const managed = (name: string, version: string, more: Partial<ConfigTool> = {}) =>
  tool(name, { bin: `/data/tools/${name}/${version}/${name}`, bin_source: "managed", version, ...more });

/** `config check` answers with these tools, whatever it is asked to check. */
function checkFinds(tools: ConfigTool[], findings: ConfigFinding[] = []) {
  overrideCommand("processing_check_config", (a): ConfigReport => ({
    config: (a as { config: string | null }).config, profile: null, profiles: [], findings, tools,
  }));
}

const outcome = (name: string, more: Partial<ToolOutcome>): ToolOutcome => ({
  tool: name, status: "installed", version: null, previous: null, bin: null, sha256: null, message: null, ...more,
});
const report = (more: Partial<InstallReport>): InstallReport => ({ tools: [], rules: null, refused: [], findings: [], ...more });

/** An install that waits until it is answered or refused. */
function holdInstall() {
  let finish!: (r: InstallReport) => void;
  let refuse!: (e: unknown) => void;
  const answer = new Promise<InstallReport>((resolve, reject) => {
    finish = resolve;
    refuse = reject;
  });
  overrideCommand("tools_install", () => answer);
  return { finish, refuse };
}

function show(config: string | null = null, profile: string | null = null) {
  const onError = vi.fn();
  const processing = { binary: BINARY, config, profile, output_by_case: {} };
  const view = render(<ProcessingSettings processing={processing} toolsInstall={new ToolsInstall(onError)} save={vi.fn()} onError={onError} />);
  return { user: userEvent.setup(), onError, ...view };
}

const rows = async () => within(await screen.findByRole("list", { name: "Hayabusa and Takajo" })).getAllByRole("listitem");
const installButton = () => screen.findByRole("button", { name: /^(Install|Update) Hayabusa and Takajo$/ });
const importButton = () => screen.findByRole("button", { name: "Import zips…" });
const result = () => screen.getByRole("status", { name: "Hayabusa and Takajo install" });

describe("settings: Hayabusa and Takajo", () => {
  it("the_rows_show_without_a_config", async () => {
    // The suite gives a tool's whole version line, and the rules' age as a finding.
    checkFinds(
      [managed("hayabusa", "Hayabusa v3.4.0 - Dev Build", { rules_newest_utc: "2026-12-11T08:00:00.0000000Z" }), tool("takajo"), tool("iis")],
      [{ severity: "info", code: "rules_age", tool: "hayabusa", key: "rules", message: "rules last updated 12 days ago" }],
    );
    // A saved profile is a config's: the defaults have none, and checking one would only fail.
    show(null, "quick");
    await waitFor(async () => expect((await rows())[0]).toHaveTextContent("Hayabusa3.4.0, managed install"));
    const [hayabusa, takajo, ...others] = await rows();
    expect(hayabusa).toHaveTextContent("rules last updated 12 days ago");
    expect(takajo).toHaveTextContent("Takajonot installed");
    expect(others).toHaveLength(0);
    expect(callsOf("processing_check_config").map((c) => c.args)).toEqual([{ binary: BINARY, config: null, profile: null }]);
    expect(screen.getByRole("status", { name: "Config check" })).toHaveTextContent("No config: a run uses the suite's defaults.");
    // GitHub is only asked when the analyst presses a button.
    expect(callsOf("tools_status")).toHaveLength(0);
    expect(callsOf("tools_install")).toHaveLength(0);
  });

  it("the_rows_show_what_the_config_uses", async () => {
    checkFinds([
      tool("hayabusa", { bin: "/opt/hayabusa", bin_source: "config", version: "a build of my own\u202e", rules_newest_utc: "2026-12-10T08:00:00.0000000Z" }),
      tool("takajo", { bin: "/usr/bin/takajo", bin_source: "path" }),
    ]);
    show(TOML, "quick");
    await waitFor(async () => expect((await rows())[0]).toHaveTextContent("a build of my own\\u{202E}, from your config, newest rule 2026-12-10T08:00:00.0000000Z"));
    expect((await rows())[1]).toHaveTextContent("version not known, found on PATH");
    expect(callsOf("processing_check_config").map((c) => c.args)).toEqual([{ binary: BINARY, config: TOML, profile: "quick" }]);
  });

  it("a_tool_the_config_turns_off_is_not_called_missing", async () => {
    checkFinds([managed("hayabusa", "3.4.0"), tool("takajo", { enabled: false })]);
    show(TOML);
    await waitFor(async () => expect((await rows())[1]).toHaveTextContent("not used by your config"));
    expect((await rows())[1]).not.toHaveTextContent("not installed");
  });

  it("a_check_that_says_nothing_about_the_tools_does_not_call_them_missing", async () => {
    checkFinds([], [{ severity: "error", code: "invalid_config", tool: null, key: null, message: "expected `=`" }]);
    show(TOML);
    await waitFor(async () => expect((await rows())[0]).toHaveTextContent("not known"));
    expect((await rows())[0]).not.toHaveTextContent("not installed");
    expect(await installButton()).toBeEnabled();
  });

  it("a_failed_check_of_the_defaults_says_why", async () => {
    overrideCommand("processing_check_config", () => {
      throw { code: "suite_failed", message: "TriageSuite did not answer in time" };
    });
    show();
    expect(await screen.findByText("TriageSuite did not answer in time")).toBeInTheDocument();
    expect((await rows())[0]).toHaveTextContent("not known");
  });

  it("install_asks_for_the_latest_and_names_what_changed", async () => {
    checkFinds([tool("hayabusa"), tool("takajo")]);
    overrideCommand("tools_install", () => {
      checkFinds([managed("hayabusa", "3.4.0"), managed("takajo", "2.9.0")]);
      return report({
        tools: [
          outcome("hayabusa", { status: "updated", version: "3.4.0", previous: "3.3.0" }),
          outcome("takajo", { status: "installed", version: "2.9.0" }),
        ],
        rules: { status: "updated", newest_utc: null, sha256: null, message: null },
      });
    });
    const { user } = show();
    const install = await installButton();
    await waitFor(async () => expect((await rows())[0]).toHaveTextContent("not installed"));
    expect(install).toHaveTextContent(/^Install$/);
    await user.click(install);
    await waitFor(() => expect(result()).toHaveTextContent("Hayabusa updated from 3.3.0 to 3.4.0"));
    expect(result()).toHaveTextContent("Takajo 2.9.0 installed");
    expect(result()).toHaveTextContent("Hayabusa's rules updated");
    expect(callsOf("tools_install").map((c) => c.args)).toEqual([{ binary: BINARY, from: null }]);
    // The rows follow, and with something installed the button updates it.
    await waitFor(async () => expect((await rows())[1]).toHaveTextContent("2.9.0, managed install"));
    expect(await installButton()).toHaveTextContent(/^Update$/);
  });

  it("the_mock_app_installs_and_then_updates", async () => {
    const { user } = show();
    await waitFor(async () => expect((await rows())[0]).toHaveTextContent("not installed"));
    await user.click(await installButton());
    await waitFor(async () => expect((await rows())[0]).toHaveTextContent("managed install"));
    expect(result()).toHaveTextContent(/Hayabusa \S+ installed/);
    await user.click(await installButton());
    await waitFor(() => expect(result()).toHaveTextContent("was already installed"));
  });

  it("an_update_with_nothing_newer_says_so", async () => {
    checkFinds([managed("hayabusa", "3.4.0"), managed("takajo", "2.9.0")]);
    overrideCommand("tools_install", () => report({
      tools: [
        outcome("hayabusa", { status: "current", version: "3.4.0" }),
        outcome("takajo", { status: "unavailable", message: "there is no Takajo release for this platform" }),
      ],
    }));
    const { user } = show();
    await user.click(await installButton());
    await waitFor(() => expect(result()).toHaveTextContent("Hayabusa 3.4.0 was already installed"));
    const unavailable = within(result()).getByText(/no Takajo release for this platform/);
    expect(unavailable).not.toHaveClass("settings-error"); // a run does without Takajo
  });

  it("import_zips_passes_the_chosen_paths", async () => {
    checkFinds([tool("hayabusa"), tool("takajo")]);
    overrideCommand("tools_install", () => report({
      tools: [outcome("hayabusa", { version: "3.4.0" })],
      refused: [{ file: "takajo-lin.zip", sha256: null, message: "takajo-lin.zip is for Linux\u202e" }],
    }));
    const { user } = show();
    // Cancelling the picker installs nothing, from anywhere.
    vi.mocked(dialogs.pickToolZips).mockResolvedValue([]);
    await user.click(await importButton());
    expect(dialogs.pickToolZips).toHaveBeenCalledTimes(1);
    expect(callsOf("tools_install")).toHaveLength(0);

    const zips = ["/media/Ana María/hayabusa-3.4.0-win-x64 (1).zip", "/media/Ana María/takajo-lin.zip"];
    vi.mocked(dialogs.pickToolZips).mockResolvedValue(zips);
    await user.click(await importButton());
    await waitFor(() => expect(result()).toHaveTextContent("Hayabusa 3.4.0 installed"));
    expect(callsOf("tools_install").map((c) => c.args)).toEqual([{ binary: BINARY, from: zips }]);
    expect(within(result()).getByText("takajo-lin.zip is for Linux\\u{202E}")).toHaveClass("settings-error");
  });

  it("a_running_install_shows_progress_and_disables_the_buttons", async () => {
    checkFinds([tool("hayabusa"), tool("takajo")]);
    const { finish } = holdInstall();
    const { user } = show();
    await user.click(await installButton());
    await waitFor(() => expect(result()).toHaveTextContent("Installing…"));
    expect(await installButton()).toBeDisabled();
    expect(await importButton()).toBeDisabled();
    // A disabled button takes no keys: focus stays in the dialog, so Escape and Tab still work there.
    expect(result()).toHaveFocus();
    act(() => emitEvent("tools-progress", { line: "downloading hayabusa 3.4.0\u202e" }));
    expect(result()).toHaveTextContent("downloading hayabusa 3.4.0\\u{202E}");

    finish(report({ tools: [outcome("hayabusa", { version: "3.4.0" })] }));
    await waitFor(() => expect(result()).toHaveTextContent("Hayabusa 3.4.0 installed"));
    expect(result()).not.toHaveTextContent("downloading");
    expect(await installButton()).toBeEnabled();
    expect(await importButton()).toBeEnabled();
  });

  it("a_failed_tool_shows_the_suites_message", async () => {
    checkFinds([tool("hayabusa"), tool("takajo")]);
    // What the backend gives for exit 3 with a report.
    overrideCommand("tools_install", () => report({
      tools: [
        outcome("hayabusa", { status: "failed", message: "GitHub's rate limit is used up; set GITHUB_TOKEN or use --from" }),
        outcome("takajo", { version: "2.9.0" }),
      ],
    }));
    const { user } = show();
    await user.click(await installButton());
    const failure = await screen.findByText(/set GITHUB_TOKEN or use --from/);
    expect(failure).toHaveTextContent("Hayabusa was not installed: GitHub's rate limit is used up");
    expect(failure).toHaveClass("settings-error");
    expect(result()).toHaveTextContent("Takajo 2.9.0 installed");
  });

  it("a_refused_install_shows_the_backends_message_and_rechecks", async () => {
    checkFinds([tool("hayabusa"), tool("takajo")]);
    overrideCommand("tools_install", () => {
      throw { code: "busy", message: "Hayabusa and Takajo are already being installed or updated" };
    });
    const { user } = show();
    await user.click(await installButton());
    expect(await screen.findByText("Hayabusa and Takajo are already being installed or updated")).toHaveClass("settings-error");
    expect(await installButton()).toBeEnabled();
    // It may have got part of the way.
    await waitFor(() => expect(callsOf("processing_check_config")).toHaveLength(2));
  });

  it("a_picker_that_fails_says_why_and_installs_nothing", async () => {
    checkFinds([tool("hayabusa"), tool("takajo")]);
    vi.mocked(dialogs.pickToolZips).mockRejectedValue(new Error("the file dialog could not be opened\u202e"));
    const { user } = show();
    await user.click(await importButton());
    expect(await screen.findByText("the file dialog could not be opened\\u{202E}")).toHaveClass("settings-error");
    expect(callsOf("tools_install")).toHaveLength(0);
    expect(await importButton()).toBeEnabled();
  });

  const age = (days: number): ConfigFinding => ({ severity: "warning", code: "rules_age", tool: "hayabusa", key: "rules", message: `rules last updated ${days} days ago` });
  const unreadable: ConfigFinding = { severity: "warning", code: "version_unreadable", tool: "takajo", key: "bin", message: "could not read a version" };
  const remark: ConfigFinding = { severity: "info", code: "note", tool: "hayabusa", key: null, message: "only a remark" };

  it("the_installs_findings_are_kept_with_a_config", async () => {
    // The install's findings are about the managed tools, the config's about the ones it names.
    checkFinds([tool("hayabusa", { bin: "/opt/hayabusa", bin_source: "config", version: "3.1.0" }), tool("takajo")], [age(12), remark]);
    overrideCommand("tools_install", () => report({ tools: [outcome("hayabusa", { version: "3.4.0" })], findings: [age(90), unreadable, remark] }));
    const { user } = show(TOML);
    await user.click(await installButton());
    const list = await screen.findByRole("list", { name: "Install findings" });
    expect(within(list).getAllByRole("listitem").map((li) => li.textContent)).toEqual([
      "Warninghayabusa.rulesrules last updated 90 days ago",
      "Warningtakajo.bincould not read a version",
    ]);
    expect(screen.getAllByText("only a remark")).toHaveLength(1); // the config's own list has it
  });

  it("without_a_config_only_what_a_row_says_is_left_out", async () => {
    checkFinds([managed("hayabusa", "3.4.0"), tool("takajo")], [age(90), unreadable]);
    overrideCommand("tools_install", () => report({ tools: [outcome("hayabusa", { version: "3.4.0" })], findings: [age(90), unreadable, remark] }));
    const { user } = show();
    await user.click(await installButton());
    const list = await screen.findByRole("list", { name: "Install findings" });
    // Nothing else shows the defaults' findings but the rules' age, which is in Hayabusa's row.
    expect(list).toHaveTextContent("could not read a version");
    expect(list).toHaveTextContent("only a remark");
    expect(list).not.toHaveTextContent("90 days");
  });

  it("a_failure_after_the_dialog_closed_goes_to_the_shell", async () => {
    checkFinds([tool("hayabusa"), tool("takajo")]);
    const { finish } = holdInstall();
    const { user, unmount, onError } = show();
    await user.click(await installButton());
    unmount();
    finish(report({ tools: [outcome("hayabusa", { status: "failed", message: "the download stopped" }), outcome("takajo", { version: "2.9.0" })] }));
    await waitFor(() => expect(onError).toHaveBeenCalledTimes(1));
    expect(String(onError.mock.calls[0][0])).toContain("Hayabusa was not installed: the download stopped");
    expect(String(onError.mock.calls[0][0])).not.toContain("Takajo");
  });

  it("an_older_suite_has_no_buttons", async () => {
    const older: BinaryCheck = { ok: true, version: "0.2.0", protocol: 1, tools: false, message: null };
    overrideCommand("processing_check_binary", () => older);
    // With a config it reports the tools, without saying where they came from.
    checkFinds([tool("hayabusa", { bin: "/opt/hayabusa", version: "3.1.0" }), tool("takajo")]);
    const { unmount } = show(TOML);
    await waitFor(async () => expect((await rows())[0]).toHaveTextContent("Hayabusa3.1.0"));
    expect(screen.queryByRole("button", { name: /Hayabusa and Takajo|Import zips/ })).toBeNull();
    unmount();

    // Without one it cannot be asked.
    show();
    await waitFor(() => expect(screen.getByRole("status", { name: "Binary check" })).toHaveTextContent("TriageSuite 0.2.0"));
    expect(screen.queryByRole("list", { name: "Hayabusa and Takajo" })).toBeNull();
    expect(screen.queryByRole("button", { name: /Hayabusa and Takajo|Import zips/ })).toBeNull();
    expect(callsOf("processing_check_config")).toHaveLength(1);
  });

  it("an_unusable_binary_has_no_rows", async () => {
    overrideCommand("processing_check_binary", () => ({ ok: false, version: null, protocol: null, tools: false, message: "too old" }));
    show();
    await waitFor(() => expect(screen.getByRole("status", { name: "Binary check" })).toHaveTextContent("too old"));
    expect(screen.queryByRole("list", { name: "Hayabusa and Takajo" })).toBeNull();
    expect(callsOf("processing_check_config")).toHaveLength(0);
  });
});
