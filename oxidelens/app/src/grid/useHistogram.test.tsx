// The histogram data hook across a case change: the strip keeps its last answer until the re-read replaces it.
import { act, renderHook, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it } from "vitest";
import { caseOpen } from "../api";
import { mockCall } from "../mock/backend";
import { callsOf, overrideCommand } from "../test/backend";
import { initialGridState } from "./gridState";
import { useHistogram } from "./useHistogram";

beforeEach(async () => {
  await caseOpen("/cases/x.duckdb");
});

describe("useHistogram", () => {
  const state = initialGridState("mock_events");

  it("a_case_change_keeps_the_last_answer_until_the_new_one_arrives", async () => {
    const { result, rerender } = renderHook(
      ({ version }) => useHistogram("h1", state, null, "UTC", 100, true, version, () => {}),
      { initialProps: { version: 0 } },
    );
    await waitFor(() => expect(result.current.histogram).not.toBeNull());
    let release: () => void = () => {};
    const gate = new Promise<void>((r) => (release = r));
    overrideCommand("grid_histogram", async (args) => (await gate, mockCall("grid_histogram", args)));
    rerender({ version: 1 });
    await waitFor(() => expect(callsOf("grid_histogram")).toHaveLength(2));
    expect(result.current.histogram).not.toBeNull(); // no blank strip while the re-read is out
    await act(async () => release());
  });

  it("another_request_does_not_show_the_old_answer", async () => {
    const { result, rerender } = renderHook(
      ({ zone }) => useHistogram("h2", state, null, zone, 100, true, 0, () => {}),
      { initialProps: { zone: "UTC" } },
    );
    await waitFor(() => expect(result.current.histogram).not.toBeNull());
    overrideCommand("grid_histogram", () => new Promise(() => {}));
    rerender({ zone: "Europe/Madrid" });
    expect(result.current.histogram).toBeNull();
  });
});
