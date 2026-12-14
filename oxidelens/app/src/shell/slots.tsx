// The mount points later tasks fill. Each is a small component the shell renders; replace its body, keep its name.
//
//   TabBody             a tab's content. The shell keeps every open tab mounted and hides the inactive ones (`active`
//                       is false) so a grid keeps its filters, selection and scroll across tab switches; a body
//                       should pause its own reads while inactive. Task 15 renders the grid for `tab.kind === "dataset"`.
//                       Scroll: the body gets `scrollOffset` (restore it) and `onScroll(offset)` (report it).
//   SavedViewsSection   the left pane's *Saved views* section (Task 23).
//   RightPaneContent    the right pane's content (row detail, Task 22); `useShell().setRightPane(node)` sets it.
//
// The status bar's areas are fed through the context: `setGridStatus(node)` for the grid-status area; the progress
// area is the shell's own job line.
import { lazy, Suspense, type ReactNode } from "react";
import FindTab from "../find/FindTab";
import StackTab from "../stack/StackTab";
import Grid from "../grid/Grid";
import { MergedTab } from "../grid/MergedTab";
import AccountsSheet from "../records/AccountsSheet";
import HostsSheet from "../records/HostsSheet";
import IocsSheet from "../records/IocsSheet";
import TimelineSheet from "../records/TimelineSheet";
import Overview from "../overview/Overview";
import ProcessingTab from "../processing/ProcessingTab";
import ReviewTab from "../review/ReviewTab";
import ViewList from "../views/ViewList";
import { useShell } from "./context";
import type { Tab } from "./tabs";

// The SQL tab, and the CodeMirror editor only it uses, are their own chunk: read when a SQL tab first opens, not with
// the window (the window's own chunk stays under Vite's 500 kB warning).
const SqlTab = lazy(() => import("../sql/SqlTab"));

export interface TabBodyProps {
  tab: Tab;
  active: boolean;
  /** The saved scroll offset of this tab: put it on your scroll container when you mount and when `active` turns true. */
  scrollOffset: number;
  /** Report your scroll container's offset here as it scrolls (the shell debounces the save per case). */
  onScroll(offset: number): void;
}

export function TabBody(props: TabBodyProps): ReactNode {
  if (props.tab.kind === "overview") return <Overview active={props.active} />;
  if (props.tab.kind === "sheet" && props.tab.sheet === "timeline") return <TimelineSheet {...props} />;
  if (props.tab.kind === "sheet" && props.tab.sheet === "hosts") return <HostsSheet {...props} />;
  if (props.tab.kind === "sheet" && props.tab.sheet === "accounts") return <AccountsSheet {...props} />;
  if (props.tab.kind === "sheet" && props.tab.sheet === "iocs") return <IocsSheet {...props} />;
  if (props.tab.kind === "review") return <ReviewTab {...props} />;
  if (props.tab.kind === "processing") return <ProcessingTab {...props} />;
  if (props.tab.kind === "merged") return <MergedTab tab={props.tab} active={props.active} />;
  if (props.tab.kind === "find") return <FindTab tab={props.tab} active={props.active} />;
  if (props.tab.kind === "sql") {
    return (
      <Suspense fallback={<p className="pane-empty">Loading the SQL editor…</p>}>
        <SqlTab tab={props.tab} active={props.active} />
      </Suspense>
    );
  }
  if (props.tab.kind === "stack") return <StackTab tab={props.tab} active={props.active} />;
  return <Grid {...props} />;
}

export function SavedViewsSection(): ReactNode {
  return <ViewList />;
}

export function RightPaneContent(): ReactNode {
  const { rightPane } = useShell();
  return rightPane ?? <p className="pane-empty">Select a row and press Enter to see its detail.</p>;
}
