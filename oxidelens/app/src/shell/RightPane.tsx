// The right pane: what the shown tab puts in it (`RightPaneContent`), under the title it gives with it: the row detail,
// an entry, the SQL tab's notebook. The title is also the pane's accessible name.
import { RightPaneContent } from "./slots";

/** The title of a pane whose content gives none: the row detail, and its empty hint. */
export const ROW_DETAIL = "Row detail";

export default function RightPane({ title, onCollapse }: { title: string; onCollapse(): void }) {
  return (
    <aside className="pane pane-right" aria-label={title}>
      <header className="pane-head">
        <span>{title}</span>
        <button type="button" className="icon-button" aria-label="Collapse right pane" title="Collapse right pane (Ctrl+])" onClick={onCollapse}>
          »
        </button>
      </header>
      <div className="pane-body">
        <RightPaneContent />
      </div>
    </aside>
  );
}
