/** The feed's search field. Lives in the sidebar on wide screens and in the
 * top bar on narrow ones; Shell owns the text so the feed can filter by it. */
export function SearchBox({ value, onChange }: { value: string; onChange: (v: string) => void }) {
  return (
    <input
      type="search"
      className="input"
      aria-label="Search posts"
      placeholder="Search posts and files"
      value={value}
      onChange={(e) => onChange(e.target.value)}
    />
  );
}
