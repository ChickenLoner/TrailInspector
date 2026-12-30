import { memo, type ReactNode } from "react";

/*
 * Syntax-highlighted JSON. Tokenizes the output of JSON.stringify, so the
 * input is always well-formed and a single regex pass is enough.
 */

// string (key if followed by ':') | number | true/false/null | punctuation
const TOKEN =
  /("(?:\\.|[^"\\])*")(\s*:)?|(-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)|\b(true|false|null)\b|([{}[\],])/g;

function highlight(text: string): ReactNode[] {
  const out: ReactNode[] = [];
  let last = 0;
  let i = 0;
  for (const m of text.matchAll(TOKEN)) {
    const at = m.index ?? 0;
    if (at > last) out.push(text.slice(last, at));
    const [whole, str, colon, num, lit, punct] = m;
    if (str !== undefined) {
      if (colon !== undefined) {
        out.push(<span key={i++} className="json-key">{str}</span>);
        out.push(<span key={i++} className="json-punct">{colon}</span>);
      } else {
        out.push(<span key={i++} className="json-string">{str}</span>);
      }
    } else if (num !== undefined) {
      out.push(<span key={i++} className="json-number">{num}</span>);
    } else if (lit !== undefined) {
      out.push(<span key={i++} className={lit === "null" ? "json-null" : "json-bool"}>{lit}</span>);
    } else if (punct !== undefined) {
      out.push(<span key={i++} className="json-punct">{punct}</span>);
    } else {
      out.push(whole);
    }
    last = at + whole.length;
  }
  if (last < text.length) out.push(text.slice(last));
  return out;
}

export const JsonView = memo(function JsonView({ value }: { value: unknown }) {
  return <>{highlight(JSON.stringify(value, null, 2) ?? "")}</>;
});
