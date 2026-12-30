/**
 * Unparsed request bodies, for the middlewares.
 *
 * A guard that picks a parser from the declared `Content-Type` scans what
 * the client says it sent. The handler is under no such constraint — it
 * can `JSON.parse` a `text/plain` body, and frameworks' own `.json()`
 * helpers do not check the header either. So the text is read every way a
 * handler plausibly would, and all readings are scanned.
 *
 * One reading is dropped in one case. A JSON object or array that is also
 * declared as JSON is not re-read as form pairs: no framework form parser
 * runs on a JSON type, and the pair reading splits an allowed URL's own
 * query (`?next=1&redirect_uri=https%3A%2F%2F…`) into a URL the JSON
 * reading never yields. Under any other declared type the pair reading
 * stays, because there a form parser does run, and it reads pairs out of
 * a JSON string: `{"a":"x&u=http://10.0.0.5/"}` has a field `u`.
 */

/**
 * The values a handler could read out of `text`: as JSON, as form pairs,
 * and as one string. `contentType` is the request's declared type, when
 * the caller knows it.
 */
export function bodyTextCandidates(text: string, contentType?: string): unknown[] {
  if (text.trim() === '') return [];

  const candidates: unknown[] = [];
  let tree = false;
  try {
    const parsed: unknown = JSON.parse(text);
    candidates.push(parsed);
    tree = parsed !== null && typeof parsed === 'object';
  } catch {
    // Not JSON; the other readings still apply.
  }
  // A body that is nothing but a URL.
  candidates.push(text);
  if (tree && declaresJson(contentType)) return candidates;
  // Every pair, so a repeated key cannot hide a value behind an allowed one.
  for (const [name, value] of new URLSearchParams(text)) candidates.push(name, value);
  return candidates;
}

function declaresJson(contentType: string | undefined): boolean {
  // A comma-joined header names several types, and which one a parser
  // picks is the parser's choice; it is not a declaration of JSON.
  if (contentType === undefined || contentType.includes(',')) return false;
  const essence = contentType.split(';')[0]!.trim().toLowerCase();
  return essence === 'application/json' || essence.endsWith('+json');
}

export function decodeBodyBytes(bytes: Uint8Array): string {
  // Non-fatal UTF-8, the decoding `Request.json()` and `.text()` apply.
  return new TextDecoder().decode(bytes);
}
