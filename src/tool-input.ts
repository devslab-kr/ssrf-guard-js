import { SsrfGuardError } from './error.js';
import { UrlPolicy } from './policy.js';
import type { GuardErrorPayload, UrlPolicyOptions } from './types.js';

const GUIDANCE =
  'Refuse the request or ask the user for a different URL. Do not try alternate encodings, redirects, or private-network targets.';

export interface GuardToolInputOptions {
  /** Throw the `SsrfGuardError` instead of returning a JSON error payload. */
  throwOnViolation?: boolean;
  /**
   * Also scan for URLs embedded anywhere inside argument strings — a
   * `scheme://` URL, a slashless `http:host` form, or a
   * protocol-relative `//host` reference buried mid-sentence
   * ("summarize http://169.254.169.254/ please") is extracted and
   * validated like a whole-string URL. Off by default: the base scanner
   * only flags strings whose whole (trimmed) value is a URL. Embedded
   * scanning is strictly additive — everything the base scanner flags
   * stays flagged — and deliberately aggressive: URL-shaped text inside
   * prose or code snippets is validated against the policy, so
   * non-allowlisted hosts there count as violations. That includes a URL
   * carried inside another URL's path or query
   * (`https://ok.example/go?next=https://other.example/`): every URL in
   * a run is validated on its own. A URL ends at whitespace or a quote.
   */
  scanEmbedded?: boolean;
}

export function guardToolInputJson(
  input: string | null | undefined,
  policy: UrlPolicyOptions | UrlPolicy,
  options: GuardToolInputOptions = {},
): string | null {
  if (input == null || input.trim() === '') return null;

  let parsed: unknown;
  try {
    parsed = JSON.parse(input);
  } catch {
    // Not JSON, so there is no tree to walk — but a caller that received
    // a bare URL instead of an object can still fetch it. Scan the text
    // as the single string it is.
    parsed = input;
  }

  return guardToolInput(parsed, policy, options);
}

export function guardToolInput(
  input: unknown,
  policy: UrlPolicyOptions | UrlPolicy,
  options: GuardToolInputOptions = {},
): string | null {
  const urlPolicy = policy instanceof UrlPolicy ? policy : new UrlPolicy(policy);
  for (const candidate of collectCandidates(input, options.scanEmbedded === true)) {
    try {
      if (candidate.error) throw candidate.error;
      urlPolicy.validate(candidate.url);
    } catch (error) {
      if (error instanceof SsrfGuardError) {
        if (options.throwOnViolation) throw error;
        return JSON.stringify(formatErrorPayload(error, candidate.url));
      }
      throw error;
    }
  }

  return null;
}

export function createGuardedToolHandler<Input, Output>(
  policy: UrlPolicyOptions | UrlPolicy,
  handler: (input: Input) => Output | Promise<Output>,
  options: GuardToolInputOptions = {},
): (input: Input) => Promise<Output | string> {
  return async (input: Input) => {
    const violation = guardToolInput(input, policy, options);
    if (violation) return violation;
    return handler(input);
  };
}

interface Candidate {
  url: string;
  /** Set when the scanner itself refuses the value; reported without validating. */
  error?: SsrfGuardError;
}

/**
 * Walks the input with an explicit stack. Recursion would turn input
 * nested a few thousand levels deep into a `RangeError` — an exception
 * out of the guard where a guard result was owed — and would never
 * return at all on a cyclic structure.
 *
 * Beyond what JSON can express, `URL` instances are validated by their
 * `href`, and `Map` keys/values and `Set` members are walked, so the
 * object entry points (`guardToolInput`, `createGuardedToolHandler`, the
 * middlewares) see the same values a handler would read out of them.
 */
function collectCandidates(root: unknown, scanEmbedded: boolean): Candidate[] {
  const out: Candidate[] = [];
  const seen = new WeakSet<object>();
  const stack: unknown[] = [root];

  while (stack.length > 0) {
    const value = stack.pop();
    if (typeof value === 'string') {
      collectFromString(value, out, scanEmbedded);
      continue;
    }
    if (value === null || typeof value !== 'object') continue;
    if (seen.has(value)) continue;
    seen.add(value);

    if (isUrlObject(value)) {
      out.push({ url: value.href });
      continue;
    }
    // Bytes are not URL fields; walking a buffer index by index is only cost.
    if (ArrayBuffer.isView(value) || value instanceof ArrayBuffer) continue;

    let children: readonly unknown[];
    if (Array.isArray(value)) children = value;
    else if (value instanceof Map) children = [...value.entries()].flat();
    else if (value instanceof Set) children = [...value];
    else children = Object.values(value);
    // Reversed so the stack pops children in document order and the first
    // violation reported is the first one a reader would find.
    for (let i = children.length - 1; i >= 0; i -= 1) stack.push(children[i]);
  }

  return out;
}

function isUrlObject(value: object): value is URL {
  // The tag check also recognises a URL from another realm.
  return (
    (value instanceof URL || Object.prototype.toString.call(value) === '[object URL]') &&
    typeof (value as { href?: unknown }).href === 'string'
  );
}

// Schemes the URL Standard calls "special" (minus `file`, handled apart).
// For these the parser does not need `//`: `http:/host`, `http:host` and
// `http:\\host` all name the same target as `http://host`.
const SPECIAL_SCHEMES = new Set(['http', 'https', 'ws', 'wss', 'ftp']);
const LEADING_SCHEME = /^([a-z][a-z0-9+.-]*):/i;
// Protocol-relative `//authority` — only when the authority looks like a host
// (contains a dot or port, or is localhost), so `// plain comments` stay ignored.
const PROTOCOL_RELATIVE = /^\/\/(?:\[[^\]]+\]|[^\s/?#.:]*[.:][^\s/?#]*|localhost)(?:[/?#]|$)/i;

// Embedded (`scanEmbedded`) counterparts. A URL can start anywhere in the
// string — even glued to preceding text, which fails closed as an unknown
// scheme rather than slipping past. The candidate runs to the first
// whitespace/quote/angle-bracket; prose punctuation stuck to the tail
// (`.com/docs.`, `(...)`) is trimmed afterwards.
const SCHEME_CHAR = /[a-z0-9+.-]/i;
const SCHEME_START = /[a-z]/i;
const URL_END = /[\s"'`<>]/;
// Embedded protocol-relative `//authority` — only at the start of the
// string or after whitespace/quote/bracket, so the `//` inside
// `scheme://` or a URL path never matches, and with the same
// host-looking authority requirement as the whole-string variant.
const EMBEDDED_PROTOCOL_RELATIVE =
  /(?<=^|[\s"'`<([{])\/\/(?:\[[^\s\]]+\]|[^\s/?#"'`<>.:]*[.:][^\s/?#"'`<>]*|localhost)(?:[/?#][^\s"'`<>]*)?/gi;

function collectFromString(value: string, out: Candidate[], scanEmbedded: boolean): void {
  const whole = wholeStringCandidate(cleanLikeUrlParser(value));
  if (whole !== null) out.push({ url: whole });
  if (scanEmbedded) collectEmbedded(value, out);
}

/**
 * What the URL parser does to its input before reading a single
 * character of it: strip leading and trailing C0 controls and spaces,
 * then delete every tab and newline. Deciding "is this a URL" on the raw
 * string instead lets `"ht\ttp://host"` or `"\u0001http://host"` skip
 * validation and still reach `host` through a plain `fetch`.
 */
function cleanLikeUrlParser(value: string): string {
  let start = 0;
  let end = value.length;
  while (start < end && isEdgeNoise(value.charCodeAt(start))) start += 1;
  while (end > start && isEdgeNoise(value.charCodeAt(end - 1))) end -= 1;
  const stripped = start === 0 && end === value.length ? value : value.slice(start, end);
  // Wider than the parser's set (which stops at U+0020) so that values the
  // previous `trim()`-based scanner recognised are still recognised.
  return stripped.trim().replace(/[\t\n\r]/g, '');
}

function isEdgeNoise(code: number): boolean {
  return code <= 0x20;
}

function wholeStringCandidate(value: string): string | null {
  const match = LEADING_SCHEME.exec(value);
  if (!match) {
    // Validate the authority as if the URL resolves to https.
    return PROTOCOL_RELATIVE.test(value) ? `https:${value}` : null;
  }

  const rest = value.slice(match[0].length);
  // Any scheme followed by an authority. The policy's allowedSchemes
  // decides the outcome, so file:// or gopher:// are rejected, not skipped.
  if (rest.startsWith('//')) return value;
  // A bare `https:` names a protocol, not a target.
  if (rest === '') return null;

  const scheme = match[1]!.toLowerCase();
  // Not followed by `//`, and still a URL to the parser. Anything here
  // that fails to parse is reported as blocked rather than ignored.
  if (SPECIAL_SCHEMES.has(scheme)) return namesNoHost(rest) ? null : value;
  // `file:/etc/passwd` and `file:\\server\share` parse too. A path
  // separator is required so labels such as "File: report.pdf" stay prose.
  if (scheme === 'file' && (rest.startsWith('/') || rest.startsWith('\\'))) return value;
  // Schemes without an authority (mailto:, urn:, data:) are not URL-fetch
  // surfaces and stay ignored.
  return null;
}

/**
 * "HTTP: The Definitive Guide" — a special scheme, a colon, a space. The
 * parser reads what follows as the authority, and a space is a forbidden
 * host code point, so such a value cannot be fetched and is left alone as
 * prose. Two things keep that true and are checked here:
 *
 * - an `@` in the authority turns everything before it into userinfo,
 *   where a space is allowed: `http: x@host` is `http://%20x@host/`;
 * - only U+0020 counts. Tab and newline are already deleted, and other
 *   blanks (zero-width space, byte-order mark) are dropped by IDNA
 *   mapping, leaving a valid host behind.
 */
function namesNoHost(rest: string): boolean {
  if (!rest.startsWith(' ')) return false;
  for (const char of rest) {
    if (char === '@') return false;
    if (char === '/' || char === '\\' || char === '?' || char === '#') break;
  }
  return true;
}

interface EmbeddedOccurrence {
  start: number;
  /** End of scheme + authority: everything validation can depend on. */
  authorityEnd: number;
  tokenEnd: number;
  /** First URL of its whitespace-delimited run. */
  first: boolean;
}

function isSlashOrBackslash(char: string): boolean {
  return char === '/' || char === '\\';
}

// A special scheme, possibly glued to preceding text ("seehttp:host"),
// which then fails closed as an unknown scheme. `ws`/`wss` must match
// exactly: as suffixes they are ordinary English ("rows:5", "views:10").
function namesSpecialScheme(scheme: string): boolean {
  return (
    SPECIAL_SCHEMES.has(scheme) ||
    scheme.endsWith('http') ||
    scheme.endsWith('https') ||
    scheme.endsWith('ftp')
  );
}

function collectEmbedded(value: string, out: Candidate[]): void {
  // Pass 1: find every place a URL starts. Each colon is visited once and a
  // scheme run never reaches back past the previous colon, so this is linear.
  const occurrences: EmbeddedOccurrence[] = [];
  let floor = 0;
  let tokenEnd = 0;
  let lastAuthorityEnd = 0;
  for (let colon = value.indexOf(':'); colon !== -1; colon = value.indexOf(':', colon + 1)) {
    let start = colon;
    while (start > floor && SCHEME_CHAR.test(value.charAt(start - 1))) start -= 1;
    while (start < colon && !SCHEME_START.test(value.charAt(start))) start += 1;
    floor = colon + 1;
    if (start === colon) continue;

    const scheme = value.slice(start, colon).toLowerCase();
    const special = SPECIAL_SCHEMES.has(scheme);
    let host = colon + 1;
    if (value.startsWith('//', host)) {
      host += 2;
    } else if (colon < lastAuthorityEnd || !namesSpecialScheme(scheme)) {
      // Inside the enclosing URL's authority a colon separates a port or
      // password ("http://ftp:21/"); that URL is validated as a whole.
      continue;
    }
    // The parser skips any further slashes or backslashes of a special scheme.
    if (special || !value.startsWith('//', colon + 1)) {
      while (host < value.length && isSlashOrBackslash(value.charAt(host))) host += 1;
    }
    if (host === value.length || URL_END.test(value.charAt(host))) continue;

    const first = host >= tokenEnd;
    if (first) {
      tokenEnd = host;
      while (tokenEnd < value.length && !URL_END.test(value.charAt(tokenEnd))) tokenEnd += 1;
    }
    let authorityEnd = host;
    while (authorityEnd < tokenEnd) {
      const char = value.charAt(authorityEnd);
      if (char === '/' || char === '?' || char === '#' || (char === '\\' && special)) break;
      authorityEnd += 1;
    }
    lastAuthorityEnd = authorityEnd;
    occurrences.push({ start, authorityEnd, tokenEnd, first });
  }

  // Pass 2: one candidate per occurrence. A run such as
  // "https://ok.example/,http://169.254.169.254/x" is a single URL to the
  // parser, and two to a handler that splits on the comma — so the second
  // one is validated in its own right. A later URL is cut where the next
  // one starts, never before its own authority ends: path, query and
  // fragment cannot change the verdict, so the cut one validates exactly as
  // its full tail would, without re-reading the tail once per URL.
  let budget = value.length * 8 + 1024;
  for (let i = 0; i < occurrences.length; i += 1) {
    const occurrence = occurrences[i]!;
    let end = occurrence.tokenEnd;
    if (!occurrence.first) {
      const next = occurrences[i + 1];
      const boundary = next && next.start < occurrence.tokenEnd ? next.start : occurrence.tokenEnd;
      end = Math.max(occurrence.authorityEnd, boundary);
    }
    budget -= end - occurrence.start;
    if (budget < 0) {
      // Only reachable when authorities overlap ("http:http:http:…").
      // Validating part of such a string would be a silent skip.
      const url = value.slice(occurrence.start, Math.min(end, occurrence.start + 200));
      out.push({
        url,
        error: new SsrfGuardError(
          'blocked_other',
          'Too many overlapping URL-like values in one string to validate each one',
          { url },
        ),
      });
      break;
    }
    out.push({ url: trimEmbeddedTail(value.slice(occurrence.start, end)) });
  }

  for (const match of value.matchAll(EMBEDDED_PROTOCOL_RELATIVE)) {
    out.push({ url: `https:${trimEmbeddedTail(match[0])}` });
  }
}

const CLOSING_BRACKETS: Record<string, string> = { ')': '(', ']': '[', '}': '{' };

// "see https://evil.example/x)." — the sentence's punctuation is not part
// of the URL. Closing brackets are only trimmed when unbalanced, so
// `https://en.example.org/wiki/Foo_(bar)` survives intact. Host-level
// policy decisions are unaffected either way — only the path can lose
// characters here.
function trimEmbeddedTail(candidate: string): string {
  // Count each bracket kind at most once, even when prose ends with a run
  // of unmatched closers. Only closing brackets and punctuation are removed.
  const excess: Record<string, number> = {};
  let end = candidate.length;
  while (end > 0) {
    const last = candidate.charAt(end - 1);
    if ('.,;:!?\'"`'.includes(last)) {
      end--;
      continue;
    }
    const opener = CLOSING_BRACKETS[last];
    if (!opener) break;
    const remaining = excess[last] ?? bracketExcess(candidate, opener, last);
    if (remaining <= 0) break;
    excess[last] = remaining - 1;
    end--;
  }
  return candidate.slice(0, end);
}

function bracketExcess(value: string, opener: string, closer: string): number {
  let excess = 0;
  for (const char of value) {
    if (char === closer) excess++;
    if (char === opener) excess--;
  }
  return excess;
}

function formatErrorPayload(error: SsrfGuardError, url: string): GuardErrorPayload {
  return {
    error: 'ssrf_blocked',
    reason: error.reason,
    url,
    message: error.message,
    guidance: GUIDANCE,
  };
}
