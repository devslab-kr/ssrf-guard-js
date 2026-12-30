# JVM ↔ JS parity

[한국어](parity.ko.md)

`@devslab/ssrf-guard-js` and [`kr.devslab:ssrf-guard`](https://github.com/devslab-kr/ssrf-guard)
ship the same security model in two languages. They do **not** share code,
a release train, or version numbers ([JS-010](decisions.md#js-010--version-lines-independent-of-the-jvm-sibling)) —
only the model. Nothing enforces that the two implementations still agree,
which is what this document is for.

**Why it exists.** The 0.1.2 / 3.1.1 uppercase-scheme bypass was present in
**both** libraries, because both had independently written the same
URL-collection filter and both got it wrong the same way. A divergence
between the two is not a cosmetic inconsistency: whichever side is looser
is a hole, and nobody is looking at the seam.

## When to walk this

Whenever **either** side changes core logic — the scanner, IP
classification, redirect handling, or the block-reason vocabulary. Not on
adapter or docs changes.

## The checklist

| # | Area | What to compare |
| --- | --- | --- |
| 1 | **Scanner collection** | Which strings become candidates: scheme forms, case sensitivity, protocol-relative `//host`, authority-less schemes, embedded (`scanEmbedded`) patterns, tail trimming |
| 2 | **IP classification** | Every private/local range, both families: IPv4 table, IPv6 table, IPv4-mapped and 6to4 unwrapping, unspecified and site-local |
| 3 | **Redirect semantics** | What is re-validated per hop, method downgrade, body dropping, credential stripping |
| 4 | **Block reasons** | The stable string vocabulary both sides emit |

**Compare behaviour, not source.** Reading two implementations side by side
is how the 0.1.2 bug survived review in the first place. Run the inputs
through both and compare outputs.

## Audit — 2026-12-30

A review of both repositories. The findings below are in the two areas
this document exists for: scanner collection and IP classification.

**Status.** The JS column is fixed on `main`, unreleased at the time of
writing. The same changes are being made on the JVM side in parallel.
They have **not** been run against each other yet, so nothing in this
section is in "Verified equivalent". Do that comparison, with the inputs
listed here, when both sides have released.

### Scanner collection

Each row is a string that a plain `fetch` (or `java.net.URL` plus an HTTP
client) resolves to a host, and that the scanner did not treat as a URL,
so it reached the tool without validation.

| # | Input shape | Example | JS before | JS now |
| --- | --- | --- | --- | --- |
| 1 | Special scheme with one slash, none, or backslashes | `http:/169.254.169.254/`, `http:169.254.169.254`, `http:\\169.254.169.254`, `https:evil.example` | ignored | collected and validated |
| 2 | Tab, CR or LF inside the scheme or before the colon | `"ht\ttp://169.254.169.254/"` | ignored | removed as the URL parser removes them, then validated |
| 3 | Leading C0 control characters | `"\u0001http://169.254.169.254/"` | ignored | stripped as the URL parser strips them, then validated |
| 4 | `file:` with one slash or backslashes | `file:/etc/passwd`, `file:\\server\share` | ignored | collected (rejected by the default `allowedSchemes`) |
| 5 | `scanEmbedded`: a second URL in the same whitespace-free run | `https://ok.example/,http://169.254.169.254/x` | only the first URL validated | every URL validated on its own |
| 6 | `scanEmbedded`: slashless special scheme mid-sentence | `see http:169.254.169.254 now` | ignored | collected and validated |
| 7 | Text that is not JSON passed to `guardToolInputJson` | `http://169.254.169.254/` | returned "no violation" | scanned as one string |

A value in one of these shapes that still does not parse is reported as
`blocked_other`, with one exception that the JVM side should match
exactly. A special scheme, a colon and a U+0020 space, with no `@` before
the first `/`, `\`, `?` or `#`, is prose ("HTTP: The Definitive Guide")
and is ignored: the space is a forbidden host code point, so no client can
fetch it. The two conditions are load-bearing. `http: x@host` parses,
because the space lands in the userinfo, and other blanks after the colon
(tab, newline, U+200B, U+FEFF) are removed or mapped away by the parser
and leave a valid host; all of those are validated.

Deliberately unchanged, and worth checking on the JVM side too:

- `mailto:`, `urn:`, `data:` and other schemes without `//` stay ignored.
- A bare `https:` with nothing after it is not a candidate.
- Protocol-relative detection still requires forward slashes (`//host`).
  `\\host` is not collected: it resolves against a base URL, and tool
  arguments have none.
- Embedded `ws:` and `wss:` are matched only as whole words. As suffixes
  they are ordinary text (`rows:5`, `views:10`). `http`, `https` and
  `ftp` are matched as suffixes too, so text glued to them fails closed.

JS-only, because they concern JavaScript values rather than the JSON text
both sides share: traversal no longer recurses (deep nesting used to throw
`RangeError`, cycles never returned), and `URL` instances, `Map` and `Set`
are read.

### IP classification

| # | Range | JS before | JS now |
| --- | --- | --- | --- |
| 8 | `240.0.0.0/4` (reserved, RFC 1112) | only `255.255.255.255` blocked | whole range blocked |
| 9 | `192.0.0.0/24` (IETF protocol assignments, RFC 6890) | public | blocked |
| 10 | `::ffff:0:a.b.c.d` (IPv4-translated, RFC 2765 SIIT) | classified as plain IPv6 | embedded IPv4 re-classified |
| 11 | A DNS answer that does not parse as an IP address | treated as public | blocked |

The JS IPv4 table is now: `0.0.0.0/8`, `10/8`, `100.64/10`, `127/8`,
`169.254/16`, `172.16/12`, `192.0.0.0/24`, `192.168/16`, `198.18/15`,
`224.0.0.0/4`, `240.0.0.0/4` (which contains broadcast).

Documentation ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`,
`2001:db8::/32`) are still classified as public on the JS side. Both test
suites use them as stand-ins for public addresses. Compare this on the JVM
side rather than assuming it.

## Audit — 2026-08-09

First run. Findings in both directions.

### Resolved

| # | Finding | Looser side | Fix |
| --- | --- | --- | --- |
| 1 | Tool-input scanner collected only `http(s)://`, and discarded other schemes before the policy saw them — `file://`, `gopher://`, `ftp://` passed in silence | **JVM** | [ssrf-guard#20](https://github.com/devslab-kr/ssrf-guard/pull/20), released in 3.3.0 |
| 2 | Protocol-relative `//host` not collected at all, though it inherits the caller's scheme at fetch time | **JVM** | same PR |
| 3 | `::` (IPv6 unspecified) classified as public — the JVM side catches it via `isAnyLocalAddress()` | **JS** | 0.7.1 |
| 4 | `fec0::/10` (IPv6 site-local, deprecated by RFC 3879 but still routed on older networks) classified as public — the JVM side catches it via `isSiteLocalAddress()` | **JS** | 0.7.1 |
| 5 | Redirect hops were re-validated differently by every adapter: `httpclient5` scheme + DNS, `okhttp` host + private IP, `jdkhttp` **nothing at all** — so port, userinfo and IP-literal rules were not re-applied on a hop | **JVM** | [ssrf-guard#21](https://github.com/devslab-kr/ssrf-guard/pull/21), released in 3.3.0 — for `jdkhttp` and `httpclient5` |

Findings 1 and 2 are the same shape as the bug that motivated this
document: a filter at the *collection* stage, letting a URL skip
validation entirely rather than being rejected by it.

Finding 5 produced a new core type, `RedirectGuard`, holding the one
definition of what a hop must pass. The loop cannot move to core the way
it lives in one place on the JS side — on the JVM each client owns its own
redirect loop — but the *decision* can, and each adapter improvising it
was the divergence.

### Open

| Finding | Looser side | Why it is still open |
| --- | --- | --- |
| **OkHttp** redirect hops still re-check only what the `Dns` layer sees — the host allowlist and private IPs. Scheme, port, userinfo and IP-literal rules are not re-applied | **JVM** | A network interceptor looks like the seam and is not one: OkHttp invokes it **after** the connection is established, so the request has already reached the internal host. Measured, not assumed — the attempt failed with `SocketException: Network is unreachable` against a metadata address, which is the socket having been opened. Closing it needs the `jdkhttp` treatment: disable OkHttp's own following and drive the loop, which changes that adapter's contract |

### Verified equivalent

- **IPv4 private ranges** — identical sets as of this audit: `0.0.0.0/8`,
  `10/8`, `100.64/10`, `127/8`, `169.254/16`, `172.16/12`, `192.168/16`,
  `198.18/15`, broadcast. Multicast is covered on both sides, in the v4
  table on JS and at the `InetAddress` level on the JVM. The JS table has
  since grown (`192.0.0.0/24`, `240.0.0.0/4`); see the
  [2026-12-30 audit](#audit--2026-12-30), where that addition is not yet
  verified against the JVM.
- **IPv4-mapped (`::ffff:`) and 6to4 (`2002::/16`) unwrapping** — both
  re-classify the embedded v4 address, so `::ffff:10.0.0.5` and
  `2002:0a00::1` are blocked on both.
- **Uppercase schemes** — fixed on both (0.1.2 / 3.1.1); re-confirmed.
- **Block-reason vocabulary** — identical, except `blocked_response_size`,
  which is JS-only because `maxBytes` is a JS-only feature
  ([JS-015](decisions.md#js-015--maxbytes-blocks-rather-than-truncates)).
  A JVM equivalent would need this reason too.

### Method

Findings 3 and 4 were measured, not inferred: the address list was run
through the built package and the results compared against what the JVM
helpers return, rather than reasoning from the two sources. Reasoning is
what produced the original bug.

```
false ::          ← JVM: isAnyLocalAddress() → true
false fec0::1     ← JVM: isSiteLocalAddress() → true
```

Finding 5's *attempted* fix was disproved the same way. An OkHttp network
interceptor looked like the right seam; the test against a metadata
address failed with `SocketException: Network is unreachable`, which is
the socket having been opened before the check ran. A code review would
have called that interceptor correct.

## Known-divergent by design

Not everything should match. These are deliberate:

- **`maxBytes` / `blocked_response_size`** — JS only, so far.
- **`checkUrl` / `isUrlAllowed`** — JS only; the JVM side has no
  non-throwing predicate.
- **`singleHostPolicy` / `sameSitePolicy`** — JS only.
- **Adapters** — the JVM ships six HTTP-client modules because those
  clients own request execution; JS wraps `fetch` and needs one
  ([roadmap](roadmap.md)).
- **Version numbers** — [JS-010](decisions.md#js-010--version-lines-independent-of-the-jvm-sibling).

A JS-only feature is not a parity failure. A JS-only feature that the JVM
side *also* has, implemented differently, is.
