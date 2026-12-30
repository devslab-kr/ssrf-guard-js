# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.8.0] - 2026-12-30

### Security

- The tool-input scanner now recognises every spelling the URL parser
  accepts for `http`, `https`, `ws`, `wss` and `ftp`: one slash, no
  slashes, backslashes, tabs or newlines inside the scheme, and leading
  control characters (`http:/host`, `http:host`, `http:\\host`). These
  skipped validation before and were still fetched. `file:/path` is
  collected too. A value in these shapes that does not parse is blocked.
  The one exception is prose: a scheme name, a colon and a space with no
  `@` before the first `/`, `?` or `#` ("HTTP: The Definitive Guide").
  The URL parser rejects the space as a host character, so such a value
  cannot be fetched. `http: x@host` parses (the space lands in the
  userinfo) and is validated.
  / 도구 입력 스캐너가 URL 파서가 `http`, `https`, `ws`, `wss`, `ftp`에
  대해 받아 주는 모든 표기를 인식합니다: 슬래시 하나, 슬래시 없음, 백슬래시,
  스킴 안의 탭과 줄바꿈, 앞에 붙은 제어 문자(`http:/host`, `http:host`,
  `http:\\host`). 전에는 검증을 건너뛰고도 fetch됐습니다. `file:/path`도
  수집합니다. 이런 모양인데 파싱되지 않는 값은 차단합니다. 예외는 산문
  하나뿐입니다: 스킴 이름, 콜론, 공백이 이어지고 첫 `/`, `?`, `#` 앞에
  `@`가 없는 값("HTTP: The Definitive Guide"). URL 파서가 host에 든 공백을
  거부하므로 이런 값은 fetch할 수 없습니다. `http: x@host`는 파싱되므로
  (공백이 userinfo로 들어감) 검증합니다.
- `scanEmbedded` validates every URL in a run without whitespace, so
  `https://ok.example/,http://169.254.169.254/x` no longer hides the
  second URL behind the first.
  / `scanEmbedded`가 공백 없이 이어진 URL을 하나씩 모두 검증합니다.
  `https://ok.example/,http://169.254.169.254/x`에서 둘째 URL이 첫째 뒤에
  가려지지 않습니다.
- `guardToolInputJson` scans text that is not JSON as a single string
  instead of reporting no violation.
  / `guardToolInputJson`이 JSON이 아닌 텍스트를 위반 없음으로 보고하지 않고
  문자열 하나로 검사합니다.
- `createHonoUrlGuard` scans every body that is not actually multipart,
  whatever its `Content-Type` says. A JSON body sent as `text/plain`,
  `application/octet-stream`, `multipart/form-data` or with no type used
  to reach the handler unscanned. The multipart exclusion now needs both
  the label, with a boundary, and a body that opens with that boundary's
  delimiter line; the label alone exempts nothing. Repeated query
  parameters and form fields are scanned in full.
  / `createHonoUrlGuard`가 실제로 multipart가 아닌 모든 body를
  `Content-Type`과 상관없이 검사합니다. 전에는 `text/plain`,
  `application/octet-stream`, `multipart/form-data`로, 또는 타입 없이 보낸
  JSON body가 검사 없이 핸들러에 도달했습니다. multipart 제외는 이제 boundary가
  있는 라벨과, 그 boundary의 구분선으로 시작하는 body가 둘 다 있어야
  적용됩니다. 라벨만으로는 아무것도 면제되지 않습니다. 반복된 query
  파라미터와 form 필드도 모든 값을 검사합니다.
- `createExpressUrlGuard` also reads a string or `Buffer` body as JSON and
  as urlencoded pairs.
  / `createExpressUrlGuard`가 문자열이나 `Buffer` body를 JSON과 urlencoded
  쌍으로도 읽습니다.
- Both middlewares skip the urlencoded reading for one kind of body: a
  JSON object or array whose `Content-Type` is a single JSON type. There
  it would split an allowed URL's own query
  (`?next=1&redirect_uri=https%3A%2F%2F…`) into a second URL and reject a
  request that was accepted before. Under any other type the reading
  stays, because a form parser then reads pairs out of JSON text
  (`{"a":"x&u=http://10.0.0.5/"}` has a field `u`). So the same nested
  URL in a JSON body sent with a non-JSON type, for example `curl -d`
  without a `Content-Type` header, is rejected.
  / 두 미들웨어 모두 한 가지 body에서는 urlencoded 읽기를 건너뜁니다:
  `Content-Type`이 JSON 타입 하나인 JSON 객체나 배열. 여기서 그 읽기는
  허용된 URL 자신의 query(`?next=1&redirect_uri=https%3A%2F%2F…`)를 둘째
  URL로 쪼개서, 전에는 통과하던 요청을 거부하게 됩니다. 다른 타입에서는
  읽기를 유지합니다. 그때는 form 파서가 JSON 텍스트에서 쌍을 읽어 내기
  때문입니다(`{"a":"x&u=http://10.0.0.5/"}`에는 `u` 필드가 있습니다).
  그래서 같은 중첩 URL이라도 JSON이 아닌 타입으로 보낸 JSON body, 예를 들어
  `Content-Type` 헤더 없이 `curl -d`로 보낸 body는 거부됩니다.
- `ssrfGuardVitePlugin` matches routes and parameter names
  case-insensitively and on the percent-decoded, normalised path, and scans
  every value of a repeated parameter. `/API/crawl?URL=…` and
  `/api/%63rawl` used to pass.
  / `ssrfGuardVitePlugin`이 라우트와 파라미터 이름을 대소문자 구분 없이,
  percent 디코딩과 정규화를 거친 path로 비교하고, 반복된 파라미터의 모든 값을
  검사합니다. 전에는 `/API/crawl?URL=…`과 `/api/%63rawl`이 통과했습니다.
- `isPrivateOrLocalIp` and both DNS checks in `safeFetch` block
  `240.0.0.0/4`, `192.0.0.0/24` and IPv4-translated `::ffff:0:a.b.c.d`
  addresses. `isPrivateOrLocalIp` accepts bracketed and zone-suffixed
  input. `safeFetch` blocks a DNS answer that is not an IP address.
  / `isPrivateOrLocalIp`와 `safeFetch`의 두 DNS 검사가 `240.0.0.0/4`,
  `192.0.0.0/24`, IPv4-translated `::ffff:0:a.b.c.d` 주소를 차단합니다.
  `isPrivateOrLocalIp`는 대괄호로 감싼 입력과 zone이 붙은 입력을 받습니다.
  `safeFetch`는 IP 주소가 아닌 DNS 응답을 차단합니다.
- `sameSitePolicy` no longer turns `https://www.com/` into the suffix
  `com`, or `https://www.co.uk/` into `co.uk`; those fall back to exact
  hosts. It throws `SsrfGuardError` for IP literals, `localhost`,
  single-label names and internal suffixes such as `.internal` and
  `.local`.
  / `sameSitePolicy`가 `https://www.com/`을 suffix `com`으로,
  `https://www.co.uk/`를 `co.uk`로 만들지 않고 exact host로 물러납니다.
  IP literal, `localhost`, 점이 없는 이름, `.internal`이나 `.local` 같은
  내부 suffix에는 `SsrfGuardError`를 던집니다.

### Changed

- **Behaviour change:** `createHonoUrlGuard` buffers at most
  `maxBodyBytes` (default 1 MiB) and answers `413` to a larger body.
  Routes that accept larger bodies must raise `maxBodyBytes` or set
  `oversizedBody: 'pass'`.
  / **동작 변경:** `createHonoUrlGuard`가 body를 최대 `maxBodyBytes`(기본
  1 MiB)까지만 버퍼링하고 더 큰 body에는 `413`으로 응답합니다. 더 큰 body를
  받는 라우트는 `maxBodyBytes`를 올리거나 `oversizedBody: 'pass'`를
  지정해야 합니다.
- **Behaviour change:** `sameSitePolicy` throws for non-public hosts it
  used to accept, and whole-string values such as `http:host` are now
  violations.
  / **동작 변경:** `sameSitePolicy`가 전에는 받아 주던 비공개 host에서
  예외를 던지고, 값 전체가 `http:host` 같은 문자열은 이제 위반입니다.

### Added

- `createHonoUrlGuard` options `maxBodyBytes`, `oversizedBody` and
  `rejectUnscannableBodies` (answers `415` when `multipart/form-data`
  appears anywhere in `Content-Type`, including a comma-joined value).
  / `createHonoUrlGuard` 옵션 `maxBodyBytes`, `oversizedBody`,
  `rejectUnscannableBodies`(`Content-Type` 어디에든, 쉼표로 이어 붙인
  값에도 `multipart/form-data`가 있으면 `415`로 응답).
- `MinimalExpressRequest.headers` (optional). The Express guard reads
  `content-type` from it to interpret an unparsed body.
  / `MinimalExpressRequest.headers`(선택). Express 가드가 파싱되지 않은
  body를 해석하려고 여기서 `content-type`을 읽습니다.
- `guardToolInput` reads `URL` instances and the contents of `Map` and
  `Set`.
  / `guardToolInput`이 `URL` 인스턴스와 `Map`, `Set`의 내용을 읽습니다.

### Fixed

- `guardToolInput` no longer overflows the stack on deeply nested input or
  loops forever on cyclic references.
  / `guardToolInput`이 깊게 중첩된 입력에서 스택이 넘치거나 순환 참조에서
  끝나지 않던 문제를 고쳤습니다.
- The root, `/hono` and `/vite` entry points no longer import `node:url`
  at load time, so they load on runtimes without Node built-ins as
  documented. Host normalisation gives the same results.
  / 루트, `/hono`, `/vite` 엔트리 포인트가 로드 시점에 `node:url`을
  import하지 않습니다. 문서대로 Node 내장 모듈이 없는 런타임에서도 로드됩니다.
  host 정규화 결과는 같습니다.
- `safeFetch` reuses one pinned connection agent across calls instead of
  creating one per call when the policy is passed as plain options.
  / policy를 일반 옵션으로 넘길 때 `safeFetch`가 호출마다 pinning용 연결
  agent를 새로 만들지 않고 하나를 재사용합니다.

## [0.7.5] - 2026-12-29

### Fixed

- Reduced repeated work when scanning long tool inputs for embedded URLs.
  URL handling and the public API are unchanged.
  / 긴 도구 입력에서 URL을 찾을 때 반복 작업을 줄였습니다.
  기존 URL 처리 방식과 공개 API는 유지됩니다.

### Dependencies

- Updated the optional `undici` peer range for DNS pinning to
  `^6.29.1 || ^7.30.1 || >=8.12.2`. On Deno 2.3.6, use `undici@^7.30.5`.
  / DNS 피닝용 선택 의존성 `undici`의 지원 버전을 조정했습니다.
  Deno 2.3.6에서는 `undici@^7.30.5`를 사용하세요.

## [0.7.4]

### Security

- Hardened IPv6 private-network classification in `isPrivateOrLocalIp` and
  both DNS checks in `safeFetch`. Local-use translation space is blocked
  even when used for public destinations. URL-only checks are unchanged.
  / `isPrivateOrLocalIp`와 `safeFetch`의 두 DNS 검사에서 IPv6 사설망 판정을
  강화했습니다. 로컬 변환용 대역은 공개 목적지로 변환될 때도 차단합니다.
  URL 전용 검사는 그대로입니다.

### Fixed

- Both guarded fetches follow only 301, 302, 303, 307 and 308. An
  unparseable Location now raises `blocked_redirect` without including
  the raw header. Bodyless HEAD and 304 responses preserve their length
  metadata even when it exceeds `maxBytes`.
  / 두 fetch 함수가 301, 302, 303, 307, 308만 따라가며 잘못된 Location은
  원문 노출 없이 `blocked_redirect`로 처리합니다. 본문이 없는 HEAD·304
  응답에서 크기 헤더가 `maxBytes`를 넘어도 응답을 그대로 반환합니다.
- Verified DNS pinning on Deno 2.3.6 with undici 7.30.5 and clarified
  the error when a required peer cannot load. The optional peer range
  and the DNS checks are unchanged.
  / Deno 2.3.6과 undici 7.30.5 조합에서 DNS 피닝을 검증하고 필수 피닝에
  필요한 모듈을 불러올 수 없을 때의 오류 안내를 개선했습니다.
  선택적 의존성의 허용 범위와 DNS 검사 정책은 유지했습니다.

## [0.7.3] - 2026-11-09

### Changed

- Republish — no code changes. npm releases now go through Trusted
  Publishing (OIDC from `publish.yml`, Node 24 / npm 11) instead of a
  long-lived token; this version validates the connection.
  / 재배포 — 코드 무변경. npm 발행이 토큰 대신 Trusted Publishing(OIDC)으로
  전환되었고, 이 버전이 그 연결을 검증합니다.

## [0.7.2] - 2026-08-17

### Security

- Raised the optional `undici` peer floor to security-patched release lines
  (`^6.28.0 || >=7.29.0`). This prevents package managers from selecting the
  vulnerable `7.0.0`–`7.28.x` range when they auto-install the peer for
  `safeFetch` DNS pinning. Updated the verification toolchain to `undici`
  8.10.0 and Hono 4.13.2 as well. No runtime API or guard behavior changed.

## [0.7.1] - 2026-08-09

### Security

- **`::` (the IPv6 unspecified address) and `fec0::/10` (IPv6 site-local)
  were classified as public.** A hostname resolving to either passed
  `blockPrivateNetworks`. Connecting to `::` reaches the local host — it
  is the IPv6 counterpart of `0.0.0.0`, which was already blocked — and
  `fec0::/10`, though deprecated by RFC 3879, is still routed on networks
  that predate the deprecation, which is exactly where an internal
  service lives.

  Both were found by the first [JVM ↔ JS parity audit](docs/parity.md):
  the Java sibling catches them through `InetAddress.isAnyLocalAddress()`
  and `isSiteLocalAddress()`, and this side had no equivalent. Measured
  against the built package rather than inferred from the source.

  Affects `safeFetch`'s DNS checks and any direct use of
  `isPrivateOrLocalIp`. URL-time checks were unaffected — an IP-literal
  URL such as `http://[::]/` was already rejected by
  `rejectIpLiteralHosts`.

### Documentation

- Added [`docs/parity.md`](docs/parity.md) (with a Korean twin): the
  checklist for comparing this package against the JVM sibling, and the
  findings of the first audit — including two the Java side is fixing
  ([ssrf-guard#20](https://github.com/devslab-kr/ssrf-guard/pull/20)) and
  one deliberately left open.

## [0.7.0] - 2026-08-08

Two additions, both from the same production integration: a policy
helper for the "known endpoint" case, and a Hono middleware for the
runtime this package's Workers half was built for. Nothing existing
changes.

### Added

- `singleHostPolicy(url, overrides?)` — the sibling of `sameSitePolicy`,
  for the other intent. Locks a fetch, redirects included, to the given
  URL's **origin**: scheme, host, **and port**. No `www.` peer, no
  subdomains. Use it for a registered API base, a webhook target, a
  configured upstream — anywhere the exact endpoint is known and anything
  else is a mistake; `sameSitePolicy` remains the one for a site a user
  submitted.

  Locking the port is the part that is easy to get wrong by hand: the
  default `allowedPorts` is `[-1, 80, 443]`, so a hand-written
  `{ exactHosts: [u.hostname] }` derived from a base like
  `https://api.example.com:8443/v1` **rejects its own base URL** —
  quietly, and only on non-standard-port deployments.

- `createHonoUrlGuard(policy, options?)` at
  `@devslab/ssrf-guard-js/hono` — Hono middleware, the Workers-native
  counterpart to `createExpressUrlGuard`. Scans query parameters (and
  optionally path parameters and the request body) for URLs the policy
  rejects, and answers with the same structured `ssrf_blocked` payload
  instead of letting the handler fetch them.

  Typed structurally against the shape of a Hono context rather than
  importing Hono, so the package stays dependency-free. A separate entry
  point, so nothing lands in the root bundle.

  **Body scanning covers `application/json` (and `+json`) and
  `application/x-www-form-urlencoded`. `multipart/form-data` is not
  scanned** — parsing it would buffer uploaded files inside a check that
  runs on every request. Route uploads past this middleware, or validate
  their URL fields in the handler. Hono caches parsed bodies, so the
  middleware reading the body does not consume it.

## [0.6.1] - 2026-08-08

### Security

- **`safeFetch` performed no DNS checks at all on Bun when DNS pinning was
  active.** A host that resolved to a private or loopback address was
  fetched successfully instead of being rejected with
  `blocked_private_ip`. Node and Deno were never affected.

  Pinned mode enforced the private-IP rule inside `undici`'s
  `Agent({ connect: { lookup } })` callback, and skipped the pre-connect
  check on the grounds that the connector would do it. Bun accepts that
  option and never invokes the callback, so neither check ran. Verified
  directly: with a live listener on loopback, `safeFetch` returned
  HTTP 200 on Bun 1.3.3 for a host resolving to `127.0.0.1`.

  The trigger was the **default**. `pinDns` unset pins automatically
  whenever `undici` is installed, so a Bun user lost the guard without
  opting into anything — and `pinDns: true`, the hardening option, was
  the surest way to disable it.

  **Fixed** by always running the pre-connect DNS validation, pinned or
  not. Pinning remains defence in depth: where the runtime honours the
  hook it still collapses the check and the socket onto one resolution
  and closes the rebinding window. Where it does not, the private-IP
  guard now holds regardless. See
  [JS-016](docs/decisions.md#js-016--a-guard-may-not-depend-on-the-host-honouring-a-hook).

  **Scope.** Bun only, `safeFetch` only, and only with `undici` present.
  `guardedFetch`, `validateUrl`, `checkUrl`, and the tool-input guards
  were unaffected, as were URL-time checks — an IP-literal URL such as
  `http://127.0.0.1/` was still rejected. Exploiting it required a
  *hostname* that resolves to a private address: DNS rebinding, an
  internal hostname, or attacker-controlled DNS — precisely the threat
  `blockPrivateNetworks` exists to stop.

  **If you run `safeFetch` on Bun, upgrade.** No API or config change is
  needed.

### Added

- Regression coverage for a runtime that accepts `connect.lookup` and
  ignores it, so the Node-only test suite can fail on this class of bug
  instead of passing while the guard is off.

## [0.6.0] - 2026-08-08

Both additions close gaps found by reading how the first production
consumer had to work around their absence. Defaults and existing
signatures are unchanged: `checkUrl` is new API, and `maxBytes` is off
unless you set it.

### Added

- `checkUrl(url, policy)` and `isUrlAllowed(url, policy)` — ask the policy
  about a URL without exceptions, for the decisions that surround a
  guarded fetch: which links a crawler enqueues, which of a batch to
  report as rejected. `checkUrl` returns
  `{ allowed: true, url }` or `{ allowed: false, error }` (read
  `error.reason` for a stable `BlockReason`); `isUrlAllowed` is the
  boolean form. Also available as `UrlPolicy.check()`.

  These run the same code path as `validateUrl` — they are implemented by
  catching it, not by re-deriving the checks — so a predicate can never
  drift from what the fetch guards actually enforce. Callers were
  otherwise hand-writing host comparisons that already disagreed with
  `sameSitePolicy`, silently dropping apex ↔ `www` links the guard would
  have allowed.

  URL-time only: there is no non-throwing equivalent of `safeFetch`'s DNS
  checks, because answering that requires actually resolving.
- `maxBytes` option for `safeFetch` and `guardedFetch` — a response-size
  cap that is enforced rather than applied after the fact. Checked twice,
  because either alone is insufficient: an oversized `Content-Length` is
  rejected before a byte is read, and a streaming count catches bodies
  that omit or understate it. An endpoint that streams without end can no
  longer exhaust the caller.

  Exceeding the cap raises an `SsrfGuardError` with the new
  `blocked_response_size` reason — never a silent truncation, which would
  hand back a partial document with no signal that it is partial. Must be
  a non-negative integer; anything else (a `NaN` from a bad env parse,
  say) throws a `TypeError` before the request is made rather than
  disabling the cap silently.

  Note that a capped response is a new `Response` object, so
  `Response.url` is not carried over — use `onFinalUrl`, which is more
  reliable anyway.

### Changed

- `BlockReason` gains `blocked_response_size`. Consumers that exhaustively
  switch over the union will need a new branch.

## [0.5.1] - 2026-08-08

Maintenance release. Nothing in the published package behaves
differently — every change here is to how it is built and released.

### Changed

- Build toolchain moved to TypeScript 7 (native compiler): `typescript`
  devDependency `^5.9.3` → `^7.0.2`, `tsdown` `^0.22.3` → `^0.22.14`
  (first version whose peer range admits TS 7 for `.d.ts` generation).
  No consumer-facing change — the published artifacts, type
  declarations, and supported TypeScript versions for consumers are
  unaffected.
- Release workflow uses `softprops/action-gh-release` v3 (v2 runs on the
  deprecated Node 20 runtime). CI only.
- Releases now publish from a merge to `main` that changes `version` in
  `package.json`: the workflow tags, publishes, and creates the GitHub
  Release itself. Pushing a `vX.Y.Z` tag by hand still works and is
  unchanged. The gate is the npm registry rather than the tag, so
  ordinary merges are a no-op and a re-run can never double-publish.
  CI only.

### Documentation

- Added `docs/roadmap.md` and `docs/decisions.md`, with `.ko.md` twins:
  what has shipped, what is queued, what is deliberately not planned, and
  the reasoning behind the design decisions taken through 0.5.0.

## [0.5.0] - 2026-07-30

Both additions come from the first production consumer's integration
feedback; defaults and existing signatures are unchanged.

### Added

- `scanEmbedded` option for the LLM tool-input guards (`guardToolInput`,
  `guardToolInputJson`, `createGuardedToolHandler`). Opt-in scanning for
  URLs embedded **anywhere** inside argument strings: `scheme://` URLs
  and protocol-relative `//host` references buried mid-sentence
  (`"summarize http://169.254.169.254/ please"`) are extracted and
  validated against the policy. Strictly additive — everything the base
  whole-string scanner flags stays flagged — and deliberately
  aggressive: URL-shaped text inside prose or code snippets is
  validated too, so non-allowlisted hosts there count as violations.
  Prose punctuation stuck to the URL tail (`…/docs,` / `(…)`) is
  trimmed before validation; balanced parentheses in paths survive.
  Off by default, so existing behavior is unchanged.
- `onFinalUrl` option for `guardedFetch` and `safeFetch`: called with
  the final validated URL after all redirect hops have been followed.
  More reliable than `Response.url`, which some fetch implementations
  (including custom `fetchImpl`s and test fakes) leave empty — use it
  to attribute the fetched content to its true origin. Not called when
  the fetch throws.
- `GuardToolInputOptions` and the previously unexported
  `SafeFetchOptions` are now part of the public type surface.

## [0.4.0] - 2026-07-13

### Added

- `guardedFetch` — a runtime-agnostic guarded fetch for environments that
  cannot run `safeFetch`'s DNS checks (Cloudflare Workers, browsers, edge
  runtimes). Same redirect revalidation, cross-origin credential stripping,
  and `303`/`301`/`302`-`POST` method-downgrade semantics as `safeFetch`,
  minus DNS resolution and IP pinning — the policy allowlist is the primary
  control. Accepts a `fetchImpl` override for tests and instrumented clients.
- `sameSitePolicy(url, overrides?)` — derives a `UrlPolicyOptions` allowlist
  from a submitted URL, locking the whole fetch (redirects included) to that
  domain with a leading `www.` stripped. Overrides merge additively, so
  extra hosts can be allowlisted alongside.

### Changed

- `node:dns` is now imported lazily. Importing the package no longer
  requires a functional `node:dns` module — on runtimes without one,
  `safeFetch` throws a typed `SsrfGuardError` directing callers to
  `guardedFetch` instead of failing at module load.
- `safeFetch` and `guardedFetch` share one redirect-revalidation loop
  (internal refactor; behavior unchanged, covered by the existing suite).

## [0.3.0] - 2026-07-05

### Added

- Optional DNS pinning for `safeFetch`, closing the DNS-rebinding TOCTOU
  window. When the optional `undici` peer dependency is installed, the
  resolved addresses are validated **inside the socket connector**, so the
  check and the connection share a single DNS resolution. New
  `pinDns` option: `true` requires pinning (throws without `undici`),
  `false` disables it, unset pins automatically when `undici` is available.

## [0.2.0] - 2026-07-05

Stricter-by-default release. Things that may need attention when upgrading:

- Tool inputs containing non-http `scheme://` URLs (e.g. `s3://`, custom
  protocols) are now flagged unless the scheme is in `allowedSchemes`.
- Hosts whose DNS answer mixes public and private addresses are now blocked
  by `safeFetch` (previously allowed if any address was public).
- `safeFetch` no longer replays `Authorization`/`Cookie` headers or request
  bodies across cross-origin redirects — if you depended on that, send the
  follow-up request explicitly.

### Security

- `safeFetch` / `assertResolvedIpsAllowed` now fail closed when **any**
  resolved DNS address is private/local. Previously the request was allowed as
  long as at least one address was public, so an attacker-controlled DNS
  record returning a mixed public + private answer could pass the check while
  the actual connection used the private address.
- `safeFetch` no longer forwards credentials across origins: `Authorization`,
  `Proxy-Authorization`, and `Cookie` headers are stripped when a redirect
  changes the origin.
- `safeFetch` now follows the fetch spec's redirect semantics: `303` (and
  `301`/`302` for `POST`) downgrade to `GET` and drop the request body instead
  of replaying it against the redirect target.
- The tool-input URL scanner now collects **any** `scheme://` URL (not just
  `http`/`https`), so `file://`, `ftp://`, and `gopher://` URLs in tool input
  are validated and rejected by the policy's `allowedSchemes` instead of
  passing the guard silently. Protocol-relative `//host` strings are also
  collected and validated against the host policy. Authority-less schemes
  (`mailto:`, `urn:`, `data:`) remain ignored.

### Changed

- Portless URLs now count as the scheme's default port (`http`/`ws` → `80`,
  `https`/`wss` → `443`) for the `allowedPorts` check, so
  `allowedPorts: [443]` alone works for HTTPS-only policies. `-1` still
  matches portless URLs of schemes without a known default.

### Fixed

- `safeFetch` cancels redirect response bodies before following the next hop,
  releasing the underlying connection.
- `SsrfGuardError` thrown for unparseable URLs now preserves the original
  parse error as `cause`.

## [0.1.2] - 2026-07-05

### Security

- Fixed a guard bypass where URLs with uppercase or mixed-case schemes
  (`HTTP://`, `Https://`, ...) were not collected by the tool-input scanner and
  therefore skipped policy validation entirely. This affected
  `guardToolInput`, `guardToolInputJson`, `createGuardedToolHandler`,
  `createExpressUrlGuard`, and `ssrfGuardVitePlugin`. Scheme detection is now
  case-insensitive, matching WHATWG URL scheme semantics. `validateUrl` and
  `safeFetch` were not affected — they already lowercased the scheme before
  checking it.

## [0.1.1] - 2026-06-18

### Changed

- Published under the `@devslab` npm organization scope.
- Release workflow verifies that the pushed tag matches `package.json` version.

## [0.1.0] - 2026-06-18

### Added

- Initial release: `UrlPolicy` / `validateUrl` (scheme, host allowlist, port,
  userinfo, IP-literal checks), private-network IP classification,
  `safeFetch` with DNS and redirect re-validation, LLM tool-input guards
  (`guardToolInput`, `guardToolInputJson`, `createGuardedToolHandler`),
  Express middleware, and a Vite dev-server plugin.
