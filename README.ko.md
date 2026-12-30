[![ssrf-guard-js](docs/assets/brand/readme-header.png)](https://devslab.kr/brand/open-source/)

# ssrf-guard-js

<!-- publisher:start -->
Open source by [데브스랩(DevsLab)](https://devslab.kr/).
<!-- publisher:end -->

[![npm](https://img.shields.io/npm/v/%40devslab%2Fssrf-guard-js)](https://www.npmjs.com/package/@devslab/ssrf-guard-js)
[![CI](https://github.com/devslab-kr/ssrf-guard-js/actions/workflows/ci.yml/badge.svg)](https://github.com/devslab-kr/ssrf-guard-js/actions/workflows/ci.yml)
![TypeScript](https://img.shields.io/badge/TypeScript-Ready-3178C6?logo=typescript&logoColor=white)
[![License](https://img.shields.io/badge/License-Apache--2.0-blue)](./LICENSE)

**[문서 사이트](https://devslab-kr.github.io/ssrf-guard-js/ko/)** · [예제](examples/workers/) · [로드맵](docs/roadmap.ko.md) · [결정 로그](docs/decisions.ko.md) · [정합성](docs/parity.ko.md) · [English](README.md)

JavaScript / TypeScript용 SSRF 방어 라이브러리입니다.

Java/JVM용 [`devslab-kr/ssrf-guard`](https://github.com/devslab-kr/ssrf-guard)의
핵심 보안 모델을 JS/TS로 옮깁니다.

- URL 검증: scheme, host allowlist, port, userinfo, IP literal 차단
- private/local network IP 분류: loopback, RFC 1918, link-local, CGNAT,
  벤치마킹 대역, IETF 프로토콜 할당(`192.0.0.0/24`), 예약 대역
  `240.0.0.0/4`, multicast, 그리고 IPv4 주소를 담는 모든 IPv6 형태
  (mapped, translated, NAT64, 6to4, Teredo)
- LLM tool-call JSON 안에 숨어 있는 URL 검사
- URL, DNS, redirect를 재검증하는 guarded fetch

## 설치

```bash
pnpm add @devslab/ssrf-guard-js
```

복붙해서 바로 따라 하는 튜토리얼은 문서 사이트를 보세요.

https://devslab-kr.github.io/ssrf-guard-js/ko/

## URL 검증

```ts
import { validateUrl } from '@devslab/ssrf-guard-js';

validateUrl('https://api.example.com/v1', {
  exactHosts: ['api.example.com'],
  allowedSchemes: ['https'],
  allowedPorts: [-1, 443],
});
```

`exactHosts`와 `suffixes`가 비어 있으면 아무 host도 허용하지 않습니다.
기본 동작은 fail-closed입니다.

`validateUrl`은 예외를 던집니다. fetch 주변의 판단 — 크롤러가 어떤 링크를 큐에
넣을지, 여러 URL 중 어떤 것을 거부로 보고할지 — 에는 예외 없이 물어보세요:

```ts
import { checkUrl, isUrlAllowed } from '@devslab/ssrf-guard-js';

const result = checkUrl(link, policy);
if (!result.allowed) log.debug(`skipped ${link}: ${result.error.reason}`);

const crawlable = links.filter((link) => isUrlAllowed(link, policy));
```

둘 다 `validateUrl`과 **같은 코드 경로**를 탑니다. 그래서 답이 언제나 fetch
가드의 판단과 일치합니다 — 손으로 쓴 host 비교는 그렇지 않습니다. URL 시점의
답이라는 점에 유의하세요: `safeFetch`의 DNS 검사에는 예외를 던지지 않는
대응물이 없습니다. 그걸 알려면 실제로 resolve해야 하기 때문입니다.

## LLM Tool Input Guard

```ts
import { guardToolInputJson } from '@devslab/ssrf-guard-js';

const violation = guardToolInputJson(
  JSON.stringify({ request: { target: 'http://169.254.169.254/latest/meta-data/' } }),
  { exactHosts: ['api.example.com'] },
);

if (violation) {
  return violation;
}
```

JSON 전체를 재귀적으로 검사합니다. URL이 nested object나 array 어디에 숨어 있어도
차단됩니다. `scheme://` URL 전부(정책의 `allowedSchemes`가 결과를 결정하므로
`file://`, `gopher://`는 기본 차단)와 protocol-relative `//host` 문자열을
수집해 host policy로 검증합니다.

URL 파서가 `http`, `https`, `ws`, `wss`, `ftp`에 대해 받아 주는 표기도
전부 수집합니다. `fetch`도 똑같이 받아 주기 때문입니다: `http:/host`,
`http:host`, `http:\\host`, scheme 안에 낀 탭이나 줄바꿈, 앞에 붙은 제어
문자. `file:/path`와 `file:\\server`도 수집합니다. 이런 모양인데 파싱되지
않는 값은 건너뛰지 않고 **차단**합니다. 네트워크 authority가 없는 scheme
(`mailto:`, `urn:`, `data:`)은 계속 무시하고, `https:`만 있는 값은 URL로
보지 않습니다. "HTTP: The Definitive Guide" 같은 산문도 무시합니다. scheme
이름, 콜론, 공백이 이어지고 첫 `/`, `?`, `#` 앞에 `@`가 없는 값은 파서가
host에 든 공백을 거부하므로 fetch할 수 없기 때문입니다. `http: x@host`는
파싱되므로 검증합니다.

JSON이 아닌 텍스트는 문자열 하나로 보고 검사하므로, object 대신 URL만 받은
tool도 보호됩니다. object를 받는 `guardToolInput`은 `URL` 인스턴스와
`Map`, `Set`의 내용도 읽고, 순환 참조에서 멈추지 않으며, 깊게 중첩된
입력에서도 스택이 넘치지 않습니다.

기본 동작은 문자열의 (trim된) 전체 값이 URL인 경우만 잡습니다. 긴 문장 한가운데
묻힌 URL — `"summarize http://169.254.169.254/ please"` — 까지 잡으려면
embedded 스캔을 opt-in 하세요:

```ts
guardToolInputJson(toolInput, policy, { scanEmbedded: true });
```

`scanEmbedded`는 엄격히 additive입니다(기본 스캐너가 잡던 것은 전부 그대로
잡습니다). 그리고 의도적으로 공격적입니다: 산문이나 코드 스니펫 안의 URL 모양
텍스트도 policy로 검증하므로, allowlist 밖의 host는 그 자리에서 위반으로
처리됩니다. URL 꼬리에 붙은 문장 부호(`…see https://spec.example/docs,`)는
검증 전에 잘라냅니다.

`scanEmbedded`를 켜면 공백 없이 이어진 URL도 하나씩 따로 검증합니다. 다른
URL의 path나 query 안에 든 URL도 마찬가지입니다:
`https://ok.example/,http://169.254.169.254/x`는 URL 두 개이고,
`https://ok.example/go?next=https://other.example/`는 `other.example`도
허용돼 있어야 통과합니다. URL은 공백이나 따옴표에서 끝납니다.

## Guarded Fetch

```ts
import { safeFetch } from '@devslab/ssrf-guard-js';

const response = await safeFetch('https://api.example.com/data', {
  exactHosts: ['api.example.com'],
  allowedSchemes: ['https'],
});
```

`safeFetch`는 URL을 검증하고 DNS 결과에 사설·로컬 IP가 하나라도 있으면
거부하며, 리디렉션 단계마다 다시 검증합니다. `safeFetch`와 `guardedFetch`는
`Location` 값이 있는 301, 302, 303, 307, 308만 따라갑니다. 대상을 해석할 수
없으면 `blocked_redirect`로 차단합니다. 출처가 바뀌면 `Authorization`,
`Proxy-Authorization`, `Cookie` 헤더를 제거합니다. 303에서는 GET과 HEAD를
제외한 메서드를, 301과 302에서는 POST를 GET으로 바꾸며 요청 본문을 버립니다.

사설망 차단이 켜져 있으면 `safeFetch`는 로컬 변환용 `64:ff9b:1::/48` 대역
전체를 거부합니다. 이 대역을 통해 공인 주소에 연결하는 네트워크에도 적용됩니다.
표준 NAT64 대역 `64:ff9b::/96`에서는 내장된 IPv4 주소로 차단 여부를 판단합니다.

`safeFetch`와 `guardedFetch` 모두 `onFinalUrl` 콜백을 받습니다 — 모든 redirect
hop을 따라간 뒤의 최종 검증 URL로 호출됩니다. 가져온 콘텐츠의 실제 출처를
라벨링할 때 쓰세요. 일부 fetch 구현(커스텀 `fetchImpl` 포함)은 `Response.url`을
비워 두므로 그보다 신뢰할 수 있습니다. fetch가 throw하면 호출되지 않습니다.

```ts
let finalUrl: URL | undefined;
const response = await safeFetch(input, policy, {
  onFinalUrl: (url) => {
    finalUrl = url;
  },
});
```

### 응답 크기 상한

둘 다 `maxBytes`를 받습니다. 끝없이 흘려보내는 응답이 호출부를 고갈시키지
못하게 합니다:

```ts
const res = await guardedFetch(url, policy, { maxBytes: 2_000_000 });
const body = await res.text(); // 상한을 넘기면 reject
```

본문이 있으면 읽기 전에 `Content-Length`를 확인하고 스트림을 읽는 동안
바이트를 누적해 검사합니다. 본문이 없는 HEAD·304 응답에서 헤더가 나타내는
크기는 실제로 전송되는 본문이 없으므로 `maxBytes`에 반영하지 않습니다.

상한 초과는 `blocked_response_size` 사유의 `SsrfGuardError`입니다 — **조용한
잘림이 아닙니다**. 잘림이었다면 부분 문서를 "부분"이라는 신호 없이 건네주게
됩니다. 잘라 쓰고 싶다면 에러를 잡아서 직접 결정하세요.

`maxBytes`는 음이 아닌 정수여야 합니다. 그 외의 값(예: 잘못된 env 파싱에서 온
`NaN`)은 요청 전에 `TypeError`로 던집니다 — 상한이 조용히 꺼지지 않도록. 상한이
적용된 응답은 새 `Response` 객체라 `Response.url`이 넘어오지 않습니다.
`onFinalUrl`을 쓰세요.

#### 어떤 `Response`가 돌아오나

돌아오는 객체는 항상 표준 `Response` 인터페이스를 갖지만 클래스는 호출에
따라 다릅니다. `instanceof Response`로 검사하지 마세요.

| 호출 | 돌아오는 객체 |
| --- | --- |
| `guardedFetch`, 또는 pinning 없는 `safeFetch`, `maxBytes` 없음 | `fetchImpl`(기본값: 전역 `fetch`)이 돌려준 객체 그대로 |
| DNS pinning이 켜진 `safeFetch`, `maxBytes` 없음 | `undici` 패키지의 `Response`. 전역 클래스와 다릅니다 |
| `maxBytes`를 준 모든 호출 | 바이트를 세는 스트림을 감싼 새 전역 `Response` |

상태 코드, 헤더, 스트리밍 본문은 세 경우 모두 같습니다. `Response.url`은
위 두 행에서는 내부 fetch가 채운 값이고 셋째 행에서는 비어 있습니다.
`redirected`는 내장 fetch에서 `false`입니다. 가드가 redirect를 한 hop씩
직접 따라가기 때문입니다. 최종 URL은 `onFinalUrl`로 받으세요.

두 클래스를 일부러 하나로 맞추지 않았습니다. pinning된 응답을 전역
`Response`로 다시 감싸면 `Response.url`이 사라지고, pinning된 dispatcher를
전역 `fetch`에 넘기는 방식은 런타임에 내장된 undici와 설치한 undici의
버전이 맞을 때만 동작합니다.

### DNS pinning (optional)

기본 동작은 DNS 검증과 실제 연결이 hostname을 따로 resolve하므로 작은
DNS-rebinding 창이 남습니다. optional [`undici`](https://www.npmjs.com/package/undici)
의존성을 설치하면 이 창이 닫힙니다:

```bash
pnpm add undici
```

선택 의존성 `undici`의 지원 범위는 `^6.29.1 || ^7.30.1 || >=8.12.2`입니다.

`undici`가 있으면 `safeFetch`는 resolve된 주소를 **socket connector 안에서도**
검증합니다 — 검증과 연결이 하나의 DNS resolution을 공유하는, Java Apache
HttpClient adapter와 같은 socket-level pinning입니다. 연결 전 DNS 검사는 모든
모드에서 그대로 실행됩니다. pinning은 리바인딩 창을 좁힐 뿐, 결코 유일한 검사가
아닙니다
([JS-016](docs/decisions.ko.md#js-016--가드는-호스트가-훅을-존중해-주는-데-기대면-안-된다)).
`pinDns` 옵션으로 명시적 제어가 가능합니다:

```ts
await safeFetch(url, policy, { pinDns: true }); // pinning 필수 (undici 없으면 throw)
await safeFetch(url, policy, { pinDns: false }); // check-then-fetch 강제
```

`undici` 없이는 check-then-fetch로 동작합니다. 그것도 강한 가드레일이지만,
위험도가 높은 임의 URL 크롤링은 strict allowlist나 별도 guarded egress
service를 사용하세요.

## Runtime 지원: Node · Bun · Deno · Cloudflare Workers

모든 보장이 모든 runtime에서 살아남는 건 아닙니다. 어느 절반을 쓰게 되는지
알고 시작하세요:

| Surface | Node | Bun | Deno | Cloudflare Workers |
| --- | --- | --- | --- | --- |
| `validateUrl` / `UrlPolicy` / `HostPolicy` | ✅ | ✅ | ✅ | ✅ (순수 URL/문자열 검증) |
| `guardToolInput` / `guardToolInputJson` / `createGuardedToolHandler` | ✅ | ✅ | ✅ | ✅ |
| `guardedFetch` + `sameSitePolicy` (URL-time + redirect 재검증) | ✅ | ✅ | ✅ | ✅ |
| `safeFetch` (DNS 검증 추가) | ✅ | ✅ | ✅ | ❌ 런타임에서 throw |
| `undici` DNS pinning | ✅ optional | ⚠️ 효과 없음 | ✅ optional | ❌ |

Node 24 · Bun 1.3.3 · Deno 2.9.5에서 배포된 패키지를 실제로 설치하고 공개
표면을 실행해 확인했습니다.

**⚠️ Bun에서는 pinning이 동작하지 않습니다.** Bun은 undici의
`Agent({ connect: { lookup } })`를 받아들이고 그 훅을 호출하지 않습니다. 따라서
Bun에서 pinning은 무효입니다 — DNS 검사는 전부 그대로지만, pinning의 목적인
리바인딩 창 차단은 얻지 못합니다. 조용히 약해지는 건 없습니다: 0.6.1부터
사설 IP 검사가 모든 모드·모든 런타임에서 연결 **전에** 실행됩니다
([JS-016](docs/decisions.ko.md#js-016--가드는-호스트가-훅을-존중해-주는-데-기대면-안-된다)).

> **`< 0.6.1`을 Bun에서 쓰는 경우 보안 공지:** 그 버전들에서는 핀 모드가
> **유일한** DNS 검사였습니다. 그래서 Bun에서 `safeFetch`는 DNS 검사를 전혀
> 하지 않았고, 사설 주소로 resolve되는 호스트를 그대로 가져왔습니다.
> `pinDns` 미지정 시 `undici`만 설치돼 있으면 자동으로 핀이 켜지므로 이것이
> **기본 동작**이었습니다. 0.6.1로 올리세요 — 코드 변경은 필요 없습니다.

**Deno 2.3.6에서 DNS 피닝 사용하기** · pnpm 프로젝트에서는
`pnpm add undici@^7.30.5`로 호환되는 선택적 의존성을 설치하세요.
Deno 2.3.6에는 undici 8.10.0이 초기화할 때 사용하는
`node:worker_threads.markAsUncloneable`이 없습니다. CI에서는 Deno 2.3.6과
최신 2.x 모두 undici 7.30.5를 사용합니다.
의존성을 불러오지 못하면 `pinDns: true`는 요청을 거부합니다. 자동 모드에서는
연결 전 DNS 검사가 유지되지만 소켓 피닝은 적용되지 않습니다.

**Deno 참고.** Deno 2.x는 갓 배포된 npm 버전에 최소 의존성 나이(기본 24시간)를
적용해서, `deno add`가 하루 동안 직전 릴리스를 집습니다. 패키징 문제가 아니라
Deno의 공급망 정책입니다 — 기다리거나 `--min-dep-age 0`을 주세요.

**Workers에서 `safeFetch`가 동작할 수 없는 이유.** `safeFetch`는 연결 전에
`node:dns/promises`의 `lookup`으로 대상을 resolve합니다. Workers의
`node:dns`(`nodejs_compat` flag)는 `resolve*` 계열을 DNS-over-HTTPS로
구현하지만 `lookup`은 `Not implemented`를 던집니다 — 설령 resolve가 되더라도
Workers의 `fetch`는 내부적으로 자체 resolution을 수행하므로, Node의 `undici`
connector처럼 검증한 IP를 socket에 고정하는 것이 userland에서 불가능합니다.
check-then-fetch 간극은 Worker 안에서는 닫을 수 없습니다. (패키지 import는
항상 안전합니다 — `node:dns`는 lazy load되고, 없는 환경에서 `safeFetch`를
호출하면 여기를 가리키는 typed `SsrfGuardError`가 던져집니다.)

**Workers에서는 `guardedFetch`를 쓰세요.** `safeFetch`와 같은 redirect
재검증·credential 스트리핑·method 다운그레이드 의미론에서 DNS 검증만 뺀
것입니다 — 따라서 policy allowlist가 1차 방어선이고, fail-closed 기본값
(빈 allowlist는 아무것도 허용하지 않음)이 실질적인 역할을 합니다:

```ts
import { guardedFetch } from '@devslab/ssrf-guard-js';

const res = await guardedFetch('https://api.example.com/data', {
  exactHosts: ['api.example.com'],
  allowedSchemes: ['https'],
});
```

특정 host를 열고 싶으면 allowlist에 넣으세요 — 그것이 곧 bypass 메커니즘이고,
한 곳에서 감사 가능하게 유지됩니다. "고객이 제출한 자기 사이트 크롤링"
흐름이라면 `sameSitePolicy`로 제출된 URL에서 allowlist를 유도하세요 —
redirect를 포함한 fetch 전체가 그 도메인에 잠깁니다 (`www.`는 벗겨서
apex ↔ www redirect가 살아남음):

```ts
import { guardedFetch, sameSitePolicy } from '@devslab/ssrf-guard-js';

const input = 'https://www.customer-site.example/about';
const res = await guardedFetch(input, sameSitePolicy(input, { allowedSchemes: ['https'] }));
```

`sameSitePolicy`는 공개 사이트가 아닌 host에서는 사이트를 유도하지 않고
`SsrfGuardError`를 던집니다: IP literal(`blocked_ip_literal`), 그리고
`localhost`, 점이 없는 이름, `.internal`, `.local`, `.lan`, `.home.arpa`
같은 이름(`blocked_host`). 내부 host는 allowlist에 직접 넣으세요.

public suffix까지 넓어지는 일도 없습니다. `https://www.com/`은 `www.com`만
허용하고, `www.`를 벗기면 레지스트리 형태의 이름이 남는 경우(`www.co.uk`,
`www.com.au`)에는 exact host로 물러납니다: 제출된 host와 그 apex 또는
`www.` 짝만 허용하고 서브도메인은 허용하지 않습니다. 이 판정은 모양을 보는
검사이지 public suffix 목록이 아닙니다. 국가 TLD 아래의 두 글자 라벨은
suffix로 취급하므로 `db.de` 같은 짧은 도메인은 다른 서브도메인을 잃고, 검사가
알아보지 못하는 멀티테넌트 suffix(`github.io`)는 그대로 제출하면 여전히 한
사이트로 취급됩니다.

Workers에서 진짜 임의 URL fetch가 필요하면, `pinDns: true`로 `safeFetch`를
호출하는 작은 Node 기반 egress service를 거치세요 — Worker는 egress service와만
통신하고, 사용자 제공 URL에는 직접 닿지 않습니다.

### policy 헬퍼 두 개, 서로 다른 의도

엔드포인트가 이미 정해져 있다면 — 등록된 API base, webhook 대상, 설정된
upstream — `singleHostPolicy`를 쓰세요. 그 URL의 **origin**(스킴 · 호스트 ·
포트)에 fetch를 잠급니다. `www.` 짝도, 서브도메인도 없습니다.

```ts
import { guardedFetch, singleHostPolicy } from '@devslab/ssrf-guard-js';

const res = await guardedFetch(target, singleHostPolicy(registeredApiBase));
```

| | `sameSitePolicy` | `singleHostPolicy` |
| --- | --- | --- |
| 용도 | 사용자가 제출한 사이트 | 내가 등록한 엔드포인트 |
| 호스트 | 도메인 전체, `www.` 제거, 서브도메인 포함. 공개 사이트만 | 그 호스트 하나 |
| 포트 | policy 기본값(`80`/`443`) | base URL의 포트 |

눈여겨볼 건 포트입니다. 기본 `allowedPorts`가 `[-1, 80, 443]`이라,
`https://api.example.com:8443/v1`에서 손으로 만든
`{ exactHosts: [u.hostname] }`은 **자기 base URL을 거부합니다** — 조용히,
그리고 비표준 포트를 쓰는 배포에서만.

## Express

```ts
import express from 'express';
import { createExpressUrlGuard } from '@devslab/ssrf-guard-js';

const app = express();
app.use(express.json());

app.post(
  '/crawl',
  createExpressUrlGuard({
    exactHosts: ['example.com'],
    suffixes: ['example.com'],
    allowedSchemes: ['https'],
  }),
  async (req, res) => {
    res.json({ ok: true });
  },
);
```

기본으로 `req.body`와 `req.query`를 검사하고(반복된 파라미터는 모든 값),
`req.params`는 `{ params: true }`로 켭니다. 차단해야 할 URL이 있으면 구조화된
`400` 응답을 반환합니다.

앞단의 body 파서가 만든 값을 검사합니다. 핸들러가 읽는 값과 같으므로, 선언된
`Content-Type`으로 body를 가드 옆으로 빼돌릴 수 없습니다. 파싱된 body는
트리로 순회합니다. 파싱되지 않은 body(`express.text()`의 문자열,
`express.raw()`의 `Buffer`)는 JSON으로도, urlencoded 쌍으로도 읽어 봅니다.
텍스트를 받은 핸들러는 그것을 파싱할 수 있기 때문입니다. `Content-Type`이
JSON 타입인 JSON 객체나 배열에서는 쌍 읽기를 건너뜁니다. 아래 Hono 절의
설명과 같습니다.

**검사하지 않는 것:** 어떤 파서도 읽지 않은 body. 가드는 body 파서 뒤에
두세요. 가드 뒤에서 도는 multipart 파서(multer 등)나 request 스트림을 직접
읽는 핸들러는 가드가 보지 못한 값을 보게 됩니다.

## Hono

Workers 네이티브 대응물이고, 루트 번들 밖에 두려고 별도 entry point로 냅니다.
Hono를 import하지 않고 Hono context의 **모양**에만 타입을 맞췄기 때문에 패키지는
의존성 0을 유지합니다.

```ts
import { Hono } from 'hono';
import { createHonoUrlGuard } from '@devslab/ssrf-guard-js/hono';

const app = new Hono();

app.post(
  '/crawl',
  createHonoUrlGuard({ suffixes: ['example.com'], allowedSchemes: ['https'] }),
  async (c) => {
    const { url } = await c.req.json(); // JSON body 안의 모든 URL이 policy를 통과함
    return c.json({ ok: true });
  },
);
```

기본으로 query 파라미터와 request body를 검사하고, path 파라미터는
`{ params: true }`로 켭니다. 반복된 query 파라미터와 form 필드는
`c.req.query()`가 돌려주는 값 하나가 아니라 모든 값을 검사합니다. 차단 시
Express 가드와 동일한 구조화된 `ssrf_blocked` 페이로드를 반환하며, 상태
코드는 `statusCode`로 바꾸지 않는 한 `400`입니다.

**검사하는 body:** 실제로 multipart가 아닌 모든 body. `Content-Type`이
무엇이든, 아예 없어도 검사합니다. 선언된 타입으로 파서를 고르지 않습니다.
선언된 타입은 핸들러를 구속하지 않기 때문입니다: `c.req.json()`은
`text/plain`이나 `multipart/form-data`라고 적힌 body도 그대로 파싱합니다.
body를 텍스트로 한 번 읽어 세 가지로 검사합니다: JSON으로, urlencoded
쌍으로, 그리고 문자열 하나로.

urlencoded 읽기를 건너뛰는 경우가 하나 있습니다: `Content-Type`이 JSON 타입
하나(`application/json`, `+json`)인 JSON 객체나 배열. 여기서 그 읽기는
허용된 URL 자신의 query(`?next=1&redirect_uri=https%3A%2F%2F…`)를 둘째
URL로 쪼갭니다. 다른 타입에서는 읽기를 유지합니다. 그때는 form 파서가 JSON
텍스트에서 쌍을 읽어 내기 때문입니다. 그래서 이런 중첩 URL이 든 JSON body는
JSON 타입으로 보내야 통과합니다.

**검사하지 않는 것:**

- multipart body. 두 가지가 다 있어야 합니다: boundary와 함께
  `multipart/form-data`를 적은 `Content-Type`, **그리고** 그 boundary의
  구분선(`--<boundary>`와 줄바꿈)으로 시작하는 body. 라벨만으로는 아무것도
  면제되지 않습니다. multipart라고 적힌 JSON body는 다른 body처럼 검사하고
  `maxBodyBytes`도 적용합니다. 진짜 multipart를 여기서 파싱하면 매 요청마다
  도는 검사 안에서 업로드 파일을 버퍼링하게 됩니다. 파일 업로드 라우트는 이
  미들웨어를 거치지 않게 하거나, 핸들러에서 URL 필드를 검증하거나,
  `rejectUnscannableBodies: true`로 `415`를 돌려주세요.
- JSON 타입으로 보낸 JSON 문서를 핸들러가 직접 form 쌍으로 파싱하는 경우,
  그리고 multipart body를 핸들러가 직접 다른 형식으로 파싱하는 경우.
- `maxBodyBytes`보다 큰 body. `oversizedBody: 'pass'`를 지정한 경우에만
  해당합니다.
- UTF-8이 아닌 텍스트, 그리고 request header.

| 옵션 | 기본값 | 동작 |
| --- | --- | --- |
| `maxBodyBytes` | `1048576` (1 MiB) | body를 검사하려고 가드가 버퍼링하는 최대 크기 |
| `oversizedBody` | `'reject'` | `'reject'`는 핸들러를 부르지 않고 `413`으로 응답, `'pass'`는 body를 검사하지 않은 채 핸들러 호출 |
| `rejectUnscannableBodies` | `false` | `true`면 `Content-Type` 어디에든 `multipart/form-data`가 있을 때 `415`로 응답 |

크기 상한은 기본으로 켜져 있습니다. 그래서 1 MiB를 넘는 body를 받는 라우트
(`application/octet-stream`으로 보내는 업로드, 큰 JSON 가져오기)는
`maxBodyBytes`를 올리거나 그 라우트에 `oversizedBody: 'pass'`를 지정하기
전까지 `413`을 받습니다. 두 거부 모두
`{ "error": "ssrf_unscannable_body", "reason": "body_too_large" | "unsupported_media_type" }`
페이로드를 씁니다.

가드는 request의 복제본을 읽으므로 body를 읽어도 소비되지 않습니다. 핸들러의
`c.req.json()`, `parseBody()`, `text()`가 그대로 동작합니다. 이건 가정이
아니라 실제 Hono로 검증했습니다.

## Vite

Vite dev server의 SSR/proxy endpoint가 URL을 받아 server-side fetch를 하는 경우에 사용합니다.

```ts
// vite.config.ts
import { defineConfig } from 'vite';
import { ssrfGuardVitePlugin } from '@devslab/ssrf-guard-js/vite';

export default defineConfig({
  plugins: [
    ssrfGuardVitePlugin({
      routes: ['/api/crawl'],
      policy: {
        suffixes: ['example.com'],
        allowedSchemes: ['https'],
      },
    }),
  ],
});
```

기본으로 `url`, `target`, `uri`, `href` query param을 검사하고, 반복된
파라미터는 모든 값을 검사합니다. 라우트와 파라미터 이름은 대소문자를 구분하지
않고, path는 percent 디코딩과 정규화를 거친 뒤 비교하므로 `/API/crawl?URL=…`과
`/api/%63rawl`도 `/api/crawl`과 함께 보호됩니다. **query 파라미터만** 읽습니다:
request body, header, 그 밖의 파라미터 이름은 검사하지 않습니다.
예를 들어 아래 요청은 차단됩니다.

```text
/api/crawl?url=http://169.254.169.254/latest/meta-data/
```

## LangChain / Agent Tool

`createGuardedToolHandler`는 LangChain에 직접 의존하지 않고 object-input tool 함수를 감쌉니다.

```ts
import { DynamicStructuredTool } from '@langchain/core/tools';
import { z } from 'zod';
import { createGuardedToolHandler, safeFetch } from '@devslab/ssrf-guard-js';

const policy = {
  suffixes: ['example.com'],
  allowedSchemes: ['https'],
};

export const fetchUrlTool = new DynamicStructuredTool({
  name: 'fetch_url',
  description: 'Fetch an allowed URL',
  schema: z.object({ url: z.string().url() }),
  func: createGuardedToolHandler(policy, async ({ url }) => {
    const response = await safeFetch(url, policy);
    return await response.text();
  }),
});
```

모델이 private IP, metadata URL, 허용되지 않은 host를 넘기면 실제 fetch를 하지 않고
`ssrf_blocked` JSON 문자열을 tool 결과로 반환합니다.

## Family

- [ssrf-guard](https://github.com/devslab-kr/ssrf-guard) — JVM 자매 라이브러리: 같은 보안 모델을 Spring Boot의 9개 HTTP 클라이언트 모듈에 적용, LLM 에이전트 툴 URL 검증용 `-springai` / `-langchain4j` 포함
- [devslab](https://github.com/devslab-kr)의 다른 오픈소스

## License

[Apache-2.0](./LICENSE)
