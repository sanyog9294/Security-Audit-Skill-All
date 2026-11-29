# AUDIT MODULE: FRONTEND LANGUAGES, FRAMEWORKS & CLIENT RUNTIMES
### Exhaustive Defensive Security Audit Manual Across All Frontend Languages, Meta-Frameworks, UI Runtimes, WebAssembly, Browser Extensions & Hybrid Clients

> **Audit Scope:** Language- and framework-specific white-box & configuration audit procedures for all browser, SSR/hydration, compile-to-JS/WASM, and hybrid UI stacks. Focuses strictly on unsafe data-binding sinks, SSR/RSC boundary leaks, client storage/origin trust boundaries, and verified safe replacements.

---

## 0. FRONTEND TAXONOMY & CORE TRUST INVARIANTS

1. **Client Code Is Public & Untrusted:** Never treat hidden routes, disabled UI buttons, client-side validation, or TypeScript compile-time types as security boundaries; enforce authentication, authorization, and schema validation server-side.
2. **HTML / DOM / URL Context Separation:** Untrusted strings entering HTML bodies, quoted attributes, CSS, SVG, or URL attributes (`href`/`src`) require strict contextual escaping or sanitizer AST filtering (`DOMPurify` / `Sanitizer API`).
3. **Parent Weakness Classes:** `Injection`, `Broken Access Control`, `Information Disclosure`, `State Desynchronization`, `Cryptographic Failure`, `Supply Chain Compromise`.

---

## 1. VANILLA JAVASCRIPT (ES6+), DOM, BOM, STORAGE & WORKERS

### 1.1 DOM & Script Execution Sinks -> Safe Alternatives
| Surface | Unsafe Sink / Pattern | Safe Defensive Alternative | Severity |
| :--- | :--- | :--- | :--- |
| **DOM Insertion** | `el.innerHTML`, `el.outerHTML`, `insertAdjacentHTML()`, `document.write()` | `el.textContent`, `document.createTextNode()`, or `DOMPurify.sanitize(html)` paired with Trusted Types CSP | **HIGH** |
| **Dynamic Code Eval** | `eval()`, `new Function()`, string args in `setTimeout("...", t)` / `setInterval(...)` | Direct function references (`setTimeout(fn, t)`), JSON parsing (`JSON.parse`), data lookup tables | **HIGH–CRITICAL** |
| **Navigation & URLs** | `location.href = userUrl`, `window.open(userUrl)` accepting `javascript:`/`data:` | Parse via `new URL(u, origin)`, assert `url.protocol === 'https:'` or `'http:'`, verify local path without `//` | **HIGH** |
| **Prototype Pollution** | Unchecked recursive `merge(target, input)` / `obj[key] = val` accepting `__proto__` | Reject `__proto__`, `constructor`, `prototype`; use `Object.create(null)` or ES6 `Map` | **HIGH** |
| **Cross-Window IPC** | `postMessage(secret, "*")` or `addEventListener("message", ...)` without exact `origin` check | Pin explicit `targetOrigin` URL; assert exact `event.origin === ALLOWED_ORIGIN` (no `.includes()`) | **HIGH** |
| **DOM Clobbering** | Uninitialized global config read `window.APP_CONFIG` shadowed by `<form id=APP_CONFIG>` | Declare constants safely via modules (`const`/`let`) rather than reading untyped properties on `window`/`document` | **MEDIUM–HIGH** |
| **Secret Storage** | Storing JWTs, refresh tokens, or API secrets in `localStorage` / `sessionStorage` / IndexedDB | Store session credentials exclusively in `HttpOnly; Secure; SameSite=Lax/Strict` cookies | **HIGH** |
| **Timing Comparisons** | Comparing client-side checksums/signatures/nonces via `===` | Keep signature validation server-side using constant-time comparators (`timingSafeEqual`) | **MEDIUM** |

### 1.2 Web Workers & Service Workers Audit
- **Service Worker Scope & Caching:** Audit `navigator.serviceWorker.register('/sw.js')` and `Service-Worker-Allowed` headers. Ensure untrusted user files cannot live on worker-registerable paths, avoid caching authenticated/sensitive PII JSON in CacheStorage without logout invalidation (`Clear-Site-Data: "cache", "storage"`), and disallow untrusted URLs inside `importScripts()` (**HIGH**).
- **CSP + Subresource Integrity (SRI):** Verify third-party CDN scripts include strict `integrity="sha384-..." crossorigin="anonymous"` and CSP eliminates `'unsafe-inline'`, `'unsafe-eval'`, wildcard `*`, and allows Trusted Types (`require-trusted-types-for 'script'`).

---

## 2. TYPESCRIPT (FRONTEND & FULL-STACK TYPE BOUNDARIES)

TypeScript provides **zero runtime enforcement**—all types vanish upon transpilation to JavaScript.

| Audit Target | Defect Pattern | Hardened Replacement | Severity |
| :--- | :--- | :--- | :--- |
| **`tsconfig.json`** | `"strict": false`, `"noImplicitAny": false`, widespread `@ts-ignore` / `@ts-expect-error` | Enforce `"strict": true`, `"noUncheckedIndexedAccess": true` | **LOW–MEDIUM** |
| **Boundary Trust** | `const body = await res.json() as MyDto` or `(req.body as UserInput)` | Parse all external inputs (`fetch`, form, URL params, `postMessage`, storage) with runtime validators (`zod`, `valibot`, `arktype`) | **HIGH** |
| **String URL/DOM Types** | Typed `string` flowing raw into sinks or template props | Introduce branded types (`SafeUrl`, `SanitizedHtml`) constructed exclusively by validated parser functions | **MEDIUM** |

---

## 3. REACT (18/19), REACT SERVER COMPONENTS (RSC) & NEXT.JS / REMIX

### 3.1 React UI & JSX Safety
- **`dangerouslySetInnerHTML`:** Flag every occurrence (`rg -n "dangerouslySetInnerHTML" src/`); confirm input undergoes strict `DOMPurify.sanitize()` with minimal allowed tags (**HIGH** if unguarded).
- **Dynamic URL Attributes:** Flag `<a href={userUrl}>`, `<iframe src={userUrl}>`, `<form action={userUrl}>` accepting non-HTTP schemes (`javascript:`); enforce explicit scheme validation (`isSafeHttpUrl(userUrl)`) (**HIGH**).
- **`eval`/Dynamic Refs:** Flag passing untrusted strings into dynamic `ref` prop setters or custom DOM insertion hooks.

### 3.2 Next.js (App Router / Pages Router) & React Server Components Audit
| Surface | Common Architecture Flaw | Secure Remediation | Severity |
| :--- | :--- | :--- | :--- |
| **Client Bundle Secret Leaks** | Prefixing secrets with `NEXT_PUBLIC_`, or reading server keys inside `'use client'` modules | Move secret usage into Server Components / Route Handlers; add `import 'server-only'` guard on secret-handling modules | **CRITICAL** |
| **SSR / RSC Prop Serialization** | Passing raw ORM/DB objects (`user`, `tenant`) from Server Components into Client Component props (`__NEXT_DATA__` / RSC flight payload) | Project minimal public DTO fields explicitly before passing to `'use client'` components; apply React `experimental_taintObjectReference` | **HIGH** |
| **Server Actions (`'use server'`)** | Treating hidden UI buttons or page-level auth as sufficient protection for Server Action POST endpoints | Validate session authentication, object ownership, and `zod` input schema inside EVERY exported `'use server'` function | **CRITICAL–HIGH** |
| **Next.js Middleware Auth Drift** | Relying solely on `middleware.ts` path checks (`pathname.startsWith('/admin')`) without enforcing auth in Route Handlers / Data Access Layers | Enforce session/role authorization directly in every Server Component data helper, Route Handler, and Server Action | **CRITICAL** |
| **`next.config.*` Headers & Image Proxy** | Overly broad `images.remotePatterns` (`hostname: '**'`) risking SSRF/bandwidth abuse; missing security headers | Constrain `images.remotePatterns` to trusted asset hosts and configure strict `headers()` (CSP, `X-Frame-Options`, `nosniff`) | **MEDIUM–HIGH** |

### 3.3 Remix / React Router Framework Audit
- Verify `loader` and `action` exports project sanitized fields (never raw DB records with hashes/secrets), keep secrets solely inside `*.server.ts` files, and validate `request.method` + session identity inside every `action`.

---

## 4. ANGULAR (MODERN & LEGACY TEMPLATES)

| Surface | Dangerous Sink / Pattern | Safe Alternative | Severity |
| :--- | :--- | :--- | :--- |
| **DOM Sanitizer Bypass** | `DomSanitizer.bypassSecurityTrustHtml()`, `bypassSecurityTrustScript()`, `bypassSecurityTrustUrl()`, `bypassSecurityTrustResourceUrl()`, `bypassSecurityTrustStyle()` | Rely on default Angular template context binding `{{ expr }}` or strip HTML tags cleanly via DOMPurify before trusting | **HIGH** |
| **Direct Element Access** | `ElementRef.nativeElement.innerHTML = ...`, `Renderer2.setProperty(..., 'innerHTML', ...)` | Bind text via template interpolation or `Renderer2.setProperty(el, 'textContent', val)` | **HIGH** |
| **HTTP Interceptors** | Auth interceptor blindly attaching `Authorization: Bearer ...` headers to ALL `HttpRequest` URLs including external links | Verify target URL origin (`req.url.startsWith(environment.apiBaseUrl)`) before appending auth headers | **HIGH** |
| **SSR TransferState & AOT** | Leaking server-only tokens/config in `TransferState`; using JIT compiler (`@angular/platform-browser-dynamic`) with server-injected HTML | Use AoT compilation exclusively in production builds; strip private fields prior to `TransferState` hydration | **MEDIUM–HIGH** |

---

## 5. VUE (VUE 2 / VUE 3) & NUXT.JS

| Surface | Dangerous Sink / Pattern | Safe Alternative | Severity |
| :--- | :--- | :--- | :--- |
| **Raw HTML Directive** | `v-html="untrustedHtml"` across components | Bind text (`{{ value }}`), or pass strictly `DOMPurify.sanitize(val)` into `v-html` | **HIGH** |
| **Dynamic Attribute / URL Sinks** | `:href="userUrl"`, `v-bind="userPropsObj"` (injecting inline event handlers or `javascript:` URIs) | Explicit property binding (`:href="safeUrl(userUrl)"`) validating `https:`/`http:` protocols; never spread untrusted objects into `v-bind` | **HIGH** |
| **Server-Rendered Templates** | Compiling dynamic strings with `Vue.compile(userTemplate)` or mixing user input inside raw `.vue` templates generated server-side | Pre-compile static SFC `.vue` templates cleanly; never interpolate user text into template sources | **CRITICAL** |
| **Nuxt Payload & Nitro Security** | `useAsyncData`/`useFetch` exposing raw entity fields into `__NUXT_DATA__`; reading private `runtimeConfig` in client bundles; unauthenticated Nitro `server/api/` handlers | Keep secrets in `runtimeConfig` (non-`public`), return projected DTOs in server routes, and enforce session auth in every `server/api` handler | **HIGH** |

---

## 6. SVELTE & SVELTEKIT

- **Raw HTML Sink:** Flag `{@html userContent}` (**HIGH**); replace with text binding `{userContent}` or strict sanitized output.
- **Load Data Boundaries (`+page.server.ts` vs `+page.ts`):** Confirm secrets/cookies/DB clients stay inside `*.server.ts` modules and `$env/static/private` (`$env/dynamic/private`) is NEVER imported into shared or client files; verify `load()` return objects strip sensitive user attributes prior to client hydration (**HIGH**).
- **CSRF & Form Actions:** Confirm `kit.csrf.checkOrigin` remains `true` (never disabled unless custom Origin/Bearer verification exists) and every `+page.server.ts` action re-verifies authz (**HIGH**).

---

## 7. SOLIDJS, QWIK, ASTRO, ALPINE.JS, HTMX & LIT / WEB COMPONENTS

| Framework / Library | Dangerous Sink / Architectural Trap | Required Safe Control | Severity |
| :--- | :--- | :--- | :--- |
| **SolidJS** | `innerHTML={val}`, spreading untrusted `{...props}` containing event handlers (`on*`) onto JSX elements | Default `{val}` text interpolation; project explicit safe props | **HIGH** |
| **Qwik** | Capturing server secrets inside lexical closures serialized by `$()` (QRL client chunks) | Wrap server-only data fetches strictly inside `routeLoader$`/`server$` returning explicit sanitized DTOs | **HIGH** |
| **Astro** | `<Fragment set:html={untrusted} />`, passing unprojected sensitive server objects into `client:load` island props | Use default JSX expression escaping `{val}`; strip sensitive fields before client island hydration | **HIGH** |
| **Alpine.js** | `x-html="userVal"`, or evaluating Alpine directives (`x-data`, `x-init`, `x-on:*`) injected inside server-rendered HTML markup | Place `x-ignore` on any user-authored HTML sections, sanitize HTML cleanly, avoid `x-html` | **HIGH** |
| **HTMX** | Server endpoints returning unescaped user input rendered via `hx-swap`, or inline `hx-on:*` scripts; `htmx.config.allowEval = true` | Disable inline evaluation (`htmx.config.allowEval = false`, `allowScriptTags = false`), escape all HTML partials server-side, apply strict CSP | **HIGH** |
| **Lit / Web Components** | Lit `unsafeHTML(userStr)`, `unsafeSVG(userStr)`, raw template literal mixing instead of `html\`...\`` | Use tagged `html\`...\`` binding without `unsafeHTML`, enforce Trusted Types inside Shadow DOM hosts | **HIGH** |

---

## 8. HTML5, CSS3, SVG & SANDBOXED EMBEDS

- **SVG Security:** User-uploaded `.svg` files containing `<script>`, `onload=`, or `<foreignObject>` execute JavaScript if rendered directly on an application origin (`<img>` disables script only in image tags; direct URL navigation executes it!). Serve user uploads with `Content-Disposition: attachment` on an isolated sandbox domain or sanitize/rasterize SVGs server-side (**HIGH**).
- **CSS Injection:** Untrusted style blocks (`style="..."` or CSS imports) enable background-image URL leaks and attribute-selector exfiltration. Never interpolate untrusted input into CSS rules or `<style>` tags (**MEDIUM–HIGH**).
- **`<iframe sandbox>` Traps:** Flag `sandbox="allow-scripts allow-same-origin"` when framing untrusted origins (allows embedded script to strip its own sandbox!) (**HIGH**). Require unique isolated sandbox origins and strict `CSP frame-ancestors`.
- **Link & Base Safety:** Verify `<base>` tag cannot be injected by user HTML, and external `window.open` / `target="_blank"` links enforce `rel="noopener noreferrer"`.

---

## 9. WEBASSEMBLY (WASM — ASSEMBLYSCRIPT, RUST-WASM, EMSCRIPTEN C/C++)

- **C/C++ Emscripten Linear Memory Bounds:** C/C++ code compiled to WebAssembly shares a flat contiguous linear memory space lacking guard pages inside the module; classic stack/heap buffer overflows overwrite sibling Wasm globals/pointers (**HIGH** — prefer memory-safe Rust `wasm32` / AssemblyScript, enable compiler stack-clash/CFI checks where supported, and isolate untrusted modules in separate `WebAssembly.Memory` instances).
- **JS <-> Wasm Host Imports & CSP:** Inspect imported JS functions passed via `importObject` (`WebAssembly.instantiate`); ensure Wasm modules cannot call `eval`, unconstrained DOM sinks (`innerHTML`), or ambient browser APIs. Audit CSP for `'wasm-unsafe-eval'` vs overly permissive `'unsafe-eval'` (**MEDIUM–HIGH**).

---

## 10. BROWSER EXTENSIONS (MANIFEST V2 -> MANIFEST V3 AUDIT)

| Extension Surface | Audit Defect Pattern | Hardened Baseline | Severity |
| :--- | :--- | :--- | :--- |
| **Permissions** | `<all_urls>`, `"*://*/*"`, unnecessary `tabs`, `cookies`, `webRequestBlocking` | Minimal explicit `host_permissions` / `activeTab` scoped strictly to required domains | **HIGH** |
| **Manifest Version & CSP** | Deprecated MV2 with remote hosted scripts or `'unsafe-eval'` CSP | Migrate to MV3; bundle all executable logic inside extension package with default strict CSP | **HIGH** |
| **Page <-> Content Script Trust** | Content script trusting `window.postMessage` data or page DOM attributes to trigger privileged `chrome.runtime` APIs | Validate message formats strictly; assume page DOM and window events are hostile; segregate untrusted DOM parsing | **HIGH** |
| **`web_accessible_resources`** | Wildcard exposure across `<all_urls>` enabling extension fingerprinting or asset probing | Restrict `matches` strictly to authorized partner origins or keep empty | **MEDIUM** |

---

## 11. HYBRID DESKTOP & MOBILE WEB-VIEW FRONTENDS

- **Electron & Tauri:** See [`AUDIT-DESKTOP-AND-BINARIES.md`](AUDIT-DESKTOP-AND-BINARIES.md) (Electron `nodeIntegration: false`, `contextIsolation: true`, `sandbox: true`; Tauri v2 granular `capabilities/*.json`).
- **Capacitor / Ionic / Cordova:** Audit native plugin bridges (`WebViewAssetServer` origins, `allowNavigation` wildcards), disallow cleartext HTTP schemes, enforce universal links verification, and keep API secrets off client assets (**HIGH**).
- **Flutter Web & Blazor WASM:** Verify server-side authorization enforces every API action independently of client UI routing, avoid rendering untrusted HTML in `HtmlElementView` / `MarkupString`, and avoid storing long-lived tokens in browser local storage (**HIGH**).

---

## 12. MASTER FRONTEND DANGEROUS-SINK QUICK REFERENCE

| Ecosystem | Primary Dangerous Sinks | Primary Hardened Controls |
| :--- | :--- | :--- |
| **Vanilla JS / TS** | `innerHTML`, `eval`, `document.write`, `postMessage(..., "*")`, `as any`, `localStorage` tokens | `textContent`, `DOMPurify`, Trusted Types, `zod`, `HttpOnly` cookies, exact `event.origin` |
| **React / Next.js** | `dangerouslySetInnerHTML`, `NEXT_PUBLIC_` secrets, unprojected RSC props, unauthenticated Server Actions | `DOMPurify`, `'server-only'`, DTO projection, auth+zod inside every Action & Handler |
| **Angular** | `bypassSecurityTrust*`, `nativeElement.innerHTML`, unrestricted auth interceptor | Default interpolation `{{}}`, DOMPurify, origin-scoped interceptor allowlists |
| **Vue / Nuxt** | `v-html`, `v-bind` object spread, `Vue.compile`, `__NUXT__` raw DB leaks | Safe text bindings, explicit props, server DTO projection, Nitro endpoint auth |
| **Svelte / SvelteKit** | `{@html}`, private imports in `+page.ts`, disabled `checkOrigin` | Default escaping, strict `*.server.ts` isolation, `checkOrigin: true` |
| **Solid / Qwik / Astro / HTMX / Alpine / Lit** | `set:html`, `x-html`, `unsafeHTML`, `hx-swap` raw HTML, leaked `$()` QRL closures | `allowEval=false`, `x-ignore`, `server$` DTO isolation, server-side HTML escaping |
| **HTML / SVG / WASM / Extensions** | Unsanitized `.svg`, `<iframe sandbox="allow-scripts allow-same-origin">`, MV2/remote JS, C-WASM bounds | `Content-Disposition: attachment` isolated CDN, Rust-WASM, MV3 `activeTab` scoping |
