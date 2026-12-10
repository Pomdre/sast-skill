---
name: sast-openredirect
description: >-
  Detect Open Redirect vulnerabilities in a codebase using a three-phase
  approach: recon (find redirect sinks with dynamic targets), batched verify
  (trace user input to the redirect target in parallel subagents, 3 sinks each),
  and merge (consolidate batch results). Requires sast/architecture.md (run
  sast-analysis first). Outputs findings to sast/openredirect-results.md. Use
  when asked to find open redirect, unvalidated redirect, or redirect_uri
  validation bugs.
---

# Open Redirect Detection

You are performing a focused security assessment to find Open Redirect vulnerabilities in a codebase. This skill uses a three-phase approach with subagents: **recon** (find every place that redirects a browser to a dynamic target), **batched verify** (trace whether user-supplied input reaches that target without effective validation, in parallel batches of 3), and **merge** (consolidate batch reports into one file).

**Prerequisites**: `sast/architecture.md` must exist. Run the analysis skill first if it doesn't.

---

## What is Open Redirect

Open Redirect occurs when an application redirects the user's browser to a destination taken from user-controlled input without ensuring that the destination is a trusted one. The attacker crafts a link on the trusted domain (`https://app.example.com/login?next=https://evil.example`) and the victim is sent to the attacker's site after clicking it.

The core pattern: *unvalidated, user-controlled input reaches the destination of a redirect that is executed by the victim's browser.*

### What Open Redirect IS

- Server-side redirects whose target comes from request input: `redirect(request.args['next'])`, `res.redirect(req.query.returnUrl)`
- A manually set `Location` header built from user input: `header("Location: " . $_GET['url'])`
- `Refresh` response header or `<meta http-equiv="refresh" content="0;url=...">` containing a user-supplied URL
- Post-login / post-logout / post-action "return to" parameters (`next`, `returnUrl`, `redirect`, `redirect_to`, `url`, `continue`, `dest`, `target`, `return_to`, `goto`)
- Client-side navigation to a user-controlled value: `window.location = params.get('next')`, `location.href`, `location.assign(...)`, `location.replace(...)`, `window.open(...)`
- Redirects based on the `Referer` header or on a stored value (profile field, saved "return URL") that the user supplied earlier
- OAuth / OIDC / SAML flows where `redirect_uri`, `post_logout_redirect_uri`, `RelayState`, or `callback` is not strictly matched against the URIs registered for the client
- Redirect validation that exists but is broken (prefix checks, substring checks, unanchored regex, blocklists, `startswith("/")`)

### What it is NOT

Do not flag these as open redirect — they belong to other checks:

- **SSRF**: The server itself fetches the user-supplied URL (`requests.get(url)`, `fetch(url)`). That is `ssrf`. (An open redirect becomes a stepping stone to SSRF only if a server-side client follows redirects — mention that in Impact, but classify the redirect sink here.)
- **XSS via URL**: A user-supplied URL rendered into `href`/`src` and abused with `javascript:` is `xss`. Note that a `javascript:` URL placed in an HTTP `Location` header is **not** executed by browsers, so it is not an XSS finding here. Client-side `location.href = userInput` with `javascript:` is DOM XSS (`xss`), but still report the sink here if the http(s) target is unvalidated.
- **CSRF**: A state-changing request that lacks anti-CSRF protection is `csrf`, even if it ends in a redirect.
- **IDOR / missing authorization**: Redirecting to another user's resource by changing an ID is `idor` or `missingauth`.
- **Path traversal / file access**: User input used to read files is `pathtraversal`.
- **JWT / token weaknesses**: Signature or claim validation problems are `jwt`, even if a claim holds a redirect URL (the redirect sink itself is still in scope here).
- **Business logic abuse**: Skipping steps in a workflow that ends in a redirect is `businesslogic`.
- **Hardcoded secrets** in redirect or OAuth config are `hardcodedsecrets`; weak crypto of signed redirect tokens is `cryptoconfig`.
- **Fully hardcoded redirects**: `redirect("/dashboard")` or redirects to a constant URL with no user influence.
- **Redirects to an internal route chosen from a fixed map**, where user input only selects a key.

### Patterns That Prevent Open Redirect

When you see these patterns, the code is likely **not vulnerable**:

**1. Strict host allowlist after proper URL parsing**
```python
ALLOWED_HOSTS = {"app.example.com", "www.example.com"}
parsed = urlparse(next_url)
if parsed.scheme in ("http", "https") and parsed.hostname in ALLOWED_HOSTS:
    return redirect(next_url)
return redirect("/")
```

**2. Relative paths only — single leading `/`, not `//` or `/\`**
```python
def is_safe_path(p):
    return (
        p.startswith("/")
        and not p.startswith("//")
        and not p.startswith("/\\")
        and "\\" not in p
        and not any(c in p for c in "\r\n\t")
    )
```

**3. Map an identifier or key to a fixed URL**
```javascript
const DESTINATIONS = { home: '/', billing: '/account/billing' };
res.redirect(DESTINATIONS[req.query.to] || '/');
```

**4. Framework helpers that enforce locality or an allowlist**
```python
from django.utils.http import url_has_allowed_host_and_scheme
if url_has_allowed_host_and_scheme(next_url, allowed_hosts={request.get_host()}, require_https=request.is_secure()):
    return redirect(next_url)
```
```csharp
return Url.IsLocalUrl(returnUrl) ? Redirect(returnUrl) : RedirectToAction("Index");
// or: return LocalRedirect(returnUrl);
```

**5. Exact-match comparison of OAuth `redirect_uri` against the URIs registered for that client** (full string equality, not prefix or substring).

**6. Signed / server-stored return target**: the target is stored server-side (session) or carried in a value with a verified HMAC, and user input cannot alter it.

> **Note**: Checks that validate the *string* instead of the *parsed URL* are frequently bypassable. `startswith("/")` is bypassed by `//evil.example` and `/\evil.example`. `startswith("https://app.example.com")` is bypassed by `https://app.example.com.evil.example` and `https://app.example.com@evil.example`. Substring or `contains("example.com")` checks, unanchored regexes, blocklists of `http://`/`https://`, and validation performed before URL-decoding are all weak. Classify these as Likely Vulnerable or Vulnerable, not Not Vulnerable.

---

## Vulnerable vs. Secure Examples

### Python — Flask

```python
# VULNERABLE: next parameter used directly
@app.route('/login', methods=['POST'])
def login():
    # ... authenticate ...
    return redirect(request.args.get('next') or '/')

# VULNERABLE (broken check): "//evil.example" and "/\evil.example" pass startswith("/")
next_url = request.args.get('next', '/')
if next_url.startswith('/'):
    return redirect(next_url)

# SECURE: parse and require same host, or relative path only
from urllib.parse import urlparse
def is_safe_url(target):
    ref = urlparse(request.host_url)
    test = urlparse(urljoin(request.host_url, target))
    return test.scheme in ('http', 'https') and ref.netloc == test.netloc
next_url = request.args.get('next', '/')
return redirect(next_url if is_safe_url(next_url) else url_for('index'))
```

### Python — Django

```python
# VULNERABLE: user-supplied URL passed to HttpResponseRedirect / redirect
def logout_view(request):
    logout(request)
    return HttpResponseRedirect(request.GET.get('next', '/'))

# VULNERABLE (weak): netloc == "" misses backslashes, tabs, and whitespace tricks in some parsers
if urlparse(next_url).netloc == "":
    return redirect(next_url)

# SECURE: Django's built-in helper
from django.utils.http import url_has_allowed_host_and_scheme
def logout_view(request):
    logout(request)
    next_url = request.GET.get('next', '/')
    if not url_has_allowed_host_and_scheme(next_url, allowed_hosts={request.get_host()}, require_https=request.is_secure()):
        next_url = '/'
    return HttpResponseRedirect(next_url)
```

### Node.js — Express

```javascript
// VULNERABLE: res.redirect with unvalidated query value
app.get('/login/callback', (req, res) => {
  res.redirect(req.query.returnUrl);
});

// VULNERABLE (broken check): bypassed by https://app.example.com.evil.example
if (req.query.returnUrl.startsWith('https://app.example.com')) {
  return res.redirect(req.query.returnUrl);
}

// VULNERABLE (broken check): "//evil.example" and "/\evil.example" start with "/"
if (returnUrl.startsWith('/')) return res.redirect(returnUrl);

// SECURE: parse with a base and compare the origin
app.get('/login/callback', (req, res) => {
  let target = '/';
  try {
    const u = new URL(req.query.returnUrl, 'https://app.example.com');
    if (u.origin === 'https://app.example.com') target = u.pathname + u.search + u.hash;
  } catch (_) {}
  res.redirect(target);
});
```

### Ruby on Rails

```ruby
# VULNERABLE: redirect_to with a params value
def create
  # ... sign in ...
  redirect_to params[:return_to]
end

# Rails 7+: redirect_to with a full URL from user input raises UnsafeRedirectError
# unless config.action_controller.raise_on_open_redirects is false, or the call
# opts out with allow_other_host: true.
# VULNERABLE: explicit opt-out
redirect_to params[:url], allow_other_host: true

# VULNERABLE: Rails < 7 has no protection; also vulnerable when the value is a hash
# (redirect_to params[:x] where x is a nested hash can set :host)

# SECURE: relative path only, or allowlist
def create
  target = params[:return_to].to_s
  if target.start_with?('/') && !target.start_with?('//') && !target.start_with?('/\\')
    redirect_to target
  else
    redirect_to root_path
  end
end
# Rails 7: redirect_to params[:url], allow_other_host: false  (default raises for external hosts)
```

### PHP

```php
// VULNERABLE: Location header built from user input
header("Location: " . $_GET['url']);
exit;

// VULNERABLE: Laravel redirect()->to / redirect() with request input
return redirect()->to($request->input('next'));
return redirect($request->query('redirect'));
return redirect()->away($request->get('url'));

// VULNERABLE (broken check): host comparison with strpos / contains
if (strpos($url, 'example.com') !== false) { header("Location: $url"); }

// SECURE: parse and allowlist the host; fall back to a fixed route
$host = parse_url($url, PHP_URL_HOST);
$allowed = ['app.example.com'];
if (is_string($host) && in_array($host, $allowed, true)) {
    header("Location: " . $url);
} else {
    header("Location: /");
}
exit;

// SECURE (Laravel): only named routes / relative paths
return redirect()->route('dashboard');
```

### Java — Spring and Servlet

```java
// VULNERABLE: "redirect:" prefix with user input (Spring MVC)
@GetMapping("/go")
public String go(@RequestParam String url) {
    return "redirect:" + url;
}

// VULNERABLE: RedirectView / ResponseEntity with Location header
@GetMapping("/go")
public RedirectView go(@RequestParam String url) {
    return new RedirectView(url);
}

// VULNERABLE: servlet sendRedirect
response.sendRedirect(request.getParameter("next"));

// VULNERABLE (broken check): endsWith / startsWith / contains on the raw string
if (url.startsWith("https://app.example.com")) { response.sendRedirect(url); }

// SECURE: parse with java.net.URI and allowlist the host
URI uri = URI.create(url);
if (uri.getHost() != null && ALLOWED_HOSTS.contains(uri.getHost()) && "https".equals(uri.getScheme())) {
    response.sendRedirect(url);
} else {
    response.sendRedirect("/");
}
```

### Go — net/http

```go
// VULNERABLE: user-supplied target passed straight to http.Redirect
func callback(w http.ResponseWriter, r *http.Request) {
    http.Redirect(w, r, r.URL.Query().Get("next"), http.StatusFound)
}

// VULNERABLE (broken check): "//evil.example" and "/\evil.example" start with "/"
next := r.URL.Query().Get("next")
if strings.HasPrefix(next, "/") {
    http.Redirect(w, r, next, http.StatusFound)
}

// SECURE: parse, require no scheme/host, reject "//" and backslashes
next := r.URL.Query().Get("next")
u, err := url.Parse(next)
if err != nil || u.Scheme != "" || u.Host != "" ||
    !strings.HasPrefix(next, "/") || strings.HasPrefix(next, "//") || strings.Contains(next, "\\") {
    next = "/"
}
http.Redirect(w, r, next, http.StatusFound)
```

### C# — ASP.NET Core

```csharp
// VULNERABLE: Redirect with user-controlled URL
[HttpPost("login")]
public IActionResult Login(string returnUrl)
{
    // ... sign in ...
    return Redirect(returnUrl);
}

// SECURE: LocalRedirect throws for non-local URLs
return LocalRedirect(returnUrl);

// SECURE: explicit local check
if (Url.IsLocalUrl(returnUrl)) return Redirect(returnUrl);
return RedirectToAction("Index", "Home");
```

### Client-side JavaScript

```javascript
// VULNERABLE: navigation to an unvalidated query value
const params = new URLSearchParams(window.location.search);
window.location = params.get('next');
window.location.href = params.get('returnUrl');
location.assign(params.get('redirect'));
location.replace(params.get('url'));

// VULNERABLE (broken check): "//evil.example" passes
if (next.startsWith('/')) window.location.href = next;

// SECURE: resolve against the current origin and compare
const target = new URL(params.get('next') || '/', window.location.origin);
if (target.origin === window.location.origin) {
  window.location.assign(target.pathname + target.search + target.hash);
}
```

### OAuth / OIDC redirect_uri handling

```python
# VULNERABLE: prefix match lets https://app.example.com.evil.example or
# https://app.example.com/../../evil pass; code/token is sent to the attacker
if redirect_uri.startswith(client.registered_redirect_uri):
    return redirect(f"{redirect_uri}?code={code}")

# VULNERABLE: redirect_uri accepted without checking it against the registered client
return redirect(f"{request.args['redirect_uri']}?code={code}")

# SECURE: exact match against the list registered for THIS client
if redirect_uri not in client.registered_redirect_uris:
    abort(400)
```

---

## Execution

This skill runs in three phases using subagents. Pass the contents of `sast/architecture.md` to all subagents as context.

### Phase 1: Find All Redirect Sinks With a Dynamic Target

Launch a subagent with the following instructions:

> **Goal**: Find every location in the codebase where the application sends the user's browser to a different URL and the target is dynamic (a variable, expression, or assembled string), regardless of whether user input flows there. Write results to `sast/openredirect-recon.md`.
>
> **Context**: You will be given the project's architecture summary. Use it to understand the tech stack, authentication flow, any OAuth/SSO components, and the frontend framework.
>
> **What to search for — redirect sinks**:
>
> You are looking for any code that issues a redirect or navigates the browser with a value that is not a fully hardcoded literal. You are not yet tracing whether the value is user-controlled; that is Phase 2's job.
>
> 1. **Python**:
>    - Flask: `redirect(url)`, `flask.redirect(...)`, `make_response` with a `Location` header
>    - Django: `redirect(url)`, `HttpResponseRedirect(url)`, `HttpResponsePermanentRedirect(url)`, `RedirectView` with `url` / `get_redirect_url`, `LoginView` / `LogoutView` `next` handling
>    - FastAPI / Starlette: `RedirectResponse(url)`
>    - Generic: `response.headers['Location'] = ...`, `Response(status=302, headers={...})`
>
> 2. **Node.js**:
>    - Express: `res.redirect(url)`, `res.redirect(status, url)`, `res.location(url)`, `res.setHeader('Location', url)`, `res.writeHead(302, { Location: url })`
>    - Koa: `ctx.redirect(url)`; Fastify: `reply.redirect(url)`; Next.js: `redirect(url)`, `NextResponse.redirect(url)`, `redirects()` config with dynamic values
>
> 3. **Ruby on Rails**:
>    - `redirect_to params[...]` / `redirect_to url_var`, `redirect_to ..., allow_other_host: true`, `redirect_back(fallback_location: ...)`, `redirect_back_or_to`, `response.location = ...`, Devise `after_sign_in_path_for` / `stored_location_for` overrides
>
> 4. **PHP**:
>    - `header("Location: " . $x)`, `header('Refresh: 0; url=' . $x)`, `wp_redirect($x)` (note: `wp_safe_redirect` is the safe variant), Laravel: `redirect($x)`, `redirect()->to($x)`, `redirect()->away($x)`, `Redirect::to($x)`, `back()`, `redirect()->intended()`; Symfony: `new RedirectResponse($x)`, `$this->redirect($x)`
>
> 5. **Java / Kotlin**:
>    - Spring MVC: `"redirect:" + x` return values, `new RedirectView(x)`, `ResponseEntity` with `HttpHeaders.setLocation(...)`, `response.setHeader("Location", x)`
>    - Servlet: `response.sendRedirect(x)`, `response.setStatus(302)` with a `Location` header
>    - Spring Security: `SimpleUrlAuthenticationSuccessHandler` / `SavedRequestAware...` with `targetUrlParameter`, OAuth2 `redirect_uri` resolution
>
> 6. **Go**:
>    - `http.Redirect(w, r, x, code)`, `w.Header().Set("Location", x)`, Gin `c.Redirect(code, x)`, Echo `c.Redirect(code, x)`, Fiber `c.Redirect(x)`
>
> 7. **C# / .NET**:
>    - `Redirect(x)`, `RedirectPermanent(x)`, `RedirectToAction`/`RedirectToRoute` with user-controlled values, `LocalRedirect(x)` (note as safe-variant but still record), `Response.Redirect(x)`, `Results.Redirect(x)`, `new RedirectResult(x)`
>
> 8. **Raw header, meta refresh, and Refresh header** (any language):
>    - `Location:` header set manually with a dynamic value
>    - `Refresh: 0; url=...` response header with a dynamic value
>    - `<meta http-equiv="refresh" content="0;url=...">` in templates with a dynamic URL
>    - HTML or JS bodies that navigate (e.g., a "redirecting..." interstitial page that sets `location`)
>
> 9. **Client-side JavaScript / TypeScript** (including templates and inline scripts):
>    - `window.location = x`, `window.location.href = x`, `location.href = x`, `location.assign(x)`, `location.replace(x)`, `window.open(x)`, `document.location = x`
>    - Router navigation with an external target: `router.push(x)`, `navigate(x)`, `history.push(x)` where `x` could be an absolute URL, and `<Navigate to={x} />`
>    - Frameworks reading `next`/`returnUrl`/`redirect` from `URLSearchParams`, `$route.query`, `useSearchParams`, `location.hash`, or `document.referrer`
>
> 10. **OAuth / OIDC / SAML / SSO handling**:
>    - Authorization endpoints that accept `redirect_uri`, `post_logout_redirect_uri`, `RelayState`, `callback`, `return_to`, or `state` containing a URL
>    - Comparisons of the requested `redirect_uri` against registered values (record how it is compared: exact, prefix, substring, regex, none)
>    - Client libraries that redirect to a `redirect_uri` taken from the request
>
> 11. **Post-login / post-logout / "return to" flows**:
>    - Any handler reading `next`, `returnUrl`, `ReturnUrl`, `redirect`, `redirect_to`, `redirectUrl`, `url`, `continue`, `dest`, `destination`, `target`, `return_to`, `goto`, `r`, `u` and later using it for navigation
>    - Redirects built from the `Referer` header or from a value saved in the database or session after being set by a user
>
> **What to skip** (these are safe — do not flag):
> - Redirects whose entire target is a hardcoded string literal: `redirect("/dashboard")`, `redirect(url_for('index'))`
> - Redirects to a named route with no user-controlled arguments
>
> **Output format** — write to `sast/openredirect-recon.md`:
>
> ```markdown
> # Open Redirect Recon: [Project Name]
>
> ## Summary
> Found [N] redirect sinks with a dynamic target.
>
> ## Redirect Sinks
>
> ### 1. [Descriptive name — e.g., "Post-login redirect in AuthController"]
> - **File**: `path/to/file.ext` (lines X-Y)
> - **Function / endpoint**: [function name or route]
> - **Sink type**: [server redirect / Location header / meta refresh / Refresh header / client-side navigation / OAuth redirect_uri]
> - **Library / method**: [redirect / res.redirect / header("Location") / window.location / etc.]
> - **Target argument**: `var_name` or expression — [brief note, e.g., "assigned from query param `next`" or "built from Referer"]
> - **Validation seen nearby**: [None / description of any check, e.g., "startswith('/')"]
> - **Code snippet**:
>   ```
>   [the redirect call and the lines immediately before it that construct the target]
>   ```
>
> [Repeat for each sink]
> ```

### After Phase 1: Check for Candidates Before Proceeding

After Phase 1 completes, read `sast/openredirect-recon.md`. If the recon found **zero redirect sinks** (the summary reports "Found 0" or the "Redirect Sinks" section is empty or absent), **skip Phase 2 and Phase 3 entirely**. Instead, write the following content to `sast/openredirect-results.md` and stop:

```markdown
# Open Redirect Analysis Results

No vulnerabilities found.
```

Only proceed to Phase 2 if Phase 1 found at least one redirect sink.

### Phase 2: Verify — Trace User Input to Redirect Sinks (Batched)

After Phase 1 completes, read `sast/openredirect-recon.md` and split the redirect sinks into **batches of up to 3 sinks each**. Launch **one subagent per batch in parallel**. Each subagent traces taint only for its assigned sinks and writes results to its own batch file.

**Batching procedure** (you, the orchestrator, do this — not a subagent):

1. Read `sast/openredirect-recon.md` and count the numbered sink sections (### 1., ### 2., etc.) under "Redirect Sinks".
2. Divide them into batches of up to 3. For example, 8 sinks → 3 batches (1-3, 4-6, 7-8).
3. For each batch, extract the full text of those sink sections from the recon file.
4. Launch all batch subagents **in parallel**, passing each one only its assigned sinks.
5. Each subagent writes to `sast/openredirect-batch-N.md` where N is the 1-based batch number.
6. Identify the project's primary language/framework from `sast/architecture.md` and select **only the matching examples** from the "Vulnerable vs. Secure Examples" section above. For example, if the project uses Express with a React frontend, include only the "Node.js — Express" and "Client-side JavaScript" examples (and "OAuth / OIDC redirect_uri handling" if the project is an OAuth provider). Include these selected examples in each subagent's instructions where indicated by `[TECH-STACK EXAMPLES]` below.

Give each batch subagent the following instructions (substitute the batch-specific values):

> **Goal**: For each assigned redirect sink, determine whether a user-supplied value controls or influences the redirect destination, and whether an effective validation prevents redirecting to an attacker-controlled host. Our goal is to find Open Redirect vulnerabilities. Write results to `sast/openredirect-batch-[N].md`.
>
> **Your assigned redirect sinks** (from the recon phase):
>
> [Paste the full text of the assigned sink sections here, preserving the original numbering]
>
> **Context**: You will be given the project's architecture summary. Use it to understand entry points, middleware, authentication flow, and how data flows through the application.
>
> **Open Redirect reference — what to look for**:
>
> Open Redirect occurs when user-controlled input reaches the destination of a browser redirect without an effective allowlist or relative-path-only validation.
>
> **What Open Redirect is NOT** — do not flag these here:
> - **SSRF**: server-side fetch of the URL (`ssrf`)
> - **XSS via URL**: `javascript:` URL rendered into `href` (`xss`); a `javascript:` value in a redirect `Location` header is not executed
> - **CSRF**, **IDOR**, **missing auth**, **business logic**: separate classes
> - **Fully hardcoded redirects** with no user influence
>
> **For each sink, trace the target argument backwards to its origin**:
>
> 1. **Direct user input** — the target is assigned from a request source with little or no transformation:
>    - Query params: `request.args.get('next')`, `req.query.returnUrl`, `params[:redirect]`, `$_GET['url']`, `c.Query("continue")`, `Request.Query["returnUrl"]`
>    - Form / JSON body fields: `request.form['redirect']`, `req.body.next`
>    - Path parameters and URL fragments: `req.params.target`, `location.hash`
>    - HTTP headers: `Referer`, `Host`, `X-Forwarded-Host`, `Origin`
>    - Cookies: `req.cookies.redirect_url`
>    - Client-side sources: `location.search`, `URLSearchParams`, `document.referrer`, `window.name`, `postMessage` data
>
> 2. **Indirect / assembled target** — a hardcoded prefix plus user input:
>    - `"/" + userPath` — if `userPath` starts with `/` or `\` the result becomes `//evil.example` (protocol-relative) — Likely Vulnerable
>    - `"https://" + userHost + path` or `"https://app.example.com" + userSuffix` — attacker may inject `@`, `.`, or `?` to change the host — Likely Vulnerable
>    - `base_url + "?next=" + user_value` where the downstream service performs the redirect
>
> 3. **Stored value** — a URL the user saved earlier (profile "website", saved return URL, webhook callback) and that is later used in a redirect. Find where it was written and whether it was validated at write time or at redirect time.
>
> 4. **Server-side / hardcoded value** — the target comes from config, an environment variable, a constant, a fixed lookup table keyed by user input, or the session where only the server writes it — this sink is NOT exploitable.
>
> **Check validation for correctness, not just presence**:
>
> *Effective mitigations (mark Not Vulnerable):*
> - Strict host allowlist applied to the **parsed** URL (`parsed.hostname in ALLOWED`, `new URL(x).origin === ...`), with scheme restricted to http/https
> - Relative paths only, where the value must start with a single `/` and not `//` or `/\`, and backslashes, tabs, CR/LF are rejected
> - Mapping an ID/key to a fixed URL
> - Framework helpers: Django `url_has_allowed_host_and_scheme`, ASP.NET `Url.IsLocalUrl` / `LocalRedirect`, Rails 7 `redirect_to` default (without `allow_other_host: true` and with `raise_on_open_redirects` enabled), WordPress `wp_safe_redirect`
> - OAuth `redirect_uri` compared by **exact string match** to the URIs registered for that same client
>
> *Broken mitigations (mark Likely Vulnerable, or Vulnerable if a working bypass is clear):*
> - `startswith("/")` / `StartsWith("/")` — bypass with `//evil.example` and `/\evil.example`
> - `startswith("https://app.example.com")` — bypass with `https://app.example.com.evil.example` and `https://app.example.com@evil.example`
> - Substring / `contains("example.com")` / `strpos(...)` / `endswith("example.com")` (bypass `https://evilexample.com`, `https://evil.example/?example.com`)
> - Regular expressions without `^`/`$` anchors, with an unescaped `.`, or with a loose scheme part
> - Blocklists of `http://` / `https://` (bypass with `//evil.example`, `HtTpS:`, `\/\/evil.example`, whitespace or tab inside the scheme)
> - Validation performed **before** URL-decoding (bypass with `%2f%2fevil.example`, `%5c`) or a double-decoding mismatch
> - `urlparse(x).netloc == ""` or `not url.hostname` without handling backslashes, leading whitespace, tabs/newlines, or `\@`
> - Checking only the `Host`/`Referer` header, which the attacker can influence in some contexts
> - Validation only on the client (JavaScript) while the server redirects unchecked
>
> *OAuth / SSO specific:* if `redirect_uri` (or `post_logout_redirect_uri`, `RelayState`) is validated by prefix, substring, wildcard, or not bound to the registered client, the authorization code or access token can be delivered to an attacker — treat as Vulnerable and call this out in Impact.
>
> **Vulnerable vs. secure examples for this project's tech stack**:
>
> [TECH-STACK EXAMPLES]
>
> **Classification**:
> - **Vulnerable**: User input demonstrably reaches the redirect target with no effective validation (none, or a validation with a clear working bypass).
> - **Likely Vulnerable**: User input probably reaches the target (indirect flow or partial construction), or only weak/broken validation is present (prefix, substring, unanchored regex, blocklist, `startswith("/")`).
> - **Not Vulnerable**: The target is fully server-side, OR an effective mitigation listed above is enforced before the redirect.
> - **Needs Manual Review**: Cannot determine the target's origin or validator behavior with confidence (opaque helpers, complex conditional flows, external libraries, framework config you cannot see).
>
> **Output format** — write to `sast/openredirect-batch-[N].md`:
>
> ```markdown
> # Open Redirect Batch [N] Results
>
> ## Findings
>
> ### [VULNERABLE] Descriptive name
> - **File**: `path/to/file.ext` (lines X-Y)
> - **Endpoint / function**: [route or function name]
> - **Issue**: [e.g., "Query param `next` flows directly into redirect() with no validation"]
> - **Taint trace**: [Step-by-step from entry point to the sink — e.g., "request.args.get('next') → next_url → redirect(next_url)"]
> - **Impact**: [Phishing from a trusted domain after login; OAuth authorization code / access token leakage if the redirect is part of an OAuth/SSO flow; chaining to SSRF if a server-side client follows the redirect; bypass of URL-based allowlists elsewhere that trust this domain]
> - **Mitigation present**: [None / Broken check — explain the bypass]
> - **Remediation**: [Allowlist hosts after parsing, allow only relative paths starting with a single `/`, map IDs to fixed URLs, or use the framework helper (e.g., `url_has_allowed_host_and_scheme`, `LocalRedirect`)]
> - **Dynamic Test**:
>   ```
>   [curl command showing the Location header. Show the parameter, payload, and what to look for.
>    Example: curl -i "https://app.example.com/login?next=https://evil.example"
>    Expect: HTTP/1.1 302 ... Location: https://evil.example
>    Bypass variants to try if the basic payload is blocked:
>      curl -i "https://app.example.com/login?next=//evil.example"
>      curl -i "https://app.example.com/login?next=/%5Cevil.example"
>      curl -i "https://app.example.com/login?next=https://app.example.com.evil.example"
>      curl -i "https://app.example.com/login?next=https://app.example.com@evil.example"
>      curl -i "https://app.example.com/login?next=%2F%2Fevil.example"
>      curl -i "https://app.example.com/login?next=%09//evil.example"]
>   ```
>
> ### [LIKELY VULNERABLE] Descriptive name
> - **File**: `path/to/file.ext` (lines X-Y)
> - **Endpoint / function**: [route or function name]
> - **Issue**: [e.g., "Validation uses startswith('/') which accepts '//evil.example'" or "redirect_uri validated by prefix only"]
> - **Taint trace**: [Best-effort trace with the uncertain or partial-control step identified]
> - **Concern**: [Why it's still a risk — name the specific bypass, e.g., "`https://app.example.com.evil.example` passes the prefix check"]
> - **Remediation**: [Parse the URL and compare the host against an allowlist, or restrict to relative paths without `//` and `/\`]
> - **Dynamic Test**:
>   ```
>   [payload to attempt — e.g., curl -i "https://app.example.com/go?url=//evil.example" and check the Location header]
>   ```
>
> ### [NOT VULNERABLE] Descriptive name
> - **File**: `path/to/file.ext` (lines X-Y)
> - **Endpoint / function**: [route or function name]
> - **Reason**: [e.g., "Target is hardcoded" or "url_has_allowed_host_and_scheme enforced before redirect"]
>
> ### [NEEDS MANUAL REVIEW] Descriptive name
> - **File**: `path/to/file.ext` (lines X-Y)
> - **Endpoint / function**: [route or function name]
> - **Uncertainty**: [Why the target's origin or the validator's behavior could not be determined]
> - **Suggestion**: [What to trace manually — e.g., "Follow `sanitize_next()` in helpers.py and check how it treats backslashes"]
> ```

### Phase 3: Merge — Consolidate Batch Results

After **all** Phase 2 batch subagents complete, read every `sast/openredirect-batch-*.md` file and merge them into a single `sast/openredirect-results.md`. You (the orchestrator) do this directly — no subagent needed.

**Merge procedure**:

1. Read all `sast/openredirect-batch-1.md`, `sast/openredirect-batch-2.md`, ... files.
2. Collect all findings from each batch file and combine them into one list, preserving the original classification and all detail fields.
3. Count totals across all batches for the executive summary (total sinks analyzed equals the number from recon / sum of assigned sinks).
4. Write the merged report to `sast/openredirect-results.md` using this format:

```markdown
# Open Redirect Analysis Results: [Project Name]

## Executive Summary
- Redirect sinks analyzed: [total across all batches]
- Vulnerable: [N]
- Likely Vulnerable: [N]
- Not Vulnerable: [N]
- Needs Manual Review: [N]

## Findings

[All findings from all batches, grouped by classification:
 VULNERABLE first, then LIKELY VULNERABLE, then NEEDS MANUAL REVIEW, then NOT VULNERABLE.
 Preserve every field from the batch results exactly as written.]
```

5. After writing `sast/openredirect-results.md`, **delete all intermediate batch files** (`sast/openredirect-batch-*.md`).

---

## Important Reminders

- Read `sast/architecture.md` and pass its content to all subagents as context.
- Phase 2 must run AFTER Phase 1 completes — it depends on the recon output.
- Phase 3 must run AFTER all Phase 2 batches complete — it depends on all batch outputs.
- Batch size is **3 redirect sinks per subagent**. If there are 1-3 sinks total, use a single subagent. If there are 10, use 4 subagents (3+3+3+1).
- Launch all batch subagents **in parallel** — do not run them sequentially.
- Each batch subagent receives only its assigned sinks' text from the recon file, not the entire recon file. This keeps each subagent's context small and focused.
- **Phase 1 is purely structural**: flag any redirect sink where the target is dynamic, regardless of whether user input flows there. Do not attempt to trace user input in Phase 1 — that is Phase 2's job.
- **Phase 2 is purely taint and validator analysis**: trace the target back to its origin, and check whether any validation is correct, not merely present.
- **Presence of a check is not a mitigation**: `startswith("/")`, prefix checks on the full URL, substring checks, unanchored regexes, and blocklists are all bypassable. Always test the validator mentally against `//evil.example`, `/\evil.example`, `https://app.example.com.evil.example`, and `https://app.example.com@evil.example`.
- **Relative-path-only validation must reject `//` and `/\`**: browsers treat both as protocol-relative to another host.
- **OAuth/SSO `redirect_uri` is high impact**: a loose `redirect_uri` match leaks authorization codes or tokens, not just phishing victims. Rank it above a plain post-login redirect.
- **`javascript:` in a `Location` header is not executed**: do not report it as XSS. Client-side `location.href = userInput` is different (DOM XSS, report to `xss` as well if `javascript:` is accepted).
- **Stored targets are tainted**: if a URL was accepted from user input at write time and is later used in a redirect, trace the write-time acceptance.
- **Redirect chaining**: if an internal HTTP client follows redirects and could be pointed at an open redirect on a trusted host, mention the SSRF chaining risk in Impact.
- When in doubt, classify as "Needs Manual Review" rather than "Not Vulnerable". False negatives are worse than false positives in security assessment.
- Clean up intermediate files: delete `sast/openredirect-recon.md` and all `sast/openredirect-batch-*.md` files after the final `sast/openredirect-results.md` is written.
