---
name: sast-csrf
description: >-
  Detect Cross-Site Request Forgery (CSRF) vulnerabilities in a codebase using
  a three-phase approach: recon (find state-changing routes and the app-wide
  CSRF setup), batched verify (decide per route whether a cross-site request
  can succeed, in parallel subagents, 3 routes each), and merge (consolidate
  batch results). Requires sast/architecture.md (run sast-analysis first).
  Outputs findings to sast/csrf-results.md. Use when asked to find CSRF or
  cross-site request forgery bugs.
---

# Cross-Site Request Forgery (CSRF) Detection

You are performing a focused security assessment to find CSRF vulnerabilities in a codebase. This skill uses a three-phase approach with subagents: **recon** (record the app-wide CSRF setup and list every state-changing route), **batched verify** (decide per route whether a cross-site request can succeed, in parallel batches of 3), and **merge** (consolidate batch reports into one file).

**Prerequisites**: `sast/architecture.md` must exist. Run the analysis skill first if it doesn't.

---

## What is CSRF

CSRF occurs when a state-changing request is authenticated only by credentials the browser attaches automatically (session cookies, HTTP Basic auth, client certificates) and the server has no way to tell whether the user intended the request. An attacker hosts a page on another origin that causes the victim's browser to send the request; the browser adds the victim's cookies and the server performs the action.

The core pattern: *a state-changing endpoint authenticated by ambient browser credentials, with no token, Origin check, or SameSite/custom-header barrier that a cross-site request fails.*

### What CSRF IS

- POST/PUT/PATCH/DELETE routes that use cookie/session authentication and have no CSRF token validation (middleware disabled, route exempted, or never installed)
- State-changing GET handlers: `/logout`, `/delete?id=`, `/transfer?to=&amount=`, `/email/change?new=` — exploitable with a plain `<img src>` or link, and not stopped by `SameSite=Lax` on top-level navigations
- Global CSRF protection turned off: `csrf().disable()`, `WTF_CSRF_ENABLED = False`, `VerifyCsrfToken::$except = ['*']`
- Per-route exemptions on sensitive actions: `@csrf_exempt`, `skip_before_action :verify_authenticity_token`, `[IgnoreAntiforgeryToken]`
- JWT or API tokens stored in a cookie and used as the sole credential, with no CSRF defense
- JSON endpoints that parse the body leniently regardless of `Content-Type`, so a cross-site `text/plain` form submission reaches them
- Token present but not actually validated (checked only when present, compared loosely, not bound to the session, or accepted from any session)
- Login / signup forms without CSRF protection (login CSRF — low impact)

### What CSRF is NOT

Do not flag these:

- **Missing authentication / authorization**: An endpoint anyone can call without any login — owned by `missingauth`. CSRF requires ambient credentials being abused.
- **IDOR**: Changing an object ID to touch another user's data — owned by `idor`
- **XSS**: Script injection that can read tokens and forge requests from the same origin — owned by `xss` (XSS defeats CSRF defenses, but it is a separate bug)
- **Open redirects**: Redirecting the browser to a user-supplied URL — owned by `openredirect`
- **JWT weaknesses**: Weak signing, `alg: none`, missing expiry — owned by `jwt`
- **Mass assignment**: Binding unintended fields from a request body — owned by `massassignment`
- **Business logic flaws**: Race conditions, price tampering, workflow skips — owned by `businesslogic`
- **Cookie flag / crypto misconfiguration** on its own (missing `Secure`, weak secret key) — owned by `cryptoconfig`; only the `SameSite` setting matters here as a CSRF defense layer
- **Bearer-only APIs**: Requests authenticated solely by an `Authorization: Bearer ...` or API-key header that the browser does not attach automatically — not CSRF
- **Read-only GET/HEAD/OPTIONS handlers** that change no state

### Patterns That Prevent CSRF

When you see these patterns, the route is likely **not vulnerable**:

**1. Synchronizer token validated server-side on every state-changing request**
```python
# Flask-WTF: global protection, token required on POST/PUT/PATCH/DELETE
csrf = CSRFProtect(app)
```

**2. Double-submit cookie with a signed/session-bound token**
```javascript
// csrf-csrf: token tied to the session, compared against the header
const { doubleCsrfProtection } = doubleCsrf({
  getSecret: () => process.env.CSRF_SECRET,
  getSessionIdentifier: (req) => req.session.id,
});
app.use(doubleCsrfProtection);
```

**3. Strict Origin / Referer verification on state-changing requests**
```python
if request.method not in ("GET", "HEAD", "OPTIONS"):
    origin = request.headers.get("Origin") or request.headers.get("Referer", "")
    if urlparse(origin).netloc != request.host:
        abort(403)
```

**4. Custom header requirement with no permissive CORS**
```javascript
// Browsers cannot add X-Requested-With cross-site without a CORS preflight
if (req.headers['x-requested-with'] !== 'XMLHttpRequest') return res.sendStatus(403);
// ...and CORS does NOT allow arbitrary origins with credentials
```

**5. Authentication that is not ambient**
```javascript
// Token read from the Authorization header only; no cookie fallback
const token = req.headers.authorization?.split(' ')[1];
```

**6. `SameSite=Strict` (or `Lax` for non-GET routes) explicitly set on the auth cookie**
```python
app.config.update(SESSION_COOKIE_SAMESITE="Lax")  # defense in depth; GET routes must still be read-only
```

> **Note**: `SameSite=Lax` does not protect state-changing GET handlers (top-level navigations send Lax cookies). Browser-default Lax applies only to cookies with no `SameSite` attribute and only in some browsers (Chromium, with a two-minute exception for new cookies); it is not a reliable control. Classify reliance on the browser default as Likely Vulnerable. A JSON-only `Content-Type` check is a partial barrier at best — if the server parses JSON leniently, `text/plain` form posts bypass it.

---

## Vulnerable vs. Secure Examples

### Python — Flask

```python
# VULNERABLE: cookie-session app with no CSRFProtect, state-changing POST
@app.route('/account/email', methods=['POST'])
@login_required
def change_email():
    current_user.email = request.form['email']
    db.session.commit()
    return redirect('/account')

# VULNERABLE: protection globally disabled
app.config['WTF_CSRF_ENABLED'] = False

# SECURE: CSRFProtect enabled globally; forms include {{ csrf_token() }}
csrf = CSRFProtect(app)
```

### Python — Django

```python
# VULNERABLE: exempted view that changes state
@csrf_exempt
@login_required
def transfer(request):
    Account.transfer(request.user, request.POST['to'], request.POST['amount'])
    return HttpResponse("ok")

# VULNERABLE: middleware removed from MIDDLEWARE
# 'django.middleware.csrf.CsrfViewMiddleware' missing

# VULNERABLE: state change over GET
def delete_item(request):
    Item.objects.get(pk=request.GET['id'], owner=request.user).delete()

# SECURE: middleware on, view uses POST, template has {% csrf_token %}
@require_POST
@login_required
def transfer(request): ...
```

### Node.js — Express

```javascript
// VULNERABLE: session-cookie auth, no csurf / csrf-csrf middleware
app.post('/settings/password', requireLogin, async (req, res) => {
  await User.updateOne({ _id: req.session.uid }, { password: hash(req.body.password) });
  res.sendStatus(204);
});

// VULNERABLE: GET performs a state change
app.get('/logout-all', requireLogin, (req, res) => { revokeSessions(req.session.uid); res.end(); });

// VULNERABLE: CORS reflects any origin with credentials, defeating the custom-header defense
app.use(cors({ origin: true, credentials: true }));

// SECURE: doubleCsrfProtection registered before routes, SameSite set on the session cookie
app.use(session({ cookie: { sameSite: 'strict', secure: true, httpOnly: true } }));
app.use(doubleCsrfProtection);
```

### Ruby on Rails

```ruby
# VULNERABLE: forgery protection disabled for a controller
class AccountsController < ApplicationController
  skip_before_action :verify_authenticity_token
  def update_email; current_user.update!(email: params[:email]); end
end

# VULNERABLE: null_session / no protect_from_forgery in an API-mode app that still uses cookie auth
# VULNERABLE: allow_forgery_protection = false outside the test environment

# SECURE: ApplicationController has protect_from_forgery with: :exception;
# forms use form_with / csrf_meta_tags, JS sends X-CSRF-Token
protect_from_forgery with: :exception
```

### PHP — Laravel / plain PHP

```php
// VULNERABLE: Laravel VerifyCsrfToken exempts sensitive routes
protected $except = ['account/*', 'payments/transfer'];

// VULNERABLE: plain PHP, session auth, no token
session_start();
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_SESSION['uid'])) {
    $pdo->prepare("UPDATE users SET email = ? WHERE id = ?")->execute([$_POST['email'], $_SESSION['uid']]);
}

// SECURE: Laravel web middleware group includes VerifyCsrfToken; forms use @csrf
// SECURE: plain PHP compares hash_equals($_SESSION['csrf'], $_POST['csrf'])
```

### Java — Spring Security

```java
// VULNERABLE: CSRF disabled on a session/cookie-authenticated app
http.csrf().disable();                       // or .csrf(csrf -> csrf.disable())
http.csrf(csrf -> csrf.ignoringRequestMatchers("/account/**"));

// ACCEPTABLE ONLY IF: the app is a stateless API authenticated by Authorization headers
// and uses no session or auth cookies. Verify before dismissing csrf().disable().

// SECURE: default CSRF enabled; SPA uses CookieCsrfTokenRepository.withHttpOnlyFalse()
// and sends the token back in the X-XSRF-TOKEN header
http.csrf(csrf -> csrf.csrfTokenRepository(CookieCsrfTokenRepository.withHttpOnlyFalse()));
```

### Go

```go
// VULNERABLE: handler trusts the session cookie, no gorilla/csrf or nosurf wrapper
func changeEmail(w http.ResponseWriter, r *http.Request) {
    user := sessionUser(r)
    db.Exec("UPDATE users SET email=$1 WHERE id=$2", r.FormValue("email"), user.ID)
}
http.HandleFunc("/account/email", changeEmail)

// SECURE: wrapped with gorilla/csrf, token rendered with csrf.TemplateField(r)
CSRF := csrf.Protect([]byte(key), csrf.Secure(true), csrf.SameSite(csrf.SameSiteStrictMode))
http.ListenAndServe(":8000", CSRF(router))
```

### C# — ASP.NET Core

```csharp
// VULNERABLE: cookie-authenticated action without antiforgery validation
[Authorize]
[HttpPost("account/email")]
[IgnoreAntiforgeryToken]
public IActionResult ChangeEmail([FromForm] string email) { ... }

// VULNERABLE: MVC controller with no [ValidateAntiForgeryToken] and no global AutoValidateAntiforgeryTokenAttribute filter
// VULNERABLE: GET action that mutates state

// SECURE: global filter, or [ValidateAntiForgeryToken] on each POST
services.AddControllersWithViews(o => o.Filters.Add(new AutoValidateAntiforgeryTokenAttribute()));
```

---

## Execution

This skill runs in three phases using subagents. Pass the contents of `sast/architecture.md` to all subagents as context.

### Phase 1: Record CSRF Setup and Find All State-Changing Routes

Launch a subagent with the following instructions:

> **Goal**: (a) Record the application-wide CSRF configuration once, at the top of the output, and (b) list every route/handler that changes server-side state. Write results to `sast/csrf-recon.md`.
>
> **Context**: You will be given the project's architecture summary. Use it to understand the tech stack, authentication mechanism (session cookie, JWT in cookie, bearer header, API key), and routing layout.
>
> **Part A — App-wide CSRF setup** (record once, at the top):
>
> 1. **CSRF middleware / library present?** Search for:
>    - Django: `CsrfViewMiddleware` in `MIDDLEWARE`, `csrf_protect`, `ensure_csrf_cookie`
>    - Flask: `CSRFProtect`, `Flask-WTF`, `WTF_CSRF_ENABLED`, `WTF_CSRF_CHECK_DEFAULT`
>    - Express: `csurf`, `csrf-csrf`, `lusca.csrf`, `@fastify/csrf-protection`
>    - Rails: `protect_from_forgery` (and its `with:` strategy), `config.action_controller.allow_forgery_protection`
>    - Spring: `http.csrf()`, `csrf().disable()`, `ignoringAntMatchers`, `ignoringRequestMatchers`, `CookieCsrfTokenRepository`
>    - Laravel: `VerifyCsrfToken` in the `web` group, `$except` list, `@csrf` in Blade
>    - ASP.NET Core: `[ValidateAntiForgeryToken]`, `AutoValidateAntiforgeryTokenAttribute`, `[IgnoreAntiforgeryToken]`, `AddAntiforgery`
>    - Go: `gorilla/csrf`, `justinas/nosurf`, `filippo.io/csrf`, Echo/Gin CSRF middleware
> 2. **Session / auth cookie settings**: `SameSite` value (Strict / Lax / None / unset), `Secure`, and where the cookie is configured (`SESSION_COOKIE_SAMESITE`, `cookie: { sameSite }`, `CookieOptions`, `session.cookie_samesite`, `http.SetCookie`).
> 3. **Exemptions**: `@csrf_exempt`, `WTF_CSRF_ENABLED = False`, `csrf.exempt(...)`, `skip_before_action :verify_authenticity_token`, `skip_forgery_protection`, `$except`, `[IgnoreAntiforgeryToken]`, `ignoringRequestMatchers`. List each with file and line.
> 4. **Other defenses**: global Origin/Referer checks, required custom headers, CORS configuration (`Access-Control-Allow-Origin`, `Allow-Credentials`, `cors(...)` options).
> 5. **Authentication mechanism(s)**: cookie session, JWT in cookie, `Authorization` header only, API key header, HTTP Basic, mixed.
>
> **Part B — State-changing routes**:
>
> List every route that changes server state, regardless of whether it appears protected. Include:
>
> - All POST, PUT, PATCH, DELETE routes (including `@app.route(..., methods=[...])`, `router.post`, `@PostMapping`, `[HttpPost]`, `resources :x`, `Route::post`, `http.HandleFunc` handlers that check `r.Method`, and framework-generated CRUD such as DRF `ModelViewSet`, Rails `resources`)
> - GET (or method-agnostic) handlers that change state: names like `/logout`, `/delete`, `/remove`, `/toggle`, `/activate`, `/approve`, `/transfer`, `/send`, `/unsubscribe`, or any handler that writes to the database, changes session/auth state, or triggers side effects (email, payment) from query parameters
> - Login, signup, and password-reset submission routes (note them as unauthenticated)
> - GraphQL mutation endpoints served over cookie auth (record the HTTP endpoint once)
>
> Skip (do not list): routes that only read data; routes in test or fixture directories; static file handlers.
>
> **Output format** — write to `sast/csrf-recon.md`:
>
> ```markdown
> # CSRF Recon: [Project Name]
>
> ## App-Wide CSRF Setup
> - **CSRF middleware / library**: [name and file:line, or "None found"]
> - **Applied globally?**: [Yes / No / Only to some routers or blueprints — explain]
> - **Auth mechanism(s)**: [session cookie / JWT in cookie / Bearer header / API key / Basic]
> - **Auth cookie SameSite**: [Strict / Lax / None / unset (relies on browser default)] — `file:line`
> - **Exemptions**: [list each with file:line, or "None"]
> - **Other defenses**: [Origin check / custom header / CORS policy details, or "None"]
>
> ## Summary
> Found [N] state-changing routes.
>
> ## State-Changing Routes
>
> ### 1. [Descriptive name — e.g., "POST /account/email — change email"]
> - **File**: `path/to/file.ext` (lines X-Y)
> - **Route / endpoint**: [HTTP method and path]
> - **Function / handler**: [name]
> - **Action**: [what it changes — e.g., "updates user email", "deletes post", "transfers funds"]
> - **Authentication on route**: [login_required / session / none / bearer / unknown]
> - **CSRF-related decorators / config on this route**: [e.g., `@csrf_exempt`, `[ValidateAntiForgeryToken]`, "none visible"]
> - **Code snippet**:
>   ```
>   [route declaration and the lines that perform the state change]
>   ```
>
> [Repeat for each route]
> ```

### After Phase 1: Check for Candidates Before Proceeding

After Phase 1 completes, read `sast/csrf-recon.md`. If the recon found **zero state-changing routes** (the summary reports "Found 0" or the "State-Changing Routes" section is empty or absent), **skip Phase 2 and Phase 3 entirely**. Instead, write the following content to `sast/csrf-results.md` and stop:

```markdown
# CSRF Analysis Results

No vulnerabilities found.
```

Only proceed to Phase 2 if Phase 1 found at least one state-changing route.

### Phase 2: Verify — Can a Cross-Site Request Succeed? (Batched)

After Phase 1 completes, read `sast/csrf-recon.md` and split the state-changing routes into **batches of up to 3 routes each**. Launch **one subagent per batch in parallel**. Each subagent analyzes only its assigned routes and writes results to its own batch file.

**Batching procedure** (you, the orchestrator, do this — not a subagent):

1. Read `sast/csrf-recon.md` and count the numbered route sections (### 1., ### 2., etc.) under "State-Changing Routes".
2. Divide them into batches of up to 3. For example, 8 routes → 3 batches (1-3, 4-6, 7-8).
3. For each batch, extract the full text of those route sections from the recon file, **and copy the entire "App-Wide CSRF Setup" section** so every batch subagent sees it.
4. Launch all batch subagents **in parallel**, passing each one only its assigned routes plus the app-wide setup.
5. Each subagent writes to `sast/csrf-batch-N.md` where N is the 1-based batch number.
6. Identify the project's primary language/framework from `sast/architecture.md` and select **only the matching examples** from the "Vulnerable vs. Secure Examples" section above. For example, if the project uses Express, include only the "Node.js — Express" example. Include these selected examples in each subagent's instructions where indicated by `[TECH-STACK EXAMPLES]` below.

Give each batch subagent the following instructions (substitute the batch-specific values):

> **Goal**: For each assigned state-changing route, determine whether an attacker on another origin can cause a logged-in victim's browser to perform the action. Our goal is to find CSRF vulnerabilities. Write results to `sast/csrf-batch-[N].md`.
>
> **App-wide CSRF setup** (from the recon phase):
>
> [Paste the "App-Wide CSRF Setup" section here]
>
> **Your assigned routes** (from the recon phase):
>
> [Paste the full text of the assigned route sections here, preserving the original numbering]
>
> **Context**: You will be given the project's architecture summary. Use it to understand authentication, middleware order, and routing.
>
> **CSRF reference — what to look for**:
>
> CSRF occurs when a state-changing request is authenticated only by credentials the browser attaches automatically, and nothing on the server makes a cross-site request fail.
>
> **What CSRF is NOT** — do not flag these as CSRF:
> - **Missing authentication** (`missingauth`), **IDOR** (`idor`), **XSS** (`xss`), **open redirects** (`openredirect`), **JWT flaws** (`jwt`), **mass assignment** (`massassignment`), **business logic** (`businesslogic`), **cookie crypto/flag misconfiguration** (`cryptoconfig`)
> - Routes authenticated only by a header the browser does not add automatically
>
> **For each route, work through these questions in order**:
>
> 1. **How is the request authenticated?**
>    - Cookie / session auth (including a JWT stored in a cookie, HTTP Basic, client certs) → ambient credentials; needs CSRF protection. Continue.
>    - Pure `Authorization: Bearer` header or API-key header **with no cookie fallback anywhere in the auth code** → **NOT VULNERABLE**. Confirm there is no code path that also accepts the cookie.
>    - No authentication at all → not CSRF (see `missingauth`), except login/signup forms: login CSRF (forcing a victim into the attacker's account) is low impact; classify as LIKELY VULNERABLE only if the login or signup form has no token and the app shows user-specific state after login.
> 2. **Is a CSRF token validated on this route?**
>    - Is the global middleware active for this route (correct middleware order, route not in an exempt blueprint/router/`$except`/ignore matcher)?
>    - Is the token actually verified: rejected when missing, compared to a session-bound or signed value, not accepted from any session, not skipped for certain content types or methods?
>    - Token validated correctly → **NOT VULNERABLE** (unless the method is GET, see below).
> 3. **If no valid token, is there another effective barrier?**
>    - **Origin / Referer check** that rejects missing or mismatched values → effective. A check using `contains`/`startsWith`/`endsWith` on the hostname, or one that allows a missing Origin, is bypassable → LIKELY VULNERABLE.
>    - **Custom header required** (e.g., `X-Requested-With`, `X-CSRF-Token` checked for presence) **and** CORS does not allow arbitrary origins with credentials → effective for non-simple requests. If CORS reflects any origin or uses `*` patterns with credentials, the barrier fails.
>    - **`SameSite=Strict`** on the auth cookie → effective for cross-site requests (same-site subdomain attacks remain a caveat; note them).
>    - **`SameSite=Lax` explicitly set** → blocks cross-site POST/PUT/PATCH/DELETE subresource and form requests, but **does not protect state-changing GET handlers** (top-level navigation sends Lax cookies). POST routes with explicit Lax → NOT VULNERABLE or defense-in-depth only; GET routes → VULNERABLE.
>    - **`SameSite` unset, relying on browser default Lax** → not reliable (only some browsers, with a grace window for new cookies). Classify as **LIKELY VULNERABLE**.
>    - **`SameSite=None`** → provides no protection.
>    - **JSON `Content-Type` required** → `application/json` cannot be sent by a plain HTML form, but if the server parses the body as JSON regardless of `Content-Type` (e.g., `express.json({ type: '*/*' })`, `request.get_json(force=True)`, `ObjectMapper` on raw body, Go `json.NewDecoder(r.Body)` with no content-type check), a `text/plain` form with a JSON-shaped body bypasses it → LIKELY VULNERABLE. Strict content-type enforcement plus no permissive CORS → NOT VULNERABLE.
> 4. **State-changing GET**: if the handler changes state on GET (or accepts any method), it is exploitable with `<img src>` or a link regardless of `SameSite=Lax`; CSRF tokens are rarely present on GET. Classify as **VULNERABLE** when the action is meaningful and cookie-authenticated.
> 5. **Is the action sensitive?** Record the impact: account-takeover actions (change email, change/reset password, add an OAuth/SSO link or API key, disable 2FA, add an admin or recovery contact), money movement or purchases, deletion of data, role changes, vs. other state changes (preferences, likes, logout).
>
> **Vulnerable vs. secure examples for this project's tech stack**:
>
> [TECH-STACK EXAMPLES]
>
> **Classification**:
> - **Vulnerable**: Cookie-authenticated state-changing route with no token and no effective barrier (exempted, middleware absent or disabled, or state-changing GET).
> - **Likely Vulnerable**: Protection is probably bypassable or unreliable — reliance on browser-default SameSite, weak Origin check, lenient JSON parsing reachable by `text/plain`, token only checked when present, or an unauthenticated login/signup form without a token.
> - **Not Vulnerable**: Token validated correctly, OR Bearer/API-key-header-only authentication with no cookie fallback, OR an effective Origin/custom-header/SameSite=Strict barrier is in place and the route is not a GET.
> - **Needs Manual Review**: Cannot determine with confidence (opaque middleware, decorators applied dynamically, proxy or gateway that may add checks, configuration set per environment).
>
> **Output format** — write to `sast/csrf-batch-[N].md`:
>
> ```markdown
> # CSRF Batch [N] Results
>
> ## Findings
>
> ### [VULNERABLE] Descriptive name
> - **File**: `path/to/file.ext` (lines X-Y)
> - **Endpoint / function**: [HTTP method, route, handler]
> - **Issue**: [e.g., "Cookie-authenticated POST /account/email is @csrf_exempt and changes the account email"]
> - **Taint trace**: [Authentication path and protection path — e.g., "session cookie → login_required → no CsrfViewMiddleware effect (csrf_exempt) → user.email updated"]
> - **Impact**: [What an attacker can make the victim do — e.g., "change victim's email, then reset the password: account takeover"]
> - **Severity hint**: [Account takeover / payment or money movement / destructive action / other state change]
> - **Mitigation present**: [None / SameSite=Lax (does not cover GET) / etc.]
> - **Remediation**: [Enable CSRF middleware and include tokens; use POST for state changes; set SameSite=Lax or Strict; verify Origin]
> - **Dynamic Test**:
>   ```
>   [PoC hosted on an attacker origin, with the victim logged in to the target.
>    For POST — auto-submitting form:
>      <html><body>
>      <form action="https://app.example.com/account/email" method="POST">
>        <input type="hidden" name="email" value="attacker@evil.test">
>      </form>
>      <script>document.forms[0].submit()</script>
>      </body></html>
>    For GET — <img src="https://app.example.com/transfer?to=attacker&amount=100">
>    For lenient JSON — form with enctype="text/plain" and name='{"email":"attacker@evil.test","pad":"' value='"}'
>    What to look for: the action is performed (email changed, record deleted) without any token being sent.]
>   ```
>
> ### [LIKELY VULNERABLE] Descriptive name
> - **File**: `path/to/file.ext` (lines X-Y)
> - **Endpoint / function**: [HTTP method, route, handler]
> - **Issue**: [e.g., "Auth cookie has no SameSite attribute and no token is validated; relies on browser-default Lax"]
> - **Taint trace**: [Best-effort trace with the uncertain step identified]
> - **Concern**: [Why it's still a risk — e.g., "Origin check uses endswith('example.com') and is bypassable via evilexample.com"]
> - **Severity hint**: [Account takeover / payment / destructive / other]
> - **Remediation**: [Token validation, strict Origin check, explicit SameSite]
> - **Dynamic Test**:
>   ```
>   [PoC form or request to attempt from a cross-site origin, including the bypass variant, e.g., Origin: https://evilexample.com or text/plain JSON body]
>   ```
>
> ### [NOT VULNERABLE] Descriptive name
> - **File**: `path/to/file.ext` (lines X-Y)
> - **Endpoint / function**: [HTTP method, route, handler]
> - **Reason**: [e.g., "Flask-WTF CSRFProtect applies globally and route is not exempt" or "Authenticated only by Authorization: Bearer header; no cookie fallback"]
>
> ### [NEEDS MANUAL REVIEW] Descriptive name
> - **File**: `path/to/file.ext` (lines X-Y)
> - **Endpoint / function**: [HTTP method, route, handler]
> - **Uncertainty**: [Why protection could not be determined]
> - **Suggestion**: [What to check manually — e.g., "Confirm whether the API gateway enforces an Origin check" or "Trace where `skip_csrf` is set at runtime"]
> ```

### Phase 3: Merge — Consolidate Batch Results

After **all** Phase 2 batch subagents complete, read every `sast/csrf-batch-*.md` file and merge them into a single `sast/csrf-results.md`. You (the orchestrator) do this directly — no subagent needed.

**Merge procedure**:

1. Read all `sast/csrf-batch-1.md`, `sast/csrf-batch-2.md`, ... files.
2. Collect all findings from each batch file and combine them into one list, preserving the original classification and all detail fields.
3. Count totals across all batches for the executive summary (total routes analyzed equals the number from recon / sum of assigned routes).
4. Write the merged report to `sast/csrf-results.md` using this format:

```markdown
# CSRF Analysis Results: [Project Name]

## Executive Summary
- State-changing routes analyzed: [total across all batches]
- Vulnerable: [N]
- Likely Vulnerable: [N]
- Not Vulnerable: [N]
- Needs Manual Review: [N]

## App-Wide CSRF Setup
[Copy the "App-Wide CSRF Setup" section from sast/csrf-recon.md verbatim, so the report reader sees the global context.]

## Findings

[All findings from all batches, grouped by classification:
 VULNERABLE first, then LIKELY VULNERABLE, then NEEDS MANUAL REVIEW, then NOT VULNERABLE.
 Preserve every field from the batch results exactly as written.]
```

5. After writing `sast/csrf-results.md`, **delete all intermediate batch files** (`sast/csrf-batch-*.md`).

---

## Important Reminders

- Read `sast/architecture.md` and pass its content to all subagents as context.
- Phase 2 must run AFTER Phase 1 completes — it depends on the recon output.
- Phase 3 must run AFTER all Phase 2 batches complete — it depends on all batch outputs.
- Batch size is **3 routes per subagent**. If there are 1-3 routes total, use a single subagent. If there are 10, use 4 subagents (3+3+3+1).
- Launch all batch subagents **in parallel** — do not run them sequentially.
- Each batch subagent receives only its assigned routes' text plus the app-wide CSRF setup, not the entire recon file.
- **Phase 1 is purely structural**: record the app-wide setup and list every state-changing route, including ones that look protected. Do not decide exploitability in Phase 1 — that is Phase 2's job.
- **Phase 2 decides per route**: the question is always "can a request from another origin, carrying the victim's ambient credentials, perform this action?"
- **Authentication type decides relevance**: cookie-based auth (including JWT in a cookie) needs CSRF protection; pure Bearer/API-key header auth does not. Always check for a cookie fallback before dismissing a route.
- **SameSite is defense in depth, not a token**: explicit `Lax` or `Strict` helps for non-GET routes; it never protects state-changing GET handlers; browser-default Lax is unreliable and should be classified Likely Vulnerable.
- **State-changing GETs are always suspect**: `/logout`, `/delete?id=`, `/transfer?to=` can be triggered with an image tag.
- **A global disable is a finding for every cookie-authenticated route** it covers, but report the app-wide cause once in the setup section and name it in each route's finding.
- **JSON-only is not a guarantee**: check whether the server enforces `Content-Type` strictly; lenient parsing allows `text/plain` form submissions.
- **Login CSRF is low impact**: mention it, classify it Likely Vulnerable at most, and give it a low severity hint.
- Include a severity hint in every finding: account-takeover actions (email/password change, 2FA disable, payments) rank above other state changes.
- When in doubt, classify as "Needs Manual Review" rather than "Not Vulnerable". False negatives are worse than false positives in security assessment.
- Clean up intermediate files: delete `sast/csrf-recon.md` and all `sast/csrf-batch-*.md` files after the final `sast/csrf-results.md` is written.
