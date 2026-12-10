---
name: sast-cryptoconfig
description: >-
  Detect weak cryptography and insecure configuration in a codebase using a
  three-phase approach: recon (find candidate sites in code and config files),
  batched verify (check the usage context of each site in parallel subagents, 3
  sites each), and merge (consolidate batch results). Covers weak password
  hashing, insecure randomness for security values, weak or misused encryption,
  disabled TLS verification, permissive CORS, and debug mode and insecure
  session cookies. Requires sast/architecture.md (run sast-analysis first).
  Outputs findings to sast/cryptoconfig-results.md. Use when asked to find weak
  crypto, insecure randomness, disabled TLS verification, CORS misconfiguration,
  debug mode left on, or insecure cookie settings.
---

# Weak Cryptography and Insecure Configuration Detection

You are performing a focused security assessment to find weak cryptography and insecure configuration in a codebase. This skill uses a three-phase approach with subagents: **recon** (find every candidate site in source code and configuration files, tagged by category), **batched verify** (judge the usage context of each site in parallel batches of 3), and **merge** (consolidate batch reports into one file).

Unlike injection-style checks, these findings are not about tainted user input. The question for each site is: *is this weak primitive or setting actually used for something security-relevant, in code that is actually deployed?* A hash is only a finding if it protects a password. A random number is only a finding if it is a secret. A debug flag is only a finding if it is reachable in production.

**Prerequisites**: `sast/architecture.md` must exist. Run the analysis skill first if it doesn't.

---

## What this check covers

This check has six categories. Every finding is tagged with one of them.

### Category 1: Weak password hashing

Passwords stored or verified with a primitive that is fast to brute-force, unsalted, or reversible.

**What it IS**:
- MD5, SHA-1, SHA-256 or SHA-512 used directly on a password, with no salt or with a single iteration: `hashlib.md5(password)`, `crypto.createHash('sha256').update(password)`, `md5($password)`, `MessageDigest.getInstance("SHA-1")`
- Plaintext password storage: password written to a DB column or file as-is, compared with `==`
- Reversible encryption of passwords (AES/DES/Base64 of the password instead of a one-way hash)
- bcrypt with a cost factor below 10 (`bcrypt.hash(pw, 4)`, `BCrypt.gensalt(5)`, `gensalt(rounds=6)`)
- PBKDF2 with fewer than 100,000 iterations for SHA-256 (or an equivalently low count for other digests), `scrypt` with trivially small `N`, `argon2` with trivially small memory or time cost
- Django `PASSWORD_HASHERS` configured with `MD5PasswordHasher`, `SHA1PasswordHasher`, `UnsaltedMD5PasswordHasher` or `CryptPasswordHasher`

**Patterns that prevent it** (NOT a finding):
- bcrypt (cost 10 or higher), scrypt, argon2id, or PBKDF2 with a high iteration count
- Framework defaults: Django `make_password`/`check_password`, werkzeug `generate_password_hash`, Rails `has_secure_password` / Devise, Laravel `Hash::make`, Spring Security `BCryptPasswordEncoder` / `DelegatingPasswordEncoder`, ASP.NET Core Identity `PasswordHasher`
- **MD5/SHA-1/SHA-256 for non-security purposes**: cache keys, ETags, file checksums, deduplication, content fingerprints, Gravatar hashes, HMAC-SHA256 signatures. These are NOT findings.
- Hashing of high-entropy machine-generated tokens (API keys, reset tokens) with SHA-256 before storage is acceptable, because the input has no guessable structure. Do not flag it under this category.

### Category 2: Insecure randomness for security values

A non-cryptographic PRNG, or a predictable seed, used to generate a value an attacker must not be able to guess.

**What it IS** (when the value is a session ID, password-reset token, API key, OTP, email-verification code, CSRF token, invite code, nonce, or password salt):
- JavaScript `Math.random()`
- Python `random.random()`, `random.randint()`, `random.choice()`, `random.getrandbits()`; `random.seed(time.time())`
- PHP `rand()`, `mt_rand()`, `uniqid()`, `lcg_value()`, `shuffle()`/`str_shuffle()`
- Java `java.util.Random`, `Math.random()`, `ThreadLocalRandom` for secrets
- Go `math/rand` (including `rand.Seed(time.Now().UnixNano())`)
- C# `System.Random`
- Ruby `rand`, `Random.rand`, `Kernel#srand`, `Array#shuffle` / `sample` for secrets
- UUID version 1 (time and MAC based) or `uuid.uuid1()` used as an unguessable token; tokens derived from a timestamp, user ID or counter

**Patterns that prevent it** (NOT a finding):
- Python `secrets.token_urlsafe()`, `secrets.token_hex()`, `os.urandom()`, `random.SystemRandom()`
- Node.js `crypto.randomBytes()`, `crypto.randomUUID()`, `crypto.randomInt()`, `crypto.getRandomValues()`
- PHP `random_bytes()`, `random_int()`, `openssl_random_pseudo_bytes()`
- Java `SecureRandom`
- Go `crypto/rand`
- C# `RandomNumberGenerator`
- Ruby `SecureRandom.hex`, `SecureRandom.uuid`
- UUID v4 from a CSPRNG-backed library (`uuid.uuid4()`, `uuid` npm package v4, `UUID.randomUUID()`)
- Non-security uses of weak randomness (shuffling a playlist, jitter for retry backoff, picking a UI color, sampling test data) are NOT findings.

### Category 3: Weak or misused encryption

Encryption that is broken by design or used in a way that defeats its guarantees.

**What it IS**:
- ECB mode: `AES/ECB/PKCS5Padding`, `AES.new(key, AES.MODE_ECB)`, `createCipheriv('aes-128-ecb', ...)`, `MCRYPT_MODE_ECB`, `aes-256-ecb` in `openssl_encrypt`
- Static, zero or hardcoded IV / nonce: `iv = b"\x00" * 16`, `new IvParameterSpec(new byte[16])`, a literal IV string, or an IV derived from the key. Reusing a nonce with GCM or CTR is catastrophic.
- Obsolete ciphers: DES, 3DES (TripleDES), RC4/ARC4, RC2, Blowfish with small keys
- Unauthenticated encryption where integrity matters: AES-CBC or AES-CTR with no MAC for cookies, tokens, or stored records an attacker can tamper with (padding oracle / bit flipping)
- Homemade crypto: custom XOR "encryption", hand-rolled Caesar or substitution ciphers, Base64 or hex presented as encryption, custom hash chains used to protect secrets
- RSA with PKCS#1 v1.5 padding for new encryption, or key sizes below 2048 bits; ECB or CBC with a predictable key derived from a weak password (single MD5 as KDF)

**Reference, do not duplicate**: a *hardcoded key, secret or password* itself belongs to the `hardcodedsecrets` check. Report here only the misuse of the primitive (mode, IV, cipher). If a site has both a hardcoded key and ECB, report the ECB issue here and note "see also hardcodedsecrets" in the finding.

**Patterns that prevent it** (NOT a finding):
- AES-GCM or ChaCha20-Poly1305 with a fresh random nonce per message (`AESGCM`, `Cipher.getInstance("AES/GCM/NoPadding")`, `createCipheriv('aes-256-gcm', ...)`)
- libsodium `secretbox` / `crypto_aead`, Fernet, Tink, NaCl
- AES-CBC with a fresh random IV **and** an HMAC verified before decryption (encrypt-then-MAC)
- Using a legacy cipher only to read old data in a documented migration path that re-encrypts on login

### Category 4: TLS verification disabled

Outbound HTTPS or other TLS connections where certificate or hostname validation is turned off, enabling man-in-the-middle attacks.

**What it IS**:
- Python: `requests.get(url, verify=False)`, `ssl._create_unverified_context()`, `ssl.CERT_NONE`, `context.check_hostname = False`, `httpx.Client(verify=False)`, `aiohttp ... ssl=False`
- Node.js: `rejectUnauthorized: false`, `process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0'`, `new https.Agent({ rejectUnauthorized: false })`, `strictSSL: false`
- Go: `tls.Config{InsecureSkipVerify: true}`
- Java: a trust-all `X509TrustManager` (empty `checkServerTrusted`), `HostnameVerifier` that returns `true`, `NoopHostnameVerifier.INSTANCE`, `TrustAllStrategy`, `SSLContext` initialised with a trust-all manager
- C#/.NET: `ServerCertificateCustomValidationCallback = (m, c, ch, e) => true`, `HttpClientHandler.DangerousAcceptAnyServerCertificateValidator`, `ServicePointManager.ServerCertificateValidationCallback += ... => true`
- PHP: `CURLOPT_SSL_VERIFYPEER => false`, `CURLOPT_SSL_VERIFYHOST => 0` or `false`, stream context `'verify_peer' => false`
- Ruby: `OpenSSL::SSL::VERIFY_NONE`, `verify_mode = OpenSSL::SSL::VERIFY_NONE`, Faraday `ssl: { verify: false }`
- Environment or config that sets these globally: `NODE_TLS_REJECT_UNAUTHORIZED=0` in a Dockerfile, `.env`, compose file or deployment manifest; `PYTHONHTTPSVERIFY=0`; `GIT_SSL_NO_VERIFY`; `CURL_CA_BUNDLE=""`

**Patterns that prevent it** (NOT a finding):
- Default verification left enabled
- Verification disabled only in test code, test fixtures, local-development configuration, or behind an explicit `if (dev)` guard that cannot be enabled in production
- Certificate pinning or a custom CA bundle (`verify="/path/to/ca.pem"`, `ca: fs.readFileSync(...)`) - this is stricter, not weaker

### Category 5: Permissive CORS

Cross-origin policy that lets an attacker-controlled site read authenticated responses.

**What it IS**:
- Reflecting the request `Origin` header into `Access-Control-Allow-Origin` **and** sending `Access-Control-Allow-Credentials: true`
- Framework settings that amount to the same: Express `cors({ origin: true, credentials: true })`, Django `CORS_ALLOW_ALL_ORIGINS = True` with `CORS_ALLOW_CREDENTIALS = True`, Flask-CORS `supports_credentials=True` with `origins="*"` or reflected, Spring `allowedOriginPatterns("*")` with `allowCredentials(true)`, ASP.NET `AllowAnyOrigin` combined with a reflecting `SetIsOriginAllowed(_ => true)` and `AllowCredentials()`
- Origin validation that is bypassable: `origin.endsWith("example.com")` (matches `evil-example.com`), `origin.includes("example.com")`, `origin.startsWith("https://example.com")` (matches `https://example.com.evil.com`), an unanchored regex such as `/example\.com/` or an unescaped dot
- Allowing the `null` origin with credentials (`Access-Control-Allow-Origin: null`), which sandboxed iframes and `data:` URLs can send
- Trusting all subdomains when any subdomain hosts user content or is takeover-prone, together with credentials

**Patterns that prevent it** (NOT a finding):
- An exact-match allowlist of trusted origins (a `Set` or array compared with `===`) before the origin is reflected
- `Access-Control-Allow-Origin: *` **without** credentials on a genuinely public, unauthenticated API (public data, CDN assets, open metrics). Browsers refuse `*` with credentials, so this is not exploitable for authenticated data.
- No CORS headers at all (same-origin policy applies)

### Category 6: Debug mode and insecure session cookies

Development features left on in production, and session or auth cookies missing protective flags.

**What it IS**:
- Debug mode: Django `DEBUG = True` (or `DEBUG = os.environ.get("DEBUG", True)` / `bool(os.getenv("DEBUG", "True"))`, which defaults to on), Flask `app.run(debug=True)` or `FLASK_DEBUG=1` (the Werkzeug interactive debugger allows **remote code execution**), `FLASK_ENV=development`, Rails `config.consider_all_requests_local = true` in `production.rb`, Laravel `APP_DEBUG=true` in a committed `.env` or `.env.production`, Express exposing stack traces (default error handler with `NODE_ENV` not set to `production`, or `app.use(errorhandler())` in production), Spring Boot `server.error.include-stacktrace=always`, `spring.devtools` shipped in production, ASP.NET `app.UseDeveloperExceptionPage()` outside a development guard, Go `gin.SetMode(gin.DebugMode)` with `pprof` exposed, `ALLOWED_HOSTS = ['*']` together with debug on
- Exposed management endpoints: Spring Boot Actuator with `management.endpoints.web.exposure.include=*` (`/env`, `/heapdump`, `/trace`, `/jolokia`) and no authentication
- Cookie flags: session or auth cookie set without `Secure`, without `HttpOnly`, or without `SameSite`. Examples: Django `SESSION_COOKIE_SECURE = False`, `SESSION_COOKIE_HTTPONLY = False`, `SESSION_COOKIE_SAMESITE = None`, `CSRF_COOKIE_SECURE = False`; express-session `cookie: { secure: false }` or `httpOnly: false`; Rails `secure: false` in `session_store`; PHP `session.cookie_secure=0` / `setcookie()` with no flags; Spring `server.servlet.session.cookie.secure=false` or `http-only=false`; ASP.NET `CookieSecurePolicy.None`, `HttpOnly = false`, `SameSite = SameSiteMode.None` without `Secure`; Go `http.Cookie{}` for a session with `Secure: false` / `HttpOnly: false`

**Patterns that prevent it** (NOT a finding):
- Debug controlled by an environment variable that defaults to **off** and is set off in the production config
- Debug flags confined to a dev-only settings file (`settings/dev.py`, `config/environments/development.rb`, `.env.development`, `.env.example`), a test fixture, or an `if __name__ == "__main__":` local runner while production uses gunicorn/uwsgi/WSGI and a separate settings module
- `Secure` set conditionally on `NODE_ENV === 'production'` or on HTTPS detection
- Non-sensitive cookies (theme preference, language, analytics opt-in) without these flags; only session, auth and CSRF cookies matter
- `SameSite=Lax` or `Strict` on session cookies

> **Note on CSRF**: missing CSRF *tokens* belong to the `csrf` check. A session cookie with no `SameSite` attribute is reported **here** as a cookie-flag issue (Category 6). The `csrf` check references this finding rather than repeating it.

---

## What this check is NOT

Do not flag these here. Each belongs to another check:

- **JWT algorithm confusion, `alg: none`, weak or hardcoded JWT signing secrets, missing claim validation**: `jwt`
- **Hardcoded keys, passwords, API tokens, connection strings** (including a hardcoded AES key): `hardcodedsecrets`. Only the *misuse* of a primitive (mode, IV, cipher, hashing scheme) is reported here.
- **Missing CSRF tokens or state-changing GETs**: `csrf`. (Missing `SameSite` on the session cookie IS reported here.)
- **Open redirects** via user-supplied URLs: `openredirect`
- **Mass assignment / over-posting**: `massassignment`
- **NoSQL operator injection**: `nosqli`
- **SQL injection, XSS, SSRF, RCE, XXE, SSTI, path traversal, file upload**: `sqli`, `xss`, `ssrf`, `rce`, `xxe`, `ssti`, `pathtraversal`, `fileupload`
- **IDOR, missing authentication, business logic, GraphQL-specific issues**: `idor`, `missingauth`, `businesslogic`, `graphql`
- **MD5/SHA-1 for non-security uses** (ETags, cache keys, file checksums): not a vulnerability at all
- **Weak randomness for non-security purposes** (shuffling, jitter, sample data): not a vulnerability

---

## Vulnerable vs. Secure Examples

### Category 1: Weak password hashing

#### Python

```python
# VULNERABLE: unsalted MD5 of the password
def register(username, password):
    pw_hash = hashlib.md5(password.encode()).hexdigest()
    db.execute("INSERT INTO users (name, pw) VALUES (?, ?)", (username, pw_hash))

# VULNERABLE: bcrypt cost 4 is trivially brute-forceable
hashed = bcrypt.hashpw(password.encode(), bcrypt.gensalt(rounds=4))

# SECURE: framework default hasher (PBKDF2 / argon2 with sane parameters)
user.password = make_password(password)

# SECURE: MD5 for a non-security purpose (cache key) - NOT a finding
cache_key = hashlib.md5(url.encode()).hexdigest()
```

#### Node.js

```javascript
// VULNERABLE: single-round unsalted SHA-256 of the password
const hash = crypto.createHash('sha256').update(req.body.password).digest('hex');
await db.users.insert({ email, password: hash });

// VULNERABLE: PBKDF2 with 1000 iterations
crypto.pbkdf2Sync(password, salt, 1000, 64, 'sha256');

// SECURE: bcrypt with cost 12
const hash = await bcrypt.hash(req.body.password, 12);
```

#### PHP

```php
// VULNERABLE: md5 / sha1 of the password
$hash = md5($_POST['password']);

// VULNERABLE: plaintext comparison
if ($row['password'] == $_POST['password']) { login($row); }

// SECURE
$hash = password_hash($_POST['password'], PASSWORD_DEFAULT);
if (password_verify($_POST['password'], $row['password'])) { login($row); }
```

#### Java

```java
// VULNERABLE: SHA-1 of the password, no salt
MessageDigest md = MessageDigest.getInstance("SHA-1");
byte[] digest = md.digest(password.getBytes(StandardCharsets.UTF_8));

// SECURE: Spring Security encoder
PasswordEncoder encoder = new BCryptPasswordEncoder(12);
String hash = encoder.encode(rawPassword);
```

### Category 2: Insecure randomness

#### Node.js

```javascript
// VULNERABLE: password-reset token from Math.random()
const token = Math.random().toString(36).slice(2);
await db.resetTokens.insert({ userId, token });

// SECURE
const token = crypto.randomBytes(32).toString('hex');
```

#### Python

```python
# VULNERABLE: session ID from the random module, seeded with the time
random.seed(time.time())
session_id = ''.join(random.choice(string.ascii_letters) for _ in range(16))

# VULNERABLE: uuid1 is time-based and predictable
api_key = str(uuid.uuid1())

# SECURE
session_id = secrets.token_urlsafe(32)
```

#### PHP

```php
// VULNERABLE: OTP from mt_rand
$otp = mt_rand(100000, 999999);

// SECURE
$otp = random_int(100000, 999999);
```

#### Go

```go
// VULNERABLE: math/rand for an auth token (predictable seed)
rand.Seed(time.Now().UnixNano())
token := fmt.Sprintf("%x", rand.Int63())

// SECURE: crypto/rand
b := make([]byte, 32)
if _, err := cryptorand.Read(b); err != nil { return err }
token := hex.EncodeToString(b)
```

#### Java and C#

```java
// VULNERABLE: java.util.Random for a reset token
String token = Long.toHexString(new Random().nextLong());

// SECURE
SecureRandom sr = new SecureRandom();
byte[] buf = new byte[32];
sr.nextBytes(buf);
```

```csharp
// VULNERABLE: System.Random for a verification code
var code = new Random().Next(100000, 999999).ToString();

// SECURE
var code = RandomNumberGenerator.GetInt32(100000, 1000000).ToString();
```

#### Ruby

```ruby
# VULNERABLE: rand for an invite token
token = rand(36**16).to_s(36)

# SECURE
token = SecureRandom.urlsafe_base64(32)
```

### Category 3: Weak or misused encryption

#### Java

```java
// VULNERABLE: ECB mode, static zero IV elsewhere in the class
Cipher c = Cipher.getInstance("AES/ECB/PKCS5Padding");
c.init(Cipher.ENCRYPT_MODE, key);

// VULNERABLE: constant IV with CBC
IvParameterSpec iv = new IvParameterSpec(new byte[16]);

// SECURE: GCM with a fresh random 12-byte nonce per message
byte[] nonce = new byte[12];
new SecureRandom().nextBytes(nonce);
Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
c.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(128, nonce));
```

#### Python

```python
# VULNERABLE: ECB mode
cipher = AES.new(key, AES.MODE_ECB)

# VULNERABLE: DES and a fixed IV
cipher = DES.new(key, DES.MODE_CBC, iv=b"12345678")

# SECURE: AES-GCM through the cryptography package
aesgcm = AESGCM(key)
nonce = os.urandom(12)
ct = aesgcm.encrypt(nonce, plaintext, None)
```

#### Node.js

```javascript
// VULNERABLE: ECB, and RC4
crypto.createCipheriv('aes-128-ecb', key, null);
crypto.createCipheriv('rc4', key, null);

// SECURE
const iv = crypto.randomBytes(12);
const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
```

#### PHP, Ruby, Go, C#

```php
// VULNERABLE: ECB via openssl_encrypt, and a static IV
openssl_encrypt($data, 'aes-256-ecb', $key);
openssl_encrypt($data, 'aes-256-cbc', $key, 0, '1234567890123456');
```

```ruby
# VULNERABLE: DES, and a key-derived IV
cipher = OpenSSL::Cipher.new('DES-CBC'); cipher.key = key; cipher.iv = key[0, 8]
```

```go
// VULNERABLE: zero nonce with GCM (nonce reuse breaks confidentiality and authenticity)
nonce := make([]byte, 12)
ciphertext := gcm.Seal(nil, nonce, plaintext, nil)
```

```csharp
// VULNERABLE: TripleDES / DES, or AesManaged in ECB mode
using var aes = Aes.Create(); aes.Mode = CipherMode.ECB;
using var des = TripleDES.Create();
```

### Category 4: TLS verification disabled

#### Python

```python
# VULNERABLE
requests.get("https://partner.example.com/api", verify=False)
ctx = ssl._create_unverified_context()

# SECURE
requests.get("https://partner.example.com/api")                        # default verify
requests.get("https://partner.example.com/api", verify="/etc/ca.pem")  # custom CA
```

#### Node.js

```javascript
// VULNERABLE
const agent = new https.Agent({ rejectUnauthorized: false });
process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';
```

#### Go

```go
// VULNERABLE
client := &http.Client{Transport: &http.Transport{
    TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
}}
```

#### Java

```java
// VULNERABLE: trust-all TrustManager and hostname verifier
TrustManager[] trustAll = new TrustManager[]{ new X509TrustManager() {
    public void checkClientTrusted(X509Certificate[] c, String a) {}
    public void checkServerTrusted(X509Certificate[] c, String a) {}
    public X509Certificate[] getAcceptedIssuers() { return new X509Certificate[0]; }
}};
HttpsURLConnection.setDefaultHostnameVerifier((hostname, session) -> true);
```

#### C#

```csharp
// VULNERABLE
var handler = new HttpClientHandler {
    ServerCertificateCustomValidationCallback = (msg, cert, chain, errors) => true
};
```

#### PHP and Ruby

```php
// VULNERABLE
curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, false);
curl_setopt($ch, CURLOPT_SSL_VERIFYHOST, 0);
```

```ruby
# VULNERABLE
http.verify_mode = OpenSSL::SSL::VERIFY_NONE
```

### Category 5: Permissive CORS

#### Node.js

```javascript
// VULNERABLE: reflects any Origin and allows credentials
app.use(cors({ origin: true, credentials: true }));

// VULNERABLE: bypassable suffix check (matches https://evil-example.com)
origin: (o, cb) => cb(null, o && o.endsWith('example.com'))

// SECURE: exact-match allowlist
const ALLOWED = new Set(['https://app.example.com']);
app.use(cors({ origin: (o, cb) => cb(null, ALLOWED.has(o)), credentials: true }));
```

#### Python

```python
# VULNERABLE: manual reflection with credentials
@app.after_request
def add_cors(resp):
    resp.headers['Access-Control-Allow-Origin'] = request.headers.get('Origin')
    resp.headers['Access-Control-Allow-Credentials'] = 'true'
    return resp

# VULNERABLE: Django settings
CORS_ALLOW_ALL_ORIGINS = True
CORS_ALLOW_CREDENTIALS = True

# NOT a finding: public read-only API, wildcard, no credentials
resp.headers['Access-Control-Allow-Origin'] = '*'
```

#### Java and Ruby

```java
// VULNERABLE: Spring wildcard pattern plus credentials
registry.addMapping("/**").allowedOriginPatterns("*").allowCredentials(true);
```

```ruby
# VULNERABLE: rack-cors with a wildcard and credentials
allow do
  origins '*'
  resource '*', headers: :any, methods: :any, credentials: true
end
```

#### PHP, Go and C#

```php
// VULNERABLE: reflected origin with credentials
header("Access-Control-Allow-Origin: " . $_SERVER['HTTP_ORIGIN']);
header("Access-Control-Allow-Credentials: true");
```

```go
// VULNERABLE: reflected origin with credentials
w.Header().Set("Access-Control-Allow-Origin", r.Header.Get("Origin"))
w.Header().Set("Access-Control-Allow-Credentials", "true")
```

```csharp
// VULNERABLE: any origin accepted and credentials allowed
builder.WithOrigins().SetIsOriginAllowed(_ => true).AllowCredentials();
```

### Category 6: Debug mode and insecure session cookies

#### Python

```python
# VULNERABLE: Django production settings
DEBUG = True
SESSION_COOKIE_SECURE = False
SESSION_COOKIE_HTTPONLY = False

# VULNERABLE: defaults to on when the env var is unset
DEBUG = os.environ.get("DEBUG", "True") == "True"

# VULNERABLE: Flask debugger (interactive console = RCE), bound to all interfaces
app.run(host="0.0.0.0", debug=True)

# SECURE: defaults to off, flags on
DEBUG = os.environ.get("DEBUG", "False") == "True"
SESSION_COOKIE_SECURE = True
SESSION_COOKIE_SAMESITE = "Lax"
```

#### Node.js

```javascript
// VULNERABLE
app.use(session({ secret: process.env.SESSION_SECRET,
  cookie: { secure: false, httpOnly: false } }));

// SECURE
app.use(session({ secret: process.env.SESSION_SECRET,
  cookie: { secure: true, httpOnly: true, sameSite: 'lax' } }));
```

#### Ruby

```ruby
# VULNERABLE: config/environments/production.rb
config.consider_all_requests_local = true
# config/initializers/session_store.rb
Rails.application.config.session_store :cookie_store, key: '_app', secure: false, httponly: false
```

#### PHP

```php
// VULNERABLE: committed .env used in production
APP_DEBUG=true
// VULNERABLE: php.ini or ini_set
ini_set('session.cookie_secure', 0);
ini_set('session.cookie_httponly', 0);
```

#### Java

```properties
# VULNERABLE: application.properties
server.error.include-stacktrace=always
management.endpoints.web.exposure.include=*
server.servlet.session.cookie.secure=false
server.servlet.session.cookie.http-only=false
```

#### Go

```go
// VULNERABLE: session cookie with no protective flags
http.SetCookie(w, &http.Cookie{Name: "session", Value: sid, Secure: false, HttpOnly: false})

// SECURE
http.SetCookie(w, &http.Cookie{Name: "session", Value: sid, Secure: true,
    HttpOnly: true, SameSite: http.SameSiteLaxMode})
```

#### C#

```csharp
// VULNERABLE: developer exception page unconditional, cookie flags off
app.UseDeveloperExceptionPage();
options.Cookie.SecurePolicy = CookieSecurePolicy.None;
options.Cookie.HttpOnly = false;

// SECURE
if (app.Environment.IsDevelopment()) { app.UseDeveloperExceptionPage(); }
options.Cookie.SecurePolicy = CookieSecurePolicy.Always;
options.Cookie.HttpOnly = true;
options.Cookie.SameSite = SameSiteMode.Lax;
```

---

## Execution

This skill runs in three phases using subagents. Pass the contents of `sast/architecture.md` to all subagents as context.

### Phase 1: Find All Candidate Sites

Launch a subagent with the following instructions:

> **Goal**: Find every location in the codebase where weak cryptography or an insecure configuration setting may be present, across all six categories, in both source code and configuration files. Write results to `sast/cryptoconfig-recon.md`.
>
> **Context**: You will be given the project's architecture summary. Use it to understand the tech stack, which frameworks and settings modules are in use, how the app is deployed, and where session, authentication and password code lives.
>
> **What to search for** — flag every site that matches, tagged with its category number. You are not yet judging whether the usage is security-relevant or deployed; that is Phase 2's job. Skip nothing merely because it looks like a test or dev file, but record which file it is in so Phase 2 can judge.
>
> 1. **Category 1 - Weak password hashing**:
>    - `md5`, `sha1`, `sha256`, `sha512`, `hashlib.*`, `createHash`, `MessageDigest.getInstance`, `Digest::MD5`, `Digest::SHA1`, `md5(`, `sha1(`, `hash('sha`, `SHA256.Create`, `MD5.Create` applied to anything named or derived from `password`, `passwd`, `pwd`, `pass`
>    - Registration, login, password-change and password-reset code paths; user model definitions with a `password` column; seed scripts
>    - Plaintext comparison of a stored password (`== $password`, `password == user.password`)
>    - bcrypt / PBKDF2 / scrypt / argon2 calls and their cost parameters: `gensalt(`, `bcrypt.hash(`, `BCryptPasswordEncoder(`, `pbkdf2`, `iterations`, `rounds`, `cost`
>    - Django `PASSWORD_HASHERS`, Devise `stretches`, Laravel `bcrypt.rounds` / `BCRYPT_ROUNDS`
>    - Also list generic hash calls whose purpose you cannot yet tell; Phase 2 will decide.
>
> 2. **Category 2 - Insecure randomness**:
>    - `Math.random`, `random.random/randint/choice/getrandbits/seed`, `rand(`, `mt_rand(`, `uniqid(`, `lcg_value`, `java.util.Random`, `new Random(`, `ThreadLocalRandom`, `math/rand`, `rand.Seed`, `System.Random`, `new Random(`, `uuid1`, `Time.now`/`Date.now()` used to build identifiers
>    - Especially where the surrounding code names `token`, `session`, `reset`, `otp`, `code`, `nonce`, `csrf`, `api_key`, `secret`, `salt`, `verification`, `invite`
>
> 3. **Category 3 - Weak or misused encryption**:
>    - `ECB`, `MODE_ECB`, `aes-128-ecb`, `aes-256-ecb`, `DES`, `DESede`, `TripleDES`, `3DES`, `RC4`, `ARC4`, `RC2`, `Blowfish`
>    - Static / zero IV or nonce: `iv =`, `IvParameterSpec`, `nonce =`, `bytes(16)`, `"\x00" * 16`, `new byte[16]`, `openssl_encrypt(` / `mcrypt_encrypt(` / `Cipher.getInstance(` / `createCipheriv(` / `AES.new(` / `OpenSSL::Cipher` / `Aes.Create(` with the IV argument
>    - AES-CBC / AES-CTR with no HMAC or signature in the same function
>    - Custom crypto: XOR loops over key bytes, hand-written cipher or "encrypt"/"decrypt" helpers that are not backed by a library, Base64 described as encryption
>    - RSA key sizes below 2048, `PKCS1Padding` for encryption
>
> 4. **Category 4 - TLS verification disabled**:
>    - `verify=False`, `verify = False`, `_create_unverified_context`, `CERT_NONE`, `check_hostname = False`, `ssl=False`
>    - `rejectUnauthorized`, `NODE_TLS_REJECT_UNAUTHORIZED`, `strictSSL`
>    - `InsecureSkipVerify`
>    - `TrustManager`, `X509TrustManager`, `HostnameVerifier`, `NoopHostnameVerifier`, `TrustAllStrategy`, `TrustSelfSignedStrategy`, `ALLOW_ALL_HOSTNAME_VERIFIER`
>    - `ServerCertificateCustomValidationCallback`, `ServerCertificateValidationCallback`, `DangerousAcceptAnyServerCertificateValidator`
>    - `CURLOPT_SSL_VERIFYPEER`, `CURLOPT_SSL_VERIFYHOST`, `verify_peer`, `VERIFY_NONE`, `verify_mode`, `ssl: { verify: false }`
>    - `PYTHONHTTPSVERIFY`, `GIT_SSL_NO_VERIFY`, `CURL_CA_BUNDLE`, `NODE_TLS_REJECT_UNAUTHORIZED` in Dockerfiles, `docker-compose*.yml`, `.env*`, CI files, Kubernetes manifests
>
> 5. **Category 5 - Permissive CORS**:
>    - `Access-Control-Allow-Origin`, `Access-Control-Allow-Credentials`, `Access-Control-Allow-Headers`
>    - `cors(`, `CORS_ALLOW_ALL_ORIGINS`, `CORS_ORIGIN_ALLOW_ALL`, `CORS_ALLOWED_ORIGIN_REGEXES`, `CORS_ALLOW_CREDENTIALS`, `flask_cors`, `CORS(app`, `supports_credentials`, `rack-cors`, `Rack::Cors`, `@CrossOrigin`, `allowedOrigins`, `allowedOriginPatterns`, `allowCredentials`, `AddCors`, `WithOrigins`, `AllowAnyOrigin`, `SetIsOriginAllowed`, `AllowCredentials`, `handlers.AllowedOrigins`, `rs/cors`
>    - Code that reads the request `Origin` header and compares or reflects it
>
> 6. **Category 6 - Debug mode and insecure session cookies**:
>    - Debug flags: `DEBUG = `, `DEBUG=`, `app.run(` with `debug`, `FLASK_DEBUG`, `FLASK_ENV`, `APP_DEBUG`, `NODE_ENV`, `consider_all_requests_local`, `config.log_level = :debug`, `errorhandler`, `UseDeveloperExceptionPage`, `include-stacktrace`, `devtools`, `gin.SetMode`, `pprof`, `ALLOWED_HOSTS`, Spring `management.endpoints.web.exposure.include`, `management.endpoint.*.enabled`
>    - Session and auth cookie settings: `SESSION_COOKIE_SECURE`, `SESSION_COOKIE_HTTPONLY`, `SESSION_COOKIE_SAMESITE`, `CSRF_COOKIE_SECURE`, `cookie: {`, `session({`, `cookie-session`, `res.cookie(`, `set_cookie(`, `setcookie(`, `session_set_cookie_params`, `session.cookie_secure`, `session.cookie_httponly`, `session.cookie_samesite`, `http.Cookie{`, `CookieSecurePolicy`, `HttpOnly`, `SameSite`, `cookie.secure`, `cookie.http-only`, `session_store`
>
> 7. **Configuration files to inspect explicitly** (do not rely on code search alone): `settings.py` and `settings/*.py`, `.env`, `.env.*`, `config/environments/*.rb`, `config/initializers/*.rb`, `config/application.rb`, `config/*.php`, `application.properties`, `application*.yml`, `appsettings*.json`, `web.config`, `Startup.cs` / `Program.cs`, `next.config.js`, `server.js` / `app.js` entry points, `Dockerfile*`, `docker-compose*.yml`, Kubernetes manifests, Helm values, CI/CD files that set environment variables. Note for each file whether it looks like a dev, test or production config.
>
> **What to skip**:
> - Hashes, random values and ciphers that are clearly used only for non-security purposes AND whose context you have already seen (cache key, ETag, retry jitter). When unsure, include the site and let Phase 2 decide.
> - Third-party code in `node_modules/`, `vendor/`, `venv/`, `.git/`, build output directories
> - Hardcoded keys, passwords and secrets themselves (owned by `hardcodedsecrets`). If a crypto call site has a hardcoded key, still record the call site for its mode/IV/cipher, and mention the key in the notes.
>
> **Output format** — write to `sast/cryptoconfig-recon.md`:
>
> ```markdown
> # Crypto and Config Recon: [Project Name]
>
> ## Summary
> Found [N] candidate sites. By category: 1 (password hashing): [n], 2 (randomness): [n], 3 (encryption): [n], 4 (TLS verification): [n], 5 (CORS): [n], 6 (debug/cookies): [n].
>
> ## Candidate Sites
>
> ### 1. [Descriptive name — e.g., "MD5 of password in register()"]
> - **Category**: [1 / 2 / 3 / 4 / 5 / 6] — [category name]
> - **File**: `path/to/file.ext` (lines X-Y)
> - **Function / config key**: [function name, route, or setting name]
> - **File type**: [source / dev config / test / production config / env file / Dockerfile / unknown]
> - **What was found**: [e.g., "hashlib.md5(password)", "DEBUG = True", "verify=False", "origin: true with credentials: true"]
> - **Code snippet**:
>   ```
>   [the relevant line(s) and a few lines of surrounding context]
>   ```
>
> [Repeat for each site]
> ```

### After Phase 1: Check for Candidates Before Proceeding

After Phase 1 completes, read `sast/cryptoconfig-recon.md`. If the recon found **zero candidate sites** (the summary reports "Found 0" or the "Candidate Sites" section is empty or absent), **skip Phase 2 and Phase 3 entirely**. Instead, write the following content to `sast/cryptoconfig-results.md` and stop:

```markdown
# Crypto and Config Analysis Results

No vulnerabilities found.
```

Only proceed to Phase 2 if Phase 1 found at least one candidate site.

### Phase 2: Verify — Judge Usage Context (Batched)

After Phase 1 completes, read `sast/cryptoconfig-recon.md` and split the candidate sites into **batches of up to 3 sites each**. Launch **one subagent per batch in parallel**. Each subagent judges only its assigned sites and writes results to its own batch file.

**Batching procedure** (you, the orchestrator, do this — not a subagent):

1. Read `sast/cryptoconfig-recon.md` and count the numbered site sections (### 1., ### 2., etc.) under "Candidate Sites".
2. Divide them into batches of up to 3. For example, 8 sites → 3 batches (1-3, 4-6, 7-8).
3. For each batch, extract the full text of those site sections from the recon file.
4. Launch all batch subagents **in parallel**, passing each one only its assigned sites.
5. Each subagent writes to `sast/cryptoconfig-batch-N.md` where N is the 1-based batch number.
6. Identify the project's primary language/framework from `sast/architecture.md` and select **only the matching examples** from the "Vulnerable vs. Secure Examples" section above, for every category that appears in the batch. For example, if the project uses Express and a batch contains a CORS site and a cookie site, include the "Node.js" examples under Category 5 and Category 6 only. Include these selected examples in each subagent's instructions where indicated by `[TECH-STACK EXAMPLES]` below.

Give each batch subagent the following instructions (substitute the batch-specific values):

> **Goal**: For each assigned candidate site, determine from its usage context whether it is a real weakness: is the weak primitive actually protecting something security-relevant, and is the insecure setting actually reachable in a deployed configuration? Our goal is to find weak cryptography and insecure configuration. Write results to `sast/cryptoconfig-batch-[N].md`.
>
> **Your assigned candidate sites** (from the recon phase):
>
> [Paste the full text of the assigned site sections here, preserving the original numbering]
>
> **Context**: You will be given the project's architecture summary. Use it to understand which config files are deployed, how the app is started, and where session, authentication and password handling live.
>
> **This phase is about context, not taint.** Most of these sites involve no user input at all. Do not look for a source-to-sink data flow; instead answer the context question for the site's category. Use the "Data flow / context" field to record what the value protects or where the setting applies.
>
> **Questions to answer per category**:
>
> 1. **Weak password hashing** — Is the hash actually applied to a password (follow the variable back to registration, login, reset or a seed script)? Is it unsalted or single-iteration? What is the bcrypt cost or PBKDF2 iteration count, and does it meet the floor (bcrypt cost 10 or more; PBKDF2-SHA256 at least 100,000 iterations)? Is it a framework default hasher (safe)? If the same digest is only used for ETags, cache keys, file checksums or HMAC signing, it is NOT VULNERABLE.
> 2. **Insecure randomness** — What does the generated value become? A session ID, reset token, API key, OTP, CSRF token, invite code or salt is a finding. UI jitter, shuffling, test data, retry backoff or an internal non-secret identifier is NOT VULNERABLE. For `uuid1` and timestamp-derived values, check whether the value is used as an unguessable secret or just as a record ID.
> 3. **Weak or misused encryption** — What data is encrypted (credentials, PII, session state, tokens) and who can tamper with the ciphertext? Is the IV/nonce random per message or constant? Is there an HMAC or an AEAD mode? Is the cipher only used to decrypt legacy data on a migration path? Do not report the hardcoded key itself (see `hardcodedsecrets`); note "see also hardcodedsecrets" if the key is a literal.
> 4. **TLS verification disabled** — Is the disabling confined to test code, a test fixture, a local-development branch, or an `if DEBUG` / `NODE_ENV !== 'production'` guard? Or is it in the production request path, a shared HTTP client factory, or a global environment variable in a Dockerfile / deployment file? What does the connection carry (credentials, tokens, payment data, internal API calls)?
> 5. **Permissive CORS** — Is the allowed origin user-reflected or checked with a bypassable test (`endsWith`, `includes`, `startsWith`, an unanchored or unescaped regex, `null`)? **Are credentials enabled** (`Access-Control-Allow-Credentials: true`, `credentials: true`, `AllowCredentials()`)? Reflection without credentials, or `*` without credentials on a public unauthenticated API, is NOT VULNERABLE. Reflection or a bypassable check with credentials on endpoints that return authenticated data is VULNERABLE.
> 6. **Debug mode and insecure session cookies** — Is the debug flag in the **production** configuration, or only in a dev-only settings file, test fixture, `.env.example`, or an `if __name__ == "__main__":` local runner? Does the flag default to on when the environment variable is missing? Check how the app is deployed (Dockerfile `CMD`, Procfile, WSGI entry, compose file, Kubernetes manifest) to learn which config is loaded. Flask `debug=True` reachable on a production-bound host exposes the Werkzeug console (remote code execution). For cookies, is the cookie a session, auth or CSRF cookie (not a theme or language preference), and which of `Secure`, `HttpOnly`, `SameSite` is missing? Is `Secure` set conditionally on production or HTTPS?
>
> **Environment judgement**:
> - Dev-only or test-only location, clearly not deployed → **NOT VULNERABLE**
> - It is unclear which configuration is deployed (for example only one settings file exists, or the flag is controlled by an unseen environment variable with an unsafe default) → **LIKELY VULNERABLE**
> - Production configuration, a shared client or code path used in production, or a committed production `.env` → **VULNERABLE**
>
> **Vulnerable vs. secure examples for this project's tech stack**:
>
> [TECH-STACK EXAMPLES]
>
> **Classification**:
> - **Vulnerable**: The weak primitive or insecure setting is demonstrably used for a security-relevant purpose in code or configuration that is deployed, with no compensating control.
> - **Likely Vulnerable**: The weakness is probably real but depends on something not fully confirmed (which config is deployed, whether a value is used as a secret, whether credentials are sent cross-origin), or a partial mitigation is present (low but non-trivial bcrypt cost, encryption with a static IV but a unique key per record).
> - **Not Vulnerable**: Non-security use (cache key, ETag, jitter), dev/test-only configuration, a strong primitive, or an effective control (exact-match origin allowlist, AEAD mode, secure defaults).
> - **Needs Manual Review**: The purpose of the value or the deployed configuration cannot be determined from the code (opaque helper, environment-driven setting with no visible default, external config store).
>
> **Output format** — write to `sast/cryptoconfig-batch-[N].md`:
>
> ```markdown
> # Crypto and Config Batch [N] Results
>
> ## Findings
>
> ### [VULNERABLE] Weak password hashing: MD5 in register()
> - **Category**: [1-6 and name]
> - **File**: `path/to/file.ext` (lines X-Y)
> - **Endpoint / function**: [route, function, or config key]
> - **Issue**: [e.g., "User passwords are hashed with unsalted MD5 before storage"]
> - **Data flow / context**: [What the value protects or where the setting applies — e.g., "request.form['password'] → hashlib.md5() → users.password column"; or "Flag set in settings/production.py, loaded by the Dockerfile CMD"]
> - **Impact**: [What an attacker can do — e.g., "DB leak lets an attacker crack most passwords in minutes", "predict password-reset tokens and take over accounts", "man-in-the-middle can read and alter API traffic", "a malicious site can read the victim's authenticated responses", "Werkzeug debugger gives remote code execution"]
> - **Mitigation present**: [None / partial — explain why it is insufficient]
> - **Remediation**: [Concrete fix — e.g., "Use bcrypt cost 12 or argon2id and re-hash on next login", "Use secrets.token_urlsafe(32)", "Remove verify=False and install the CA", "Exact-match origin allowlist", "Set DEBUG from an env var defaulting to False"]
> - **Dynamic Test**:
>   ```
>   [A verification step. May be a curl command or a manual check.
>    Examples:
>    curl -i -H "Origin: https://evil.example" https://app.example.com/api/me   # look for reflected ACAO and ACAC: true
>    curl -i https://app.example.com/login   # inspect Set-Cookie for Secure; HttpOnly; SameSite
>    curl -i https://app.example.com/nonexistent   # look for a debug traceback page
>    request two reset tokens in a row and compare for a pattern
>    inspect the stored hash format in the users table (32 hex chars = unsalted MD5)
>    run the client against a self-signed certificate and confirm it still connects]
>   ```
>
> ### [LIKELY VULNERABLE] Insecure randomness: Math.random() for reset token in forgot()
> - **Category**: [1-6 and name]
> - **File**: `path/to/file.ext` (lines X-Y)
> - **Endpoint / function**: [route, function, or config key]
> - **Issue**: [What is weak and why]
> - **Data flow / context**: [Best-effort description with the uncertain step identified]
> - **Concern**: [Why it is still a risk — e.g., "Only one settings file exists, so DEBUG = True is probably deployed", "Token appears to be emailed as a reset link"]
> - **Remediation**: [Concrete fix]
> - **Dynamic Test**:
>   ```
>   [A verification step to confirm or refute]
>   ```
>
> ### [NOT VULNERABLE] Descriptive name
> - **Category**: [1-6 and name]
> - **File**: `path/to/file.ext` (lines X-Y)
> - **Endpoint / function**: [route, function, or config key]
> - **Reason**: [e.g., "MD5 used only for a cache key", "verify=False appears only in tests/conftest.py", "DEBUG is True only in settings/dev.py", "CORS origin is an exact-match allowlist"]
>
> ### [NEEDS MANUAL REVIEW] Descriptive name
> - **Category**: [1-6 and name]
> - **File**: `path/to/file.ext` (lines X-Y)
> - **Endpoint / function**: [route, function, or config key]
> - **Uncertainty**: [Why the purpose or deployed configuration could not be determined]
> - **Suggestion**: [What to check manually — e.g., "Confirm the production value of APP_DEBUG in the deployment environment", "Follow `make_token()` to see whether the value is used as a secret"]
> ```

### Phase 3: Merge — Consolidate Batch Results

After **all** Phase 2 batch subagents complete, read every `sast/cryptoconfig-batch-*.md` file and merge them into a single `sast/cryptoconfig-results.md`. You (the orchestrator) do this directly — no subagent needed.

**Merge procedure**:

1. Read all `sast/cryptoconfig-batch-1.md`, `sast/cryptoconfig-batch-2.md`, ... files.
2. Collect all findings from each batch file and combine them into one list, preserving the original classification and all detail fields.
3. Count totals across all batches for the executive summary (total sites analyzed equals the number from recon / sum of assigned sites). Also count findings per category (1-6) using each finding's **Category** field; count VULNERABLE and LIKELY VULNERABLE findings only in the per-category line.
4. Write the merged report to `sast/cryptoconfig-results.md` using this format:

```markdown
# Crypto and Config Analysis Results: [Project Name]

## Executive Summary
- Candidate sites analyzed: [total across all batches]
- Vulnerable: [N]
- Likely Vulnerable: [N]
- Not Vulnerable: [N]
- Needs Manual Review: [N]

### Findings per category (Vulnerable + Likely Vulnerable)
- 1. Weak password hashing: [N]
- 2. Insecure randomness: [N]
- 3. Weak or misused encryption: [N]
- 4. TLS verification disabled: [N]
- 5. Permissive CORS: [N]
- 6. Debug mode and insecure session cookies: [N]

## Findings

[All findings from all batches, grouped by classification:
 VULNERABLE first, then LIKELY VULNERABLE, then NEEDS MANUAL REVIEW, then NOT VULNERABLE.
 Preserve every field from the batch results exactly as written.]
```

5. After writing `sast/cryptoconfig-results.md`, **delete all intermediate batch files** (`sast/cryptoconfig-batch-*.md`).

---

## Important Reminders

- Read `sast/architecture.md` and pass its content to all subagents as context.
- Phase 2 must run AFTER Phase 1 completes — it depends on the recon output.
- Phase 3 must run AFTER all Phase 2 batches complete — it depends on all batch outputs.
- Batch size is **3 candidate sites per subagent**. If there are 1-3 sites total, use a single subagent. If there are 10, use 4 subagents (3+3+3+1).
- Launch all batch subagents **in parallel** — do not run them sequentially.
- Each batch subagent receives only its assigned sites' text from the recon file, not the entire recon file. This keeps each subagent's context small and focused.
- **Phase 1 is purely structural**: flag every candidate site in source code and configuration files, tagged with its category (1-6). Do not decide whether the usage is security-relevant — that is Phase 2's job.
- **Phase 2 is about context, not taint**: ask what the value protects, whether the setting is in a deployed configuration, and whether compensating controls exist. Use "Data flow / context" instead of a taint trace where there is no user input.
- **Purpose decides the verdict**: MD5/SHA-1 for ETags, cache keys and file checksums, and weak randomness for jitter or shuffling, are NOT findings. The same primitive protecting a password or a token IS.
- **Environment matters**: a debug flag or disabled TLS check in a dev-only file, a test fixture or an `if __name__ == "__main__"` runner is NOT VULNERABLE. If it is unclear which configuration is deployed, classify as LIKELY VULNERABLE rather than dismissing it. A committed production `.env` with `APP_DEBUG=true` is VULNERABLE.
- **CORS needs both halves**: reflection or a bypassable origin check is only exploitable together with credentials. `*` without credentials on a public API is NOT a finding.
- **Do not duplicate sibling checks**: JWT secrets and algorithms belong to `jwt`; hardcoded keys belong to `hardcodedsecrets`; missing CSRF tokens belong to `csrf`. Missing `SameSite`, `Secure` or `HttpOnly` on a session cookie IS reported here (Category 6), and `csrf` references it.
- Put a suggested category in every finding title, e.g. "[VULNERABLE] Weak password hashing: MD5 in register()", so the report phase can group findings.
- When in doubt, classify as "Needs Manual Review" rather than "Not Vulnerable". False negatives are worse than false positives in security assessment.
- Clean up intermediate files: delete `sast/cryptoconfig-recon.md` and all `sast/cryptoconfig-batch-*.md` files after the final `sast/cryptoconfig-results.md` is written.
