---
name: sast-massassignment
description: >-
  Detect Mass Assignment (autobinding / over-posting) vulnerabilities in a
  codebase using a three-phase approach: recon (list sensitive model fields and
  find every site that binds a request object wholesale into a model), batched
  verify (check in parallel subagents, 3 sites each, whether a request can set a
  sensitive field), and merge (consolidate batch results). Requires
  sast/architecture.md (run sast-analysis first). Outputs findings to
  sast/massassignment-results.md. Use when asked to find mass assignment,
  over-posting, autobinding, or privilege escalation through extra request
  fields.
---

# Mass Assignment Detection

You are performing a focused security assessment to find mass assignment vulnerabilities in a codebase. This skill uses a three-phase approach with subagents: **recon** (list the sensitive model fields once, then find every place a request object or dict is bound wholesale into a model), **batched verify** (decide whether a request can set a sensitive field at each site, in parallel batches of 3), and **merge** (consolidate batch reports into one file).

**Prerequisites**: `sast/architecture.md` must exist. Run the analysis skill first if it doesn't.

---

## What is Mass Assignment

Mass assignment (also called autobinding or over-posting) occurs when a framework copies request data onto a model, entity, or record in bulk, and the attacker adds fields the developer never meant to expose. The client sends `{"name": "Eve", "is_admin": true}` to a profile-update endpoint, and the framework dutifully sets `is_admin` too.

The core pattern: *a request-controlled object or dict is bound wholesale to a model that contains sensitive fields, with no allowlist (or an incomplete blocklist) restricting which fields may be set.*

### What Mass Assignment IS

- Passing the whole request body, form, or query dict into a model constructor, `create`, `update`, or `fill`: `User.objects.create(**request.POST.dict())`, `new User(req.body)`
- Update endpoints that merge request data onto an existing record: `Object.assign(user, req.body)`, `findByIdAndUpdate(id, req.body)`
- Serializers, DTOs, or form objects that expose sensitive fields (`fields = '__all__'`, a Pydantic model that includes `is_admin`)
- Framework autobinding of request data to an entity class: Spring `@ModelAttribute` / `@RequestBody` on a JPA entity, ASP.NET model binding to an EF entity
- `setattr` / reflection loops that copy every request key onto an object
- Blocklists that miss at least one sensitive field (`$guarded = ['id']` while `role` is unguarded)
- Binding that sets ownership or tenancy fields (`owner_id`, `user_id`, `tenant_id`), which lets an attacker plant or take over objects belonging to others
- Binding that sets money or state fields (`balance`, `credits`, `plan`, `status`, `email_verified`, `price`)
- Prototype pollution through an object-merge binding (a recursive merge of `req.body` into a model or config object that accepts `__proto__` or `constructor.prototype`) belongs here only when the merge is the binding mechanism for a model. Standalone prototype pollution in utility code with no model binding is out of scope for this check.

### What Mass Assignment is NOT

Do not flag these:

- **IDOR**: Changing *which* object you access by altering an ID in the URL or body (`/api/orders/124`) is separate, covered by the `idor` check. Mass assignment is about changing *which fields* get written. If the only issue is a missing ownership check on the target record, it is IDOR. If the request can also write `owner_id`, report that here.
- **Missing authentication or authorization**: An unauthenticated endpoint, or a regular user calling an admin-only endpoint, is covered by the `missingauth` check. Report here only when a legitimately reachable endpoint accepts fields it should not.
- **Business logic flaws**: Negative quantities, coupon stacking, race conditions on checkout, and price arithmetic errors that do not involve the client setting a model field directly are covered by the `businesslogic` check. If the client can write the `price` field of the order or product record via binding, report it here.
- **SQL injection**: Malicious values inside a field that reach a query are covered by the `sqli` check. Injecting operators as values (`{"role": {"$ne": null}}`) is `nosqli`.
- **NoSQL operator injection**: `{"$gt": ""}` in a login query is covered by the `nosqli` check.
- **XSS**: A user-writable field that is later rendered unescaped (for example `bio`) is covered by the `xss` check. Ordinary fields the user is meant to edit are not mass assignment.
- **JWT / session tampering**: Forging a token with `role: admin` is covered by the `jwt` check. Setting `role` in the database through a bound request is mass assignment.
- **SSRF, RCE, XXE, SSTI, path traversal, file upload**: Handled by `ssrf`, `rce`, `xxe`, `ssti`, `pathtraversal`, and `fileupload`. Binding a `webhook_url` field is only mass assignment if the field itself should not be client-writable.
- **GraphQL-specific issues**: Introspection, batching, and depth abuse are covered by the `graphql` check. A GraphQL mutation whose input type includes sensitive fields and is passed wholesale to a model is mass assignment, so report it here.
- **CSRF, open redirect, crypto misconfiguration, hardcoded secrets**: Covered by `csrf`, `openredirect`, `cryptoconfig`, and `hardcodedsecrets`.
- **Fields the user is meant to set**: Binding `name`, `bio`, `avatar_url`, or `theme` on the user's own profile is intended behavior. A field is sensitive only if letting the requester set it changes authorization, ownership, money, or trust state.

### Patterns That Prevent Mass Assignment

When you see these patterns, the code is likely **not vulnerable**. The field list must still be checked against the sensitive fields, because an allowlist that itself contains `role` is not safe.

**1. Explicit allowlist of bindable fields**
```ruby
# Rails strong parameters
params.require(:user).permit(:name, :email)
```
```php
// Laravel
protected $fillable = ['name', 'email'];
```
```python
# DRF
class ProfileSerializer(serializers.ModelSerializer):
    class Meta:
        model = User
        fields = ['name', 'email']
```

**2. Dedicated input DTO / schema without sensitive fields**
```java
public record UpdateProfileRequest(String name, String email) {}
// entity is built from the DTO field by field
```
```python
class ProfileIn(BaseModel):
    name: str
    email: EmailStr
```

**3. Sensitive fields marked read-only or excluded from binding**
```python
class Meta:
    model = User
    fields = ['name', 'email', 'role']
    read_only_fields = ['role']
```
```csharp
[Bind(Include = "Name,Email")]
public IActionResult Edit(User user) { ... }
```

**4. Server sets sensitive fields explicitly on every path, after binding**
```python
user = User(**data)      # data may contain role
user.role = 'user'       # always overwritten before save
user.owner_id = request.user.id
user.save()
```
This is a mitigation only if the overwrite happens on **every** code path that reaches the save (create and update, all branches). Check each one.

**5. Copying fields one by one**
```javascript
user.name = req.body.name;
user.email = req.body.email;
```

**6. Blocklists** (`$guarded = ['role']`, `exclude = ['role']`, `strip_fields`) are weaker than allowlists. They are safe only if **every** sensitive field of the model is listed. A new column added later is silently exposed. If any sensitive field is missing, classify as Likely Vulnerable.

> **Note**: Input validation of *values* (type checks, length checks) does not stop mass assignment. What matters is which keys can reach the model.

---

## Vulnerable vs. Secure Examples

### Python — Django

```python
# VULNERABLE: entire POST dict becomes model fields
def register(request):
    user = User.objects.create(**request.POST.dict())   # attacker adds is_staff=1
    return JsonResponse({"id": user.id})

# VULNERABLE: setattr loop copies every key
def update_profile(request):
    user = request.user
    for key, value in json.loads(request.body).items():
        setattr(user, key, value)
    user.save()

# VULNERABLE: ModelForm / ModelSerializer exposing everything
class UserSerializer(serializers.ModelSerializer):
    class Meta:
        model = User
        fields = '__all__'            # includes is_staff, is_superuser, groups

# VULNERABLE: sensitive field listed but not read-only
class AccountSerializer(serializers.ModelSerializer):
    class Meta:
        model = Account
        fields = ['name', 'email', 'balance', 'owner']   # no read_only_fields

# SECURE: explicit fields, sensitive ones read-only
class ProfileSerializer(serializers.ModelSerializer):
    class Meta:
        model = User
        fields = ['name', 'email', 'is_staff']
        read_only_fields = ['is_staff']

# SECURE: pick keys explicitly
ALLOWED = {"name", "email"}
data = {k: v for k, v in payload.items() if k in ALLOWED}
User.objects.filter(pk=request.user.pk).update(**data)
```

### Python — Flask / SQLAlchemy / Pydantic

```python
# VULNERABLE: request JSON unpacked into the model
@app.route('/users', methods=['POST'])
def create_user():
    user = User(**request.json)      # {"email": "...", "is_admin": true}
    db.session.add(user)
    db.session.commit()

# VULNERABLE: Pydantic input model contains a sensitive field
class UserIn(BaseModel):
    name: str
    email: str
    is_admin: bool = False           # client can send true

@app.post("/users")
def create(u: UserIn):
    db.add(User(**u.dict()))

# SECURE: separate input schema without sensitive fields
class UserIn(BaseModel):
    name: str
    email: str

@app.post("/users")
def create(u: UserIn):
    db.add(User(**u.dict(), is_admin=False))
```

### Node.js — Mongoose / Sequelize / Prisma

```javascript
// VULNERABLE: Mongoose constructor with whole body
app.post('/signup', async (req, res) => {
  const user = new User(req.body);          // {"role": "admin"}
  await user.save();
});

// VULNERABLE: update with whole body
app.put('/users/:id', async (req, res) => {
  await User.findByIdAndUpdate(req.params.id, req.body);
});

// VULNERABLE: Sequelize update without fields
await user.update(req.body);

// VULNERABLE: Object.assign onto an existing document
Object.assign(user, req.body);
await user.save();

// VULNERABLE: Prisma data from the request
await prisma.user.update({ where: { id }, data: req.body });

// SECURE: pick allowed keys
const { name, email } = req.body;
await User.findByIdAndUpdate(req.params.id, { name, email });

// SECURE: Sequelize with fields allowlist
await user.update(req.body, { fields: ['name', 'email'] });

// SECURE: Mongoose schema marks field immutable AND handler picks keys
```

### Ruby on Rails

```ruby
# VULNERABLE: permit! allows every key
def user_params
  params.require(:user).permit!
end

# VULNERABLE: permits a sensitive attribute
def user_params
  params.require(:user).permit(:name, :email, :role)
end

# VULNERABLE: whole params hash
User.create(params[:user])         # Rails < 4 with no attr_accessible

# VULNERABLE (Rails < 4): attr_protected blocklist missing a field
attr_protected :id

# SECURE: strong parameters allowlist
def user_params
  params.require(:user).permit(:name, :email)
end

# SECURE (Rails < 4): attr_accessible allowlist
attr_accessible :name, :email
```

### PHP — Laravel

```php
// VULNERABLE: guarded empty means everything is fillable
class User extends Model {
    protected $guarded = [];
}
User::create($request->all());

// VULNERABLE: fill() with all request input
$user->fill($request->all())->save();

// VULNERABLE: $fillable includes a sensitive field
protected $fillable = ['name', 'email', 'is_admin'];

// VULNERABLE (blocklist incomplete): role and balance are not guarded
protected $guarded = ['id'];

// SECURE: allowlist plus validated data only
protected $fillable = ['name', 'email'];
$user->update($request->validated());   // validated() returns only rules' keys

// SECURE: explicit
$user->update($request->only(['name', 'email']));
```

### Java — Spring

```java
// VULNERABLE: JPA entity bound directly from the body
@PostMapping("/users")
public User create(@RequestBody User user) {
    return userRepository.save(user);        // JSON can include "role":"ADMIN"
}

// VULNERABLE: @ModelAttribute autobinds form/query parameters onto an entity
@PostMapping("/profile")
public String update(@ModelAttribute User user) { userRepository.save(user); ... }

// PARTIAL: @JsonIgnoreProperties only hides listed fields (blocklist)
@JsonIgnoreProperties({"id"})
public class User { private String role; ... }

// SECURE: DTO without sensitive fields, mapped explicitly
public record UpdateProfile(String name, String email) {}

@PutMapping("/profile")
public User update(@RequestBody UpdateProfile dto, Principal p) {
    User u = userRepository.findByUsername(p.getName()).orElseThrow();
    u.setName(dto.name());
    u.setEmail(dto.email());
    return userRepository.save(u);
}

// SECURE: @InitBinder with an allowlist
@InitBinder
void init(WebDataBinder b) { b.setAllowedFields("name", "email"); }
```

### Go — encoding/json / GORM

```go
// VULNERABLE: decode into the DB model, then save
func UpdateUser(w http.ResponseWriter, r *http.Request) {
    var user models.User
    db.First(&user, id)
    json.NewDecoder(r.Body).Decode(&user)   // can overwrite IsAdmin, OwnerID
    db.Save(&user)
}

// VULNERABLE: GORM Updates with a map from the request
var body map[string]interface{}
json.NewDecoder(r.Body).Decode(&body)
db.Model(&user).Updates(body)

// SECURE: separate input struct, copy fields explicitly
type UpdateInput struct {
    Name  string `json:"name"`
    Email string `json:"email"`
}
var in UpdateInput
json.NewDecoder(r.Body).Decode(&in)
db.Model(&user).Updates(models.User{Name: in.Name, Email: in.Email})

// SECURE: struct tag json:"-" on sensitive fields (verify every sensitive field has it)
IsAdmin bool `json:"-"`
```

### C# — ASP.NET Core / EF

```csharp
// VULNERABLE: model binding straight to the EF entity
[HttpPost]
public async Task<IActionResult> Edit(User user)
{
    _context.Update(user);                 // IsAdmin, OwnerId, Balance bound from form
    await _context.SaveChangesAsync();
}

// VULNERABLE: TryUpdateModelAsync without an include list
await TryUpdateModelAsync(user);

// VULNERABLE: [Bind] including a sensitive field
public IActionResult Create([Bind("Name,Email,IsAdmin")] User user)

// SECURE: view model / DTO
public class EditProfileVm { public string Name { get; set; } public string Email { get; set; } }

// SECURE: TryUpdateModelAsync with an explicit allowlist
await TryUpdateModelAsync(user, "", u => u.Name, u => u.Email);

// SECURE: [Bind] listing only safe fields
public IActionResult Edit([Bind("Name,Email")] User user)
```

---

## Execution

This skill runs in three phases using subagents. Pass the contents of `sast/architecture.md` to all subagents as context.

### Phase 1: Recon — Sensitive Fields and Wholesale Binding Sites

Launch a subagent with the following instructions:

> **Goal**: (1) Build a list of sensitive model fields, then (2) find every place where a request object, dict, or body is bound wholesale into a model, entity, or record. Write results to `sast/massassignment-recon.md`.
>
> **Context**: You will be given the project's architecture summary. Use it to understand the tech stack, ORM, serializer/DTO layer, and API entry points.
>
> **Step 1 — List sensitive model fields (do this once, up front)**:
>
> Read the model, entity, schema, migration, or serializer definitions (Django `models.py`, SQLAlchemy models, Mongoose schemas, Sequelize/Prisma models, Rails `schema.rb` / models, Laravel models and migrations, JPA `@Entity` classes, GORM structs, EF entities). A field is **sensitive** if letting the requester set it changes authorization, ownership, money, or trust state. Look for names such as:
> - Privilege: `role`, `roles`, `is_admin`, `isAdmin`, `is_staff`, `is_superuser`, `admin`, `permissions`, `scopes`, `groups`, `level`, `user_type`
> - Ownership / tenancy: `owner_id`, `user_id`, `account_id`, `tenant_id`, `org_id`, `organization_id`, `created_by`, `author_id`
> - Money / entitlement: `balance`, `credits`, `points`, `wallet`, `price`, `amount`, `discount`, `plan`, `tier`, `subscription`, `trial_ends_at`
> - Trust state: `email_verified`, `verified`, `is_active`, `approved`, `banned`, `status`, `state`, `2fa_enabled`
> - Credentials: `password`, `password_hash`, `api_key`, `reset_token`, `verification_token`
> - Identifiers that must not change: `id`, `_id`, `uuid`, `created_at`
>
> For each model that has at least one sensitive field, record the model name, file, and its sensitive fields. Also record the project-wide default protection if one exists (e.g., a base serializer, a global `$guarded`, a global `permit` helper).
>
> **Step 2 — Find binding sites**:
>
> Flag every location where request data is passed to a model or ORM write **without picking keys individually**. Do not yet decide whether a sensitive field can be reached; that is Phase 2's job.
>
> 1. **Python / Django**: `Model.objects.create(**request.POST...)`, `Model(**request.data)`, `objects.update(**data)`, `setattr(obj, k, v)` loops over request data, `ModelForm` / `ModelSerializer` with `fields = '__all__'`, `exclude = [...]`, or missing `read_only_fields`, `serializer.save(**request.data)`, `form.save()` on ModelForms.
> 2. **Python / Flask, FastAPI, SQLAlchemy**: `Model(**request.json)`, `Model(**payload.dict())`, `for k, v in data.items(): setattr(...)`, `obj.__dict__.update(...)`, Pydantic or marshmallow schemas that include sensitive fields, `session.merge(Model(**data))`.
> 3. **Node.js**: `new Model(req.body)`, `Model.create(req.body)`, `findByIdAndUpdate(id, req.body)`, `findOneAndUpdate(..., req.body)`, `updateOne(..., { $set: req.body })`, `Object.assign(doc, req.body)`, `{...doc, ...req.body}` saved to DB, Sequelize `update(req.body)` / `create(req.body)` without `fields`, Prisma `data: req.body`, TypeORM `repository.save({...entity, ...req.body})`, lodash `_.merge` / `_.assign` onto a model.
> 4. **Ruby on Rails**: `permit!`, `params.require(...).permit(...)` including sensitive keys, `Model.new(params[:x])`, `update_attributes(params[:x])`, `update(params[:x])`, `attr_accessible` / `attr_protected` (Rails < 4), `to_unsafe_h`, `assign_attributes(params)`.
> 5. **PHP / Laravel and others**: `$guarded = []`, `$guarded` blocklists, `$fillable` lists, `Model::create($request->all())`, `->fill($request->all())`, `->update($request->all())`, `forceFill(...)`, `$request->input()` unpacked wholesale; Symfony forms with entity binding and `allow_extra_fields`; CodeIgniter / Yii `load($_POST)`.
> 6. **Java / Spring**: `@RequestBody <Entity>`, `@ModelAttribute <Entity>`, controller parameters typed as a JPA `@Entity` class, `BeanUtils.copyProperties(request, entity)`, `ObjectMapper.readerForUpdating(entity)`, `@JsonIgnoreProperties`, `@InitBinder` with `setDisallowedFields` blocklists, MapStruct mappings that copy sensitive fields.
> 7. **Go**: `json.NewDecoder(r.Body).Decode(&modelStruct)` followed by `db.Save` / `db.Create`, `c.ShouldBindJSON(&model)` / `c.Bind(&model)` onto a DB struct (Gin, Echo), GORM `Updates(map[string]interface{})` from a request map, `mapstructure.Decode(body, &model)`, structs where sensitive fields lack `json:"-"`.
> 8. **C# / .NET**: controller actions that take an EF entity as a parameter, `TryUpdateModelAsync(entity)` without an include expression, `UpdateModelAsync`, `[Bind]` attributes (record whether they include sensitive fields), `_context.Update(entity)` / `Attach` with a bound entity, AutoMapper `Map(dto, entity)` where the DTO includes sensitive fields.
> 9. **GraphQL / RPC**: mutation resolvers that pass `args.input` / `args` wholesale to a model create or update.
> 10. **Merge helpers**: custom `merge`, `extend`, `deepMerge`, or `assign` utilities that copy request keys onto model objects (note whether `__proto__` or `constructor` keys are filtered).
>
> **Create and update paths both count.** Record each endpoint that binds on create and each that binds on update separately if they use different code.
>
> **What to skip**:
> - Sites where every written key is picked individually from the request (`user.name = req.body.name`)
> - Binding onto objects that are not persisted models and contain no sensitive fields (plain view objects, query filters)
> - Internal jobs and seed scripts that never receive request data
>
> **Output format** — write to `sast/massassignment-recon.md`:
>
> ```markdown
> # Mass Assignment Recon: [Project Name]
>
> ## Sensitive Model Fields
> | Model | File | Sensitive fields |
> |-------|------|------------------|
> | User | `app/models.py` | role, is_admin, email_verified, password_hash |
> | Order | `app/models.py` | user_id, status, total_price |
>
> Project-wide default protection (if any): [none / describe]
>
> ## Summary
> Found [N] wholesale binding sites.
>
> ## Binding Sites
>
> ### 1. [Descriptive name — e.g., "User update via PUT /users/:id"]
> - **File**: `path/to/file.ext` (lines X-Y)
> - **Endpoint / function**: [route or function name]
> - **Operation**: [create / update / both]
> - **Target model**: [model name]
> - **Binding mechanism**: [e.g., `Object.assign(user, req.body)`, `ModelSerializer fields='__all__'`, `$guarded = []`]
> - **Allowlist / blocklist seen**: [none / describe what was visible]
> - **Code snippet**:
>   ```
>   [the binding call and the lines that obtain the request data]
>   ```
>
> [Repeat for each site]
> ```

### After Phase 1: Check for Candidates Before Proceeding

After Phase 1 completes, read `sast/massassignment-recon.md`. If the recon found **zero binding sites** (the summary reports "Found 0" or the "Binding Sites" section is empty or absent), or the project has no sensitive model fields at all, **skip Phase 2 and Phase 3 entirely**. Instead, write the following content to `sast/massassignment-results.md` and stop:

```markdown
# Mass Assignment Analysis Results

No vulnerabilities found.
```

Only proceed to Phase 2 if Phase 1 found at least one binding site and at least one sensitive field.

### Phase 2: Verify — Can the Request Set a Sensitive Field? (Batched)

After Phase 1 completes, read `sast/massassignment-recon.md` and split the binding sites into **batches of up to 3 sites each**. Launch **one subagent per batch in parallel**. Each subagent analyzes only its assigned sites and writes results to its own batch file.

**Batching procedure** (you, the orchestrator, do this — not a subagent):

1. Read `sast/massassignment-recon.md` and count the numbered site sections (### 1., ### 2., etc.) under "Binding Sites". Also copy the full "Sensitive Model Fields" table and the "Project-wide default protection" line.
2. Divide the sites into batches of up to 3. For example, 8 sites → 3 batches (1-3, 4-6, 7-8).
3. For each batch, extract the full text of those site sections from the recon file.
4. Launch all batch subagents **in parallel**, passing each one its assigned sites **and the complete sensitive-field list**.
5. Each subagent writes to `sast/massassignment-batch-N.md` where N is the 1-based batch number.
6. Identify the project's primary language/framework from `sast/architecture.md` and select **only the matching examples** from the "Vulnerable vs. Secure Examples" section above. For example, if the project uses Express with Mongoose, include only the "Node.js — Mongoose / Sequelize / Prisma" examples. Include these selected examples in each subagent's instructions where indicated by `[TECH-STACK EXAMPLES]` below.

Give each batch subagent the following instructions (substitute the batch-specific values):

> **Goal**: For each assigned binding site, determine whether a request can set a sensitive field on the target model. Our goal is to find mass assignment vulnerabilities. Write results to `sast/massassignment-batch-[N].md`.
>
> **Your assigned binding sites** (from the recon phase):
>
> [Paste the full text of the assigned site sections here, preserving the original numbering]
>
> **Sensitive model fields** (from the recon phase):
>
> [Paste the full sensitive-field table and the project-wide default protection line here]
>
> **Context**: You will be given the project's architecture summary. Use it to understand entry points, middleware, and how data flows through the application.
>
> **Mass assignment reference — what to look for**:
>
> Mass assignment occurs when a request-controlled object or dict is bound wholesale to a model that contains sensitive fields, without an allowlist that excludes them.
>
> **What mass assignment is NOT** — do not flag these:
> - **IDOR**: Changing the target object's ID without an ownership check — `idor`
> - **Missing authentication / authorization on the endpoint** — `missingauth`
> - **Price or quantity arithmetic flaws** that do not involve a bound model field — `businesslogic`
> - **SQL / NoSQL injection** through field values — `sqli`, `nosqli`
> - **XSS** in a user-editable field — `xss`
> - **Fields the user is meant to set** (their own `name`, `bio`) — not sensitive
>
> **For each binding site, answer these questions in order**:
>
> 1. **What reaches the binding call?** Confirm the bound object originates from the request (body, form, query, path, headers). If it comes only from server-side data, the site is not exploitable.
> 2. **What does the target model contain?** Open the model/entity/schema. Which sensitive fields from the list above exist on it? A site that binds onto a model with no sensitive field is Not Vulnerable.
> 3. **Which mechanism restricts the keys?** Check each of the following and read the actual lists, not just their presence:
>    - **Allowlists**: DTO or input schema class, DRF `fields = [...]`, Rails `permit(:a, :b)`, Laravel `$fillable`, Sequelize `fields: [...]`, `[Bind(Include=...)]` / `TryUpdateModelAsync` include list, Spring `setAllowedFields`, picking keys by hand. Verify that **no sensitive field is in the allowlist**.
>    - **Read-only markers**: DRF `read_only_fields`, `editable=False`, Mongoose `immutable: true` combined with a key pick, Go `json:"-"` tags, `[JsonIgnore]`. Verify each sensitive field is marked, not just some.
>    - **Blocklists**: Laravel `$guarded = [...]`, Rails `attr_protected`, DRF/Django `exclude = [...]`, Spring `setDisallowedFields` or `@JsonIgnoreProperties`. A blocklist is only safe if it names **every** sensitive field of the model. Missing any one makes the site **LIKELY VULNERABLE** (or VULNERABLE if the missing field is clearly exploitable).
>    - **Server-side overwrite after binding** (`user.role = 'user'`, `obj.owner_id = current_user.id`): a mitigation only for the fields it overwrites, and only if it runs on **every** path to the save (create and update, all branches, early returns, alternate endpoints). Check each path.
>    - **Authorization on sensitive fields**: code that allows `role` to be set only if the caller is an admin. If the role check is correct, the field is protected for ordinary users; note that it remains in scope for admin-level abuse only.
> 4. **Both create and update.** Many projects protect create with a DTO and forget update (or the reverse). If the recon lists an endpoint as "both", evaluate each separately. Also look for sibling endpoints that bind the same model (`PATCH` vs `PUT`, `/me` vs `/users/:id`, admin vs user routes).
> 5. **Nested and relational binding**: check whether the request can set nested objects or relations (`{"profile": {"user_id": 1}}`, `{"organization": {"id": 5}}`, Rails `accepts_nested_attributes_for`, Mongoose subdocuments, DRF writable nested serializers) that reach sensitive fields on a related model.
> 6. **Impact**: state what the attacker gains. Typical impacts: privilege escalation (`role`, `is_admin`), taking over or planting objects in another account or tenant (`owner_id`, `user_id`, `tenant_id`), free credits or discounts (`balance`, `credits`, `price`, `plan`), bypassing verification (`email_verified`, `status`), account takeover (`password_hash`, `reset_token`, `email` when it is used for login recovery).
>
> **Vulnerable vs. secure examples for this project's tech stack**:
>
> [TECH-STACK EXAMPLES]
>
> **Classification**:
> - **Vulnerable**: A request can demonstrably set at least one sensitive field with no effective allowlist, read-only marker, or server-side overwrite on that path.
> - **Likely Vulnerable**: A blocklist is present but at least one sensitive field is missing from it; or binding is wholesale but the model definition could not be fully confirmed; or a server-side overwrite covers some but not all paths; or the allowlist is broad and includes a borderline field (`status`, `plan`).
> - **Not Vulnerable**: Only an explicit allowlist without sensitive fields is bound, the sensitive fields are read-only or excluded for every field, a DTO without sensitive fields is used, or the model has no sensitive fields.
> - **Needs Manual Review**: The binding passes through opaque helpers, generated code, or a base class that could not be traced, or the model definition could not be located.
>
> **Output format** — write to `sast/massassignment-batch-[N].md`:
>
> ```markdown
> # Mass Assignment Batch [N] Results
>
> ## Findings
>
> ### [VULNERABLE] Descriptive name
> - **File**: `path/to/file.ext` (lines X-Y)
> - **Endpoint / function**: [route or function name]
> - **Issue**: [e.g., "PUT /users/:id passes req.body to findByIdAndUpdate; the User schema has `role` and no field restriction"]
> - **Taint trace**: [Entry point → binding call → model write — e.g., "req.body → Object.assign(user, req.body) → user.save()"]
> - **Sensitive fields reachable**: [role, is_admin, owner_id, ...]
> - **Impact**: [Privilege escalation, account takeover, planting objects in other tenants, free credits, etc.]
> - **Mitigation present**: [None / Incomplete blocklist / Overwrite on create only — explain why it is insufficient]
> - **Remediation**: [Use an explicit allowlist or a DTO without sensitive fields; set sensitive fields server-side only]
> - **Dynamic Test**:
>   ```
>   [curl command that adds an extra field and how to confirm it was accepted.
>    Example: curl -X PATCH https://app.example.com/api/users/me \
>               -H "Authorization: Bearer <user-token>" -H "Content-Type: application/json" \
>               -d '{"name":"test","role":"admin","is_admin":true}'
>    Confirm: GET /api/users/me and check that role is now "admin", or call an admin-only endpoint.
>    For ownership: send "owner_id": <victim id> on create/update, then check the victim's listing.]
>   ```
>
> ### [LIKELY VULNERABLE] Descriptive name
> - **File**: `path/to/file.ext` (lines X-Y)
> - **Endpoint / function**: [route or function name]
> - **Issue**: [e.g., "`$guarded = ['id', 'role']` blocklist omits `is_admin` and `balance`"]
> - **Taint trace**: [Best-effort trace with the uncertain step identified]
> - **Concern**: [Why it is still a risk — e.g., "Blocklist does not cover `balance`; new columns are exposed by default"]
> - **Remediation**: [Switch to an allowlist]
> - **Dynamic Test**:
>   ```
>   [payload to try — the specific field that is missing from the blocklist or not overwritten, and how to confirm]
>   ```
>
> ### [NOT VULNERABLE] Descriptive name
> - **File**: `path/to/file.ext` (lines X-Y)
> - **Endpoint / function**: [route or function name]
> - **Reason**: [e.g., "Bound DTO has only `name` and `email`; entity fields are copied one by one"]
>
> ### [NEEDS MANUAL REVIEW] Descriptive name
> - **File**: `path/to/file.ext` (lines X-Y)
> - **Endpoint / function**: [route or function name]
> - **Uncertainty**: [Why it could not be determined]
> - **Suggestion**: [What to trace manually — e.g., "Open `BaseSerializer` in serializers/base.py to see whether it sets `fields`"]
> ```

### Phase 3: Merge — Consolidate Batch Results

After **all** Phase 2 batch subagents complete, read every `sast/massassignment-batch-*.md` file and merge them into a single `sast/massassignment-results.md`. You (the orchestrator) do this directly — no subagent needed.

**Merge procedure**:

1. Read all `sast/massassignment-batch-1.md`, `sast/massassignment-batch-2.md`, ... files.
2. Collect all findings from each batch file and combine them into one list, preserving the original classification and all detail fields.
3. Count totals across all batches for the executive summary (total sites analyzed equals the number from recon / sum of assigned sites).
4. Write the merged report to `sast/massassignment-results.md` using this format:

```markdown
# Mass Assignment Analysis Results: [Project Name]

## Executive Summary
- Binding sites analyzed: [total across all batches]
- Vulnerable: [N]
- Likely Vulnerable: [N]
- Not Vulnerable: [N]
- Needs Manual Review: [N]

## Findings

[All findings from all batches, grouped by classification:
 VULNERABLE first, then LIKELY VULNERABLE, then NEEDS MANUAL REVIEW, then NOT VULNERABLE.
 Preserve every field from the batch results exactly as written.]
```

5. After writing `sast/massassignment-results.md`, **delete all intermediate batch files** (`sast/massassignment-batch-*.md`).

---

## Important Reminders

- Read `sast/architecture.md` and pass its content to all subagents as context.
- Phase 2 must run AFTER Phase 1 completes — it depends on the recon output.
- Phase 3 must run AFTER all Phase 2 batches complete — it depends on all batch outputs.
- Batch size is **3 binding sites per subagent**. If there are 1-3 sites total, use a single subagent. If there are 10, use 4 subagents (3+3+3+1).
- Launch all batch subagents **in parallel** — do not run them sequentially.
- Every batch subagent must receive the **full sensitive-field list** from Phase 1, in addition to its own sites.
- **Phase 1 is purely structural**: list the sensitive fields and every wholesale binding site. Do not decide exploitability there.
- **Phase 2 decides one question**: can the request set a sensitive field on this model? Read the actual model definition and the actual allowlist or blocklist. Do not assume.
- **Update endpoints matter as much as create endpoints.** A DTO on `POST` does not protect a `PUT` / `PATCH` that binds the entity directly.
- **Blocklists are weak**: any sensitive field missing from a blocklist makes the site at least Likely Vulnerable. Fields added later are exposed silently.
- **Allowlists must be checked for content**: a `fields` / `permit` / `$fillable` / `[Bind]` list that includes `role` or `owner_id` is still vulnerable.
- **Server-side overwrite is a mitigation only on every path**: if `role` is reset on signup but not on profile update, the update path is vulnerable.
- **Ownership fields count**: letting the client set `owner_id`, `user_id`, or `tenant_id` allows planting or taking over objects across accounts, even when no privilege field is exposed.
- **Nested writes count**: relational or nested serializers can reach sensitive fields on related models.
- Stay in your lane: ID tampering is `idor`, endpoint authorization gaps are `missingauth`, pure price arithmetic flaws are `businesslogic`. Cross-reference when a finding overlaps, but report mass assignment only where binding is the cause.
- When in doubt, classify as "Needs Manual Review" rather than "Not Vulnerable". False negatives are worse than false positives in security assessment.
- Clean up intermediate files: delete `sast/massassignment-recon.md` and all `sast/massassignment-batch-*.md` files after the final `sast/massassignment-results.md` is written.
