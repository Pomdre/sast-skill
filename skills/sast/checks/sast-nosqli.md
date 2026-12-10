---
name: sast-nosqli
description: >-
  Detect NoSQL injection vulnerabilities in a codebase using a three-phase
  approach: recon (find NoSQL query sinks with dynamic filters, pipelines or
  scripts), batched verify (trace user input to those sinks in parallel
  subagents, 3 sinks each), and merge (consolidate batch results). Covers
  MongoDB operator injection, $where/JavaScript injection, Redis, Elasticsearch,
  CouchDB and DynamoDB. Requires sast/architecture.md (run sast-analysis first).
  Outputs findings to sast/nosqli-results.md. Use when asked to find NoSQL
  injection, MongoDB injection or query operator injection bugs.
---

# NoSQL Injection Detection

You are performing a focused security assessment to find NoSQL injection vulnerabilities in a codebase. This skill uses a three-phase approach with subagents: **recon** (find every NoSQL query sink that takes a dynamic filter, pipeline, command, or script), **batched verify** (trace whether user-supplied input can reach those sinks as an operator object or as query/script text, in parallel batches of 3), and **merge** (consolidate batch reports into one file).

**Prerequisites**: `sast/architecture.md` must exist. Run the analysis skill first if it doesn't.

---

## What is NoSQL Injection

NoSQL injection occurs when user-controlled input changes the structure or meaning of a query sent to a non-relational datastore. There are two main forms:

1. **Operator injection** (structure injection): the query is an object/document, and the attacker supplies an *object* where the developer expected a *scalar*. `{"password": {"$ne": null}}` matches any document with a password. This works because JSON bodies, `qs`-style bracket parsing (`password[$ne]=x`), and PHP array parameters (`password[$ne]=x`) all let an attacker deliver objects.
2. **Syntax / script injection**: user input is concatenated into a string that the database parses as a query or executes as a script — MongoDB `$where` / `$function` / `mapReduce` (server-side JavaScript), Redis Lua `EVAL`, Elasticsearch `query_string` and script fields, raw JSON bodies assembled by string concatenation.

The core pattern: *user input reaches a NoSQL query as an object with operator keys, or as text that is parsed as a query or script, without type enforcement or sanitization.*

### What NoSQL Injection IS

- A login or lookup filter built directly from request values: `db.users.findOne({username: req.body.username, password: req.body.password})` where the body can contain `{"$ne": null}` or `{"$gt": ""}`
- Query-string bracket parsing that produces objects: `?user[$ne]=x` parsed by `qs` (Express `extended: true`) or PHP into `['$ne' => 'x']`
- Passing a whole request object as the filter: `collection.find(request.json)`, `Model.find(req.query)`
- `$where` (or `$function`, `$accumulator`, `mapReduce`) with user input concatenated into the JavaScript string
- `$regex` built from user input (regex injection, data enumeration by prefix matching, ReDoS)
- Aggregation pipelines where the user controls stage names, operators, or `$lookup` / `$out` / `$merge` targets
- Second-order cases: a stored value later used as a filter object or script fragment
- Redis commands built by string concatenation (CRLF/protocol injection, extra arguments) and Lua `EVAL` scripts built with concatenated input
- Elasticsearch `query_string` / `script` / raw JSON bodies assembled from user input
- CouchDB Mango selectors and DynamoDB `FilterExpression` / `KeyConditionExpression` strings built from user input

### What NoSQL Injection is NOT

Do not flag these as NoSQL injection:

- **SQL databases** (MySQL, PostgreSQL, SQLite, MSSQL, Oracle): string-built SQL is **sqli**
- **GraphQL operation-document injection**: manipulating the GraphQL query itself, depth/batching abuse, introspection — that is **graphql**. (A resolver that passes a GraphQL argument straight into a MongoDB filter *is* NoSQL injection — flag it here.)
- **Server-side JavaScript `eval` / `Function` / `vm`** with user input outside a database query — that is **rce**
- **Binding whole request objects into a model for writes** (`new User(req.body)`, `Model.create(req.body)`, `findByIdAndUpdate(id, req.body)` used to set privileged fields like `isAdmin`) — that is **massassignment**. Flag here only when the object reaches a *filter/query* position or contains operator injection into an update (`$set`, `$inc` operators chosen by the attacker via a filter-like path).
- **IDOR**: changing an `_id` to read another user's document, where the value is still a plain scalar — that is **idor**
- **Missing authentication / authorization** on a query endpoint — **missingauth**
- **Business-logic abuse** (coupon reuse, race conditions) — **businesslogic**
- **SSRF** via a database connection string or URL option supplied by the user — **ssrf**
- **Hardcoded database credentials** — **hardcodedsecrets**
- **XSS** from stored documents rendered unescaped — **xss**
- Queries with fully hardcoded filters, or where every user value is cast to a scalar before use

### Patterns That Prevent NoSQL Injection

When you see these patterns, the code is likely **not vulnerable**:

**1. Explicit type coercion or type check on every user value placed in a filter**
```javascript
const username = String(req.body.username);
const password = String(req.body.password);
const user = await db.collection('users').findOne({ username });
```
```python
if not isinstance(username, str) or not isinstance(password, str):
    abort(400)
```

**2. Schema validation that rejects objects and arrays (zod, joi, ajv, pydantic, Bean Validation)**
```javascript
const schema = z.object({ username: z.string(), password: z.string() });
const { username, password } = schema.parse(req.body);
```

**3. Sanitizers that strip `$`-prefixed and dotted keys**
```javascript
const mongoSanitize = require('express-mongo-sanitize');
app.use(mongoSanitize());                 // strips $ and . keys from body, query, params
const clean = require('mongo-sanitize')(req.body.username);
```
> `express-mongo-sanitize` only protects routes mounted **after** it, and a `replaceWith`/`allowDots` misconfiguration can weaken it. Verify the middleware order.

**4. Mongoose `sanitizeFilter`**
```javascript
mongoose.set('sanitizeFilter', true);          // wraps operator objects in $eq
Model.find({ user: req.body.user }, null, { sanitizeFilter: true });
```
> `strictQuery` only drops unknown fields; it does **not** stop `{"$ne": null}` on a known field by itself. Mongoose schema typing is **not** a mitigation either: on a `String` path, `{"$ne": null}` and `{"$gt": ""}` are treated as query operators and only the operand is cast, so the injection works. Do not treat `strictQuery` or the schema type as a mitigation.

**5. Parameterized / typed APIs, no script execution**
- Spring Data derived queries (`findByUsername(String username)`) and `@Query` with `?0` placeholders bound as values
- DynamoDB `ExpressionAttributeValues` / `ExpressionAttributeNames` with a fixed expression string
- Redis client methods with separate arguments (`client.get(key)`) and Lua `EVAL` with user data passed in `KEYS`/`ARGV`, never concatenated into the script
- Elasticsearch query DSL built with typed client builders, or `match` / `term` queries with the value as a JSON string field

**6. Allowlisting of operators, fields, and sort keys**
```javascript
const ALLOWED_SORT = new Set(['name', 'createdAt']);
if (!ALLOWED_SORT.has(req.query.sort)) return res.sendStatus(400);
```

**7. Escaping user text used inside `$regex`**
```javascript
const escaped = input.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
db.collection('users').find({ name: { $regex: '^' + escaped } });
```

---

## Vulnerable vs. Secure Examples

### Node.js — MongoDB driver / Mongoose operator injection

```javascript
// VULNERABLE: values may be objects. POST {"username":"admin","password":{"$ne":null}}
// matches the admin document without knowing the password -> authentication bypass
app.post('/login', async (req, res) => {
  const user = await db.collection('users').findOne({
    username: req.body.username,
    password: req.body.password,
  });
  if (user) return res.json({ token: sign(user) });
  res.sendStatus(401);
});

// VULNERABLE: Mongoose with a Mixed / untyped path or a whole-query object
const docs = await Model.find(req.query);              // ?role[$ne]=user, ?$where=...
const user = await User.findOne({ email: req.body.email, resetToken: req.body.token });
// {"token": {"$gt": ""}} matches any non-empty token -> account takeover

// SECURE: scalar enforcement
app.post('/login', async (req, res) => {
  const username = String(req.body.username);
  const password = String(req.body.password);
  const user = await db.collection('users').findOne({ username });
  if (user && await bcrypt.compare(password, user.passwordHash)) { /* ... */ }
});

// SECURE: Mongoose sanitizeFilter
mongoose.set('sanitizeFilter', true);
```

### Node.js — `qs` bracket parsing (Express `extended: true`)

```javascript
// Express: app.use(express.urlencoded({ extended: true }))  // uses qs
// GET /users?user[$ne]=x  ->  req.query.user === { '$ne': 'x' }
// Default Express query parser is also qs ("extended"), so req.query is affected even without the line above.

// VULNERABLE
app.get('/users', async (req, res) => {
  res.json(await db.collection('users').find({ user: req.query.user }).toArray());
});

// SECURE: cast to string, or use express-mongo-sanitize / schema validation
const user = typeof req.query.user === 'string' ? req.query.user : '';
```

### Node.js — `$where`, `mapReduce`, `$function`, `$accumulator`

```javascript
// VULNERABLE: user input concatenated into server-side JavaScript
db.collection('items').find({ $where: "this.owner == '" + req.query.owner + "'" });
// owner=' || '1'=='1   -> returns everything;  owner='; sleep(5000); '  -> time-based blind

// VULNERABLE: user-controlled function body in aggregation
db.collection('items').aggregate([
  { $match: { $expr: { $function: { body: req.body.fn, args: [], lang: 'js' } } } }
]);

// VULNERABLE: mapReduce with user-built map/reduce strings
db.collection('orders').mapReduce(req.body.map, req.body.reduce, { out: { inline: 1 } });

// SECURE: express the condition with ordinary operators and typed values
db.collection('items').find({ owner: String(req.query.owner) });
```

> `$where`, `$function`, `$accumulator`, and `mapReduce` execute JavaScript on the database server. Even with no user input, flag them in recon; in Phase 2 only user influence matters. Many deployments (Atlas free tier, `--noscripting`) disable them, but do not assume that.

### Node.js — `$regex` from user input

```javascript
// VULNERABLE: attacker supplies the pattern
db.collection('users').find({ name: { $regex: req.query.q } });
// q=^a, q=^ab, ... enumerates values; q=(a+)+$ against a long field causes ReDoS

// VULNERABLE: operator object supplied directly
db.collection('users').find({ name: req.query.q });   // ?q[$regex]=^adm

// SECURE: escape the input, anchor it, and cap the length
const q = String(req.query.q).slice(0, 64).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
db.collection('users').find({ name: { $regex: '^' + q, $options: 'i' } });
```

### Node.js — aggregation pipelines built from user input

```javascript
// VULNERABLE: attacker controls stages; can add $lookup into other collections,
// $match on hidden fields, $out/$merge to write data
const pipeline = JSON.parse(req.query.pipeline);
db.collection('orders').aggregate(pipeline);

// VULNERABLE: user value injected into a stage as an object
db.collection('orders').aggregate([
  { $match: { status: req.body.status } },   // {"$ne": "x"} widens the match
  { $group: { _id: '$' + req.body.groupBy, total: { $sum: '$amount' } } }  // field-path injection
]);

// SECURE: fixed pipeline shape, scalar values, allowlisted field names
const GROUPABLE = new Set(['status', 'region']);
if (!GROUPABLE.has(req.body.groupBy)) return res.sendStatus(400);
db.collection('orders').aggregate([
  { $match: { status: String(req.body.status) } },
  { $group: { _id: '$' + req.body.groupBy, total: { $sum: '$amount' } } }
]);
```

### Python — PyMongo

```python
# VULNERABLE: JSON body values can be dicts. {"user": "admin", "pass": {"$ne": None}}
@app.route('/login', methods=['POST'])
def login():
    user = db.users.find_one({"user": request.json["user"], "pass": request.json["pass"]})
    ...

# VULNERABLE: whole request body used as the filter
docs = list(db.items.find(request.json))

# VULNERABLE: $where with string formatting
db.items.find({"$where": "this.owner == '%s'" % request.args["owner"]})

# SECURE: type check before building the filter
user = request.json.get("user")
pw = request.json.get("pass")
if not isinstance(user, str) or not isinstance(pw, str):
    abort(400)
doc = db.users.find_one({"user": user})
```

> Flask `request.form` / `request.args` values are always strings (no bracket parsing), so form/query input is safe from *operator* injection in Flask and Django. `request.json`, DRF `request.data` for JSON content, FastAPI/pydantic models typed as `dict`/`Any`, and Mongoengine `**request.json` expansion (`Model.objects(**request.json)`) are the risky sources. Pydantic fields typed `str` reject dicts and are an effective mitigation.

### PHP — MongoDB library

```php
// VULNERABLE: PHP parses user[$ne]=x into ['$ne' => 'x'] for $_GET / $_POST
$user = $collection->findOne([
    'user' => $_GET['user'],
    'pass' => $_GET['pass'],
]);
// GET /login?user=admin&pass[$ne]=x  -> authentication bypass

// VULNERABLE: $where with concatenation
$collection->find(['$where' => "this.owner == '" . $_GET['owner'] . "'"]);

// SECURE: cast to string (arrays cannot become strings silently; reject them first)
if (!is_string($_GET['user']) || !is_string($_GET['pass'])) { http_response_code(400); exit; }
$user = $collection->findOne(['user' => (string)$_GET['user']]);
```

### Java — Spring Data MongoDB / driver

```java
// VULNERABLE: concatenated JSON parsed into a query
String json = "{ 'username': '" + username + "', 'role': 'user' }";
Query q = new BasicQuery(json);
mongoTemplate.find(q, User.class);
// username = "admin', $or: [ {}, { 'x': '" -> injected clause

// VULNERABLE: Document.parse of concatenated or user-supplied JSON
Document filter = Document.parse(request.getParameter("filter"));
collection.find(filter);

// VULNERABLE: @Query with SpEL concatenation / expression evaluated from user input
@Query("{ 'name': ?#{ '\\'' + [0] + '\\'' } }")   // string-built in SpEL
List<User> byName(String name);

// VULNERABLE: whole map from request body as filter
collection.find(new Document(requestBodyMap));

// SECURE: derived queries and placeholder binding
List<User> findByUsername(String username);
@Query("{ 'username': ?0 }")
List<User> byUsername(String username);

// SECURE: typed Criteria
mongoTemplate.find(Query.query(Criteria.where("username").is(username)), User.class);
```

> With `@RequestBody Map<String,Object>` or `JsonNode`, values can be nested objects. With a typed DTO (`String username`), Jackson rejects objects and the sink is safe.

### Go — mongo-go-driver

```go
// VULNERABLE: filter built from decoded JSON, values may be map[string]interface{}
var body map[string]interface{}
json.NewDecoder(r.Body).Decode(&body)
filter := bson.M{"username": body["username"], "password": body["password"]}
err := coll.FindOne(ctx, filter).Decode(&user)
// {"password": {"$ne": null}} -> bypass

// VULNERABLE: entire decoded map used as the filter
coll.Find(ctx, body)

// VULNERABLE: bson.UnmarshalExtJSON of concatenated string
bson.UnmarshalExtJSON([]byte(`{"owner":"`+owner+`"}`), true, &filter)

// SECURE: decode into a typed struct (string fields reject objects)
var body struct {
    Username string `json:"username"`
    Password string `json:"password"`
}
json.NewDecoder(r.Body).Decode(&body)
coll.FindOne(ctx, bson.M{"username": body.Username})
```

### C# — MongoDB.Driver

```csharp
// VULNERABLE: BsonDocument.Parse with concatenated input
var filter = BsonDocument.Parse("{ username: '" + username + "', active: true }");
collection.Find(filter).FirstOrDefault();

// VULNERABLE: untyped body deserialized into BsonDocument / BsonValue
var filter = new BsonDocument("username", BsonValue.Create(body["username"]));

// VULNERABLE: $where string
var filter = new BsonDocument("$where", "this.owner == '" + owner + "'");

// SECURE: typed builders with scalar values
var filter = Builders<User>.Filter.Eq(u => u.Username, username);
collection.Find(filter).FirstOrDefault();
```

### Redis

```javascript
// VULNERABLE: raw command string built from user input (node-redis sendCommand / ioredis call)
client.sendCommand(('GET ' + req.query.key).split(' '));   // extra args or a different command
redis.call(req.query.cmd, ...req.query.args);               // user selects the command

// VULNERABLE: Lua script built by concatenation
client.eval("return redis.call('get', '" + req.query.key + "')", 0);
// key = x') redis.call('flushall') --   -> arbitrary Redis commands

// VULNERABLE: key built from user input lets the attacker read or overwrite other namespaces
client.get('session:' + req.query.id);     // id=../admin or id=other-user  (also IDOR if no ownership check)

// SECURE: fixed script, user data passed through KEYS / ARGV
client.eval("return redis.call('get', KEYS[1])", { keys: [String(req.query.key)] });
```

> Flag Redis only when the user influences the **command name, additional arguments, or script text**. Plain `GET`/`SET` with a user-chosen key is at most IDOR/key-namespace abuse — note it but do not classify it as injection unless a delimiter or command can be injected.

### Elasticsearch / OpenSearch

```python
# VULNERABLE: query_string passes user text through Lucene syntax (field:value, wildcards, ranges, regex)
es.search(index="docs", body={"query": {"query_string": {"query": request.args["q"]}}})
# q=*  or  q=secret_field:* or leading-wildcard / regex DoS;  also bypasses per-field restrictions

# VULNERABLE: raw JSON body assembled by string concatenation
body = '{"query": {"match": {"owner": "' + owner + '"}}}'
es.search(index="docs", body=body)
# owner = x"}}, "size": 10000, "_source": ["*"], "query": {"match_all": {} } //

# VULNERABLE: script / script_fields / runtime_mappings with user input
body = {"script_fields": {"f": {"script": {"source": request.json["expr"]}}}}

# VULNERABLE: user-controlled index name or whole request body (search across all indices, _all)
es.search(index=request.args["index"], body=request.json)

# SECURE: structured DSL with the value as a JSON string, fixed index, allowlisted fields
es.search(index="docs", body={"query": {"match": {"owner": str(owner)}}})
```

### CouchDB (Mango selectors)

```javascript
// VULNERABLE: operator injection in a Mango selector, same shape as MongoDB
db.find({ selector: { user: req.body.user, pass: req.body.pass } });
// {"pass": {"$gt": null}} -> bypass;  also "$regex"
// VULNERABLE: whole selector from the request
db.find({ selector: req.body.selector });
// SECURE: String() cast on each value, fixed field set
```

### DynamoDB

```javascript
// VULNERABLE: user input concatenated into the expression string
docClient.query({
  TableName: 'orders',
  KeyConditionExpression: 'customerId = :c',
  FilterExpression: 'status = ' + req.query.status,        // or "contains(" + field + ", :v)"
  ExpressionAttributeValues: { ':c': customerId },
});
// VULNERABLE: user-controlled attribute name placed in the expression or ExpressionAttributeNames mapping
// SECURE: fixed expression text; every user value in ExpressionAttributeValues; names from an allowlist
FilterExpression: '#s = :s', ExpressionAttributeNames: { '#s': 'status' }, ExpressionAttributeValues: { ':s': String(status) }
```

> DynamoDB is hard to inject with *values* because the SDK types them. The realistic bugs are concatenated expressions, user-chosen attribute names, and PartiQL (`ExecuteStatement`) strings built by concatenation.

---

## Execution

This skill runs in three phases using subagents. Pass the contents of `sast/architecture.md` to all subagents as context.

### Phase 1: Find All NoSQL Query Sinks

Launch a subagent with the following instructions:

> **Goal**: Find every location in the codebase where the application sends a query, command, pipeline, or script to a NoSQL datastore and any part of the filter, pipeline, command, or script is dynamic (a variable, expression, or assembled string) rather than fully hardcoded. Write results to `sast/nosqli-recon.md`.
>
> **Context**: You will be given the project's architecture summary. Use it to identify which NoSQL stores are in use (MongoDB, Redis, Elasticsearch/OpenSearch, CouchDB, DynamoDB, Firestore, Cassandra/CQL, etc.), which drivers or ODMs wrap them, and how the framework parses request bodies and query strings (e.g., Express `urlencoded({extended: true})`, the default `qs` query parser, PHP array parameters).
>
> **What to search for — NoSQL query sinks**:
>
> You are looking for any query/command call where the filter, document, pipeline, command, or script is not a hardcoded literal. You are not yet tracing whether the value is user-controlled; that is Phase 2's job. Also record body-parser / query-parser configuration that affects whether objects can be delivered (note it in the summary).
>
> 1. **MongoDB (Node.js driver and Mongoose)**:
>    - `find`, `findOne`, `findOneAndUpdate`, `findOneAndDelete`, `findOneAndReplace`, `findById` (when the id is an object), `updateOne`, `updateMany`, `replaceOne`, `deleteOne`, `deleteMany`, `countDocuments`, `distinct`, `exists`, `aggregate`, `bulkWrite`, `watch`
>    - Mongoose: `Model.find/findOne/where/$where/countDocuments/...` with a non-literal filter, `Model.where(req.query)`, `.populate({match: ...})`, `.sort(userValue)`, `.select(userValue)`
>    - `$where`, `$function`, `$accumulator`, `mapReduce`, `db.eval`, `collection.group` anywhere in the code
>    - `$regex` / `new RegExp(...)` used inside a filter
>    - Global config: `mongoose.set('sanitizeFilter', ...)`, `strictQuery`, `express-mongo-sanitize`, `mongo-sanitize`
>
> 2. **MongoDB (Python)** — PyMongo, Motor, MongoEngine, Beanie, ODMantic:
>    - `find`, `find_one`, `update_one/many`, `delete_one/many`, `aggregate`, `count_documents`, `distinct`, `find_one_and_*` with a non-literal filter
>    - `Model.objects(**kwargs)`, `Model.objects.filter(**kwargs)`, `raw({...})`, `__raw__`
>    - `"$where"`, `map_reduce`, `eval`
>
> 3. **MongoDB (PHP)**: `$collection->find(...)`, `findOne`, `updateOne`, `deleteMany`, `aggregate`, `Jenssegers` / Laravel MongoDB `where`, `whereRaw`, `raw(function ...)`; legacy `MongoCollection::find`
>
> 4. **MongoDB (Java/Kotlin)**: `MongoTemplate.find(new BasicQuery(...))`, `Document.parse(...)`, `BasicDBObject.parse(...)`, `BsonDocument.parse(...)`, `new Document(map)`, `@Query` annotations with SpEL (`?#{...}`), `@Aggregation`, `MongoCollection.find(...)` with map-derived filters, `Criteria.where(...).is(map)`
>
> 5. **MongoDB (Go)**: `bson.M{...}` / `bson.D{...}` / `bson.A{...}` built from `map[string]interface{}` or decoded JSON, `bson.UnmarshalExtJSON`, `coll.Find/FindOne/UpdateOne/DeleteMany/Aggregate` with non-literal arguments
>
> 6. **MongoDB (C#/.NET)**: `BsonDocument.Parse(...)`, `FilterDefinition<T>` built from a JSON string, `new BsonDocument(...)` from request values, `Builders<T>.Filter.Where` with dynamic expressions, `$where` strings
>
> 7. **MongoDB (Ruby)**: Mongoid `Model.where(params[...])`, `Model.where(hash)`, `.find_by(hash)`, `Model.collection.find(...)`, raw `$where`
>
> 8. **Redis**: `sendCommand`, `call(...)`, `execute_command`, `eval` / `evalsha` / `EVAL` / `redis.call` / `redis.pcall`, `script load`, `Redis::command`, raw socket writes to a Redis port, key patterns used with `KEYS`/`SCAN MATCH`, and command names or arguments assembled from strings
>
> 9. **Elasticsearch / OpenSearch**: `search`, `msearch`, `count`, `delete_by_query`, `update_by_query`, `scroll`, with `query_string`, `simple_query_string`, `script`, `script_fields`, `runtime_mappings`, `painless`, raw string/JSON bodies, or a dynamic `index` parameter; raw REST calls to `_search`, `_msearch`, `_delete_by_query`, `_update_by_query`
>
> 10. **CouchDB**: `db.find({selector: ...})`, `_find`, Mango selectors, `nano` `view` with dynamic keys, `_design` view/`map` functions built from strings
>
> 11. **DynamoDB**: `query`, `scan`, `updateItem`, `deleteItem`, `batchGet`, `ExecuteStatement` / PartiQL with `FilterExpression`, `KeyConditionExpression`, `ConditionExpression`, `UpdateExpression`, `ProjectionExpression`, `ExpressionAttributeNames` built from strings or user-chosen names
>
> 12. **Other document / key-value / wide-column stores**: Firestore `where(field, op, value)` with user-chosen field or operator, Couchbase N1QL (`cluster.query(...)` string concat, which is SQL-like and also covered here), Cassandra CQL string concatenation (CQL is SQL-like; flag here if sqli does not already cover it), Neo4j Cypher string concatenation (graph query injection), RethinkDB `r.js(...)`, ArangoDB AQL string concatenation, memcached key building
>
> **What to skip** (do not flag):
> - Calls where the filter/pipeline/script is a fully hardcoded literal with no dynamic values
> - SQL database calls (those belong to the sqli check)
> - Connection setup that takes only a hardcoded or environment-sourced URI
>
> **Output format** — write to `sast/nosqli-recon.md`:
>
> ```markdown
> # NoSQL Injection Recon: [Project Name]
>
> ## Summary
> Found [N] NoSQL query sinks with a dynamic filter, pipeline, command, or script.
> Datastores / drivers: [MongoDB (mongoose), Redis (ioredis), ...]
> Body / query parsing: [e.g., express.json(), urlencoded extended: true, default qs query parser; global sanitizers found or "none found"]
>
> ## NoSQL Query Sinks
>
> ### 1. [Descriptive name — e.g., "User lookup in login handler"]
> - **File**: `path/to/file.ext` (lines X-Y)
> - **Function / endpoint**: [function name or route]
> - **Datastore / driver**: [MongoDB native driver / Mongoose / PyMongo / Redis / Elasticsearch / ...]
> - **Sink type**: [filter object / aggregation pipeline / $where script / regex / Lua script / raw JSON body / expression string]
> - **Dynamic part**: `var_name` or expression — [brief note, e.g., "password taken from req.body" or "pipeline parsed from JSON string"]
> - **Code snippet**:
>   ```
>   [the query call and the lines immediately before it that build the filter]
>   ```
>
> [Repeat for each sink]
> ```

### After Phase 1: Check for Candidates Before Proceeding

After Phase 1 completes, read `sast/nosqli-recon.md`. If the recon found **zero NoSQL query sinks** (the summary reports "Found 0" or the "NoSQL Query Sinks" section is empty or absent), **skip Phase 2 and Phase 3 entirely**. Instead, write the following content to `sast/nosqli-results.md` and stop:

```markdown
# NoSQL Injection Analysis Results

No vulnerabilities found.
```

Only proceed to Phase 2 if Phase 1 found at least one NoSQL query sink.

### Phase 2: Verify — Trace User Input to NoSQL Sinks (Batched)

After Phase 1 completes, read `sast/nosqli-recon.md` and split the sinks into **batches of up to 3 sinks each**. Launch **one subagent per batch in parallel**. Each subagent traces taint only for its assigned sinks and writes results to its own batch file.

**Batching procedure** (you, the orchestrator, do this — not a subagent):

1. Read `sast/nosqli-recon.md` and count the numbered sink sections (### 1., ### 2., etc.) under "NoSQL Query Sinks".
2. Divide them into batches of up to 3. For example, 8 sinks → 3 batches (1-3, 4-6, 7-8).
3. For each batch, extract the full text of those sink sections from the recon file, plus the "Body / query parsing" line from the recon summary.
4. Launch all batch subagents **in parallel**, passing each one only its assigned sinks.
5. Each subagent writes to `sast/nosqli-batch-N.md` where N is the 1-based batch number.
6. Identify the project's primary language/framework and datastore from `sast/architecture.md` and select **only the matching examples** from the "Vulnerable vs. Secure Examples" section above. For example, if the project uses Node.js with Mongoose, include only the Node.js examples. Include these selected examples in each subagent's instructions where indicated by `[TECH-STACK EXAMPLES]` below.

Give each batch subagent the following instructions (substitute the batch-specific values):

> **Goal**: For each assigned NoSQL query sink, determine whether a user-supplied value can alter the query — either by arriving as an object containing operators where a scalar is expected, or by being injected into a string that the datastore parses as a query, pipeline, or script. Our goal is to find NoSQL injection vulnerabilities. Write results to `sast/nosqli-batch-[N].md`.
>
> **Your assigned NoSQL query sinks** (from the recon phase):
>
> [Paste the full text of the assigned sink sections here, preserving the original numbering, plus the "Body / query parsing" summary line]
>
> **Context**: You will be given the project's architecture summary. Use it to understand entry points, middleware, body and query parsers, and how data flows through the application.
>
> **NoSQL injection reference — what to look for**:
>
> NoSQL injection occurs when user input changes the structure of a NoSQL query (operator injection) or is parsed as query/script text (syntax injection), without type enforcement or sanitization.
>
> **What NoSQL injection is NOT** — do not flag these as NoSQL injection:
> - **SQL injection** against relational databases — belongs to sqli
> - **GraphQL operation-document injection** — belongs to graphql (but a resolver argument flowing into a Mongo filter IS NoSQL injection)
> - **Server-side `eval` outside a DB query** — belongs to rce
> - **Whole-object binding for writes** (setting `isAdmin` via `Model.create(req.body)`) — belongs to massassignment
> - **IDOR** with a plain scalar id — belongs to idor
>
> **For each sink, answer the key question: can the attacker make the value an object/operator rather than a scalar, or inject into a string that is parsed as a query or script?**
>
> Trace each dynamic part of the filter/pipeline/command/script backwards to its origin:
>
> 1. **Direct user input** that can carry an object:
>    - JSON bodies: `req.body.x` (`express.json()`), `request.json[...]`, `request.get_json()`, `@RequestBody Map<String,Object>`, `json.Decode` into `map[string]interface{}`, `JsonNode`, `$request->json()`
>    - URL-encoded bodies and query strings with bracket parsing: `req.query.x` / `req.body.x` under `qs` (`extended: true`, and the Express default query parser), PHP `$_GET` / `$_POST` / `$_REQUEST` arrays (`x[$ne]=1`), Rails `params[:x]` (nested hashes), Laravel `$request->input()`
>    - GraphQL resolver arguments typed as `JSON` / `Object` / custom scalars
>    - Path parameters and headers (these are strings, usually safe from operator injection but fine for syntax injection into `$where`, regex, or scripts)
>    - Cookies and JWT claims that are decoded from attacker-controllable sources
>
> 2. **Direct user input that is always a string** (Flask/Django `request.args` / `request.form`, Go `r.URL.Query().Get`, typed DTO fields): operator injection is NOT possible, but syntax injection is (`$where`, `$regex`, Lua, `query_string`, concatenated JSON or expressions).
>
> 3. **Indirect / stored input**: values saved from user input and later used in a filter, or filters/pipelines stored in the database and executed later (second-order).
>
> 4. **Server-side value**: config, constants, session-derived values set by the server — NOT exploitable.
>
> **For each sink, also check for mitigations**:
> - **Explicit type cast / check** applied to every user value in the filter (`String(x)`, `x.toString()`, `isinstance(x, str)`, `is_string`, `(string)` after an `is_string` check, `typeof x === 'string'`). Effective. Mark Not Vulnerable for operator injection; still check remaining syntax-injection risks.
> - **Schema validation rejecting objects** (zod `z.string()`, joi `Joi.string()`, ajv `type: string`, pydantic `str`, Bean Validation on a typed DTO, Go typed struct). Effective if it runs on this route before the query and its parsed output (not the raw body) is used.
> - **Sanitizer stripping `$` keys** (`express-mongo-sanitize`, `mongo-sanitize`, custom key stripper): effective if mounted before the route and applied to the source in use (body, query, params). Check middleware order and `replaceWith` / `allowDots` options.
> - **Mongoose `sanitizeFilter: true`** (global or per-query): effective against operator injection. `strictQuery` alone is NOT a mitigation, and neither is the Mongoose schema type of the field: query filters keep operator objects (`{"$ne": null}`) on `String` paths and only cast their operands. `sanitizeFilter` does not cover `$where`, `$regex` from user strings, or aggregation pipelines.
> - **Allowlist of operators, field names, sort keys, and index names**: effective for those parts.
> - **Escaped regex input**: effective for `$regex`; unescaped input is regex injection (enumeration, ReDoS).
> - **Placeholders / bound parameters** (Spring `?0`, DynamoDB `ExpressionAttributeValues`, Redis `KEYS`/`ARGV`): effective for the value positions they cover.
> - **Authentication gating alone** is not a mitigation: a logged-in attacker can still inject operators (data exposure across tenants, role bypass) — note the reduced exposure but still classify as vulnerable.
>
> **Special attention — authentication and token lookups**: if the sink is a login, password reset, API-key, session, or token query (`findOne({user, pass})`, `findOne({resetToken})`, `findOne({apiKey})`), operator injection (`{"$ne": null}`, `{"$gt": ""}`, `{"$regex": ".*"}`) is an **authentication bypass or account takeover**. State this in Impact and rate it highest.
>
> **Vulnerable vs. secure examples for this project's tech stack**:
>
> [TECH-STACK EXAMPLES]
>
> **Classification**:
> - **Vulnerable**: User input demonstrably reaches the sink as an object able to carry operators, or is concatenated into query/script text, with no effective mitigation.
> - **Likely Vulnerable**: User input probably reaches the sink (indirect flow, stored data, helper functions, partial construction), or only weak mitigation is present (for example `strictQuery` only, a sanitizer that covers `body` but not `query`, a blocklist of a few operators, unescaped regex with a length cap only).
> - **Not Vulnerable**: The values are server-side, OR every user value is type-enforced/validated as a scalar, OR an effective sanitizer or `sanitizeFilter` covers the source, OR the query is parameterized.
> - **Needs Manual Review**: Cannot determine the value's origin or type with confidence (opaque helpers, dynamic dispatch, complex middleware chains).
>
> **Output format** — write to `sast/nosqli-batch-[N].md`:
>
> ```markdown
> # NoSQL Injection Batch [N] Results
>
> ## Findings
>
> ### [VULNERABLE] Descriptive name
> - **File**: `path/to/file.ext` (lines X-Y)
> - **Endpoint / function**: [route or function name]
> - **Issue**: [e.g., "req.body.password flows into findOne filter as an unvalidated value; JSON body allows {\"$ne\": null}"]
> - **Taint trace**: [Step-by-step from entry point to the sink — e.g., "POST /login → express.json() → req.body.password → {username, password} filter → users.findOne(filter)"]
> - **Impact**: [What an attacker can do — authentication bypass / account takeover for login or token queries, data exfiltration via operators or regex enumeration, cross-tenant reads, denial of service via ReDoS or $where, arbitrary JavaScript execution on the database server for $where / mapReduce / $function, writes via $out / $merge]
> - **Mitigation present**: [None / partial — explain why it is insufficient]
> - **Remediation**: [Cast to string or validate with a schema that rejects objects, enable `sanitizeFilter` / `express-mongo-sanitize`, remove `$where` and use native operators, escape regex input, allowlist pipeline fields, bind parameters]
> - **Dynamic Test**:
>   ```
>   [curl command or payload to confirm the finding.
>    Show the parameter, payload, and what to look for.
>    JSON operator injection:
>      curl -X POST https://app.example.com/login -H 'Content-Type: application/json' \
>        -d '{"username":"admin","password":{"$ne":null}}'
>    URL-encoded bracket variant (qs / PHP):
>      curl -X POST https://app.example.com/login -d 'username=admin&password[$ne]=x'
>      curl 'https://app.example.com/users?user[$ne]=x'
>    $where / syntax injection:
>      curl 'https://app.example.com/items?owner=%27%20%7C%7C%20%271%27%3D%3D%271'
>    Look for: a successful login or token without the real password, more records than expected,
>    or a response-time difference.]
>   ```
>
> ### [LIKELY VULNERABLE] Descriptive name
> - **File**: `path/to/file.ext` (lines X-Y)
> - **Endpoint / function**: [route or function name]
> - **Issue**: [e.g., "Query string value reaches the filter; sanitizer is mounted only for req.body" or "Stored filter fragment later parsed with Document.parse"]
> - **Taint trace**: [Best-effort trace with the uncertain or partial-control step identified]
> - **Concern**: [Why it's still a risk — e.g., "strictQuery does not block operator objects on known fields" or "express-mongo-sanitize is registered after this route"]
> - **Remediation**: [Cast/validate scalars, correct middleware order, enable sanitizeFilter]
> - **Dynamic Test**:
>   ```
>   [payload to attempt — JSON operator body or bracket query string, as above]
>   ```
>
> ### [NOT VULNERABLE] Descriptive name
> - **File**: `path/to/file.ext` (lines X-Y)
> - **Endpoint / function**: [route or function name]
> - **Reason**: [e.g., "Both values wrapped in String() before the query" or "zod schema enforces z.string() and the parsed result is used"]
>
> ### [NEEDS MANUAL REVIEW] Descriptive name
> - **File**: `path/to/file.ext` (lines X-Y)
> - **Endpoint / function**: [route or function name]
> - **Uncertainty**: [Why the value's origin or type could not be determined]
> - **Suggestion**: [What to trace manually — e.g., "Follow `buildFilter()` in helpers.js to see whether operator keys are stripped"]
> ```

### Phase 3: Merge — Consolidate Batch Results

After **all** Phase 2 batch subagents complete, read every `sast/nosqli-batch-*.md` file and merge them into a single `sast/nosqli-results.md`. You (the orchestrator) do this directly — no subagent needed.

**Merge procedure**:

1. Read all `sast/nosqli-batch-1.md`, `sast/nosqli-batch-2.md`, ... files.
2. Collect all findings from each batch file and combine them into one list, preserving the original classification and all detail fields.
3. Count totals across all batches for the executive summary (total sinks analyzed equals the number from recon / sum of assigned sinks).
4. Write the merged report to `sast/nosqli-results.md` using this format:

```markdown
# NoSQL Injection Analysis Results: [Project Name]

## Executive Summary
- NoSQL query sinks analyzed: [total across all batches]
- Vulnerable: [N]
- Likely Vulnerable: [N]
- Not Vulnerable: [N]
- Needs Manual Review: [N]

## Findings

[All findings from all batches, grouped by classification:
 VULNERABLE first, then LIKELY VULNERABLE, then NEEDS MANUAL REVIEW, then NOT VULNERABLE.
 Preserve every field from the batch results exactly as written.]
```

5. After writing `sast/nosqli-results.md`, **delete all intermediate batch files** (`sast/nosqli-batch-*.md`).

---

## Important Reminders

- Read `sast/architecture.md` and pass its content to all subagents as context.
- Phase 2 must run AFTER Phase 1 completes — it depends on the recon output.
- Phase 3 must run AFTER all Phase 2 batches complete — it depends on all batch outputs.
- Batch size is **3 NoSQL query sinks per subagent**. If there are 1-3 sinks total, use a single subagent. If there are 10, use 4 subagents (3+3+3+1).
- Launch all batch subagents **in parallel** — do not run them sequentially.
- Each batch subagent receives only its assigned sinks' text from the recon file, not the entire recon file. This keeps each subagent's context small and focused.
- **Phase 1 is purely structural**: flag any NoSQL sink where the filter, pipeline, command, or script is dynamic, regardless of whether user input flows there. Do not attempt to trace user input in Phase 1 — that is Phase 2's job.
- **Phase 2 is purely taint and type analysis**: the key question is whether the attacker can make the value an object/operator instead of a scalar, or inject into text that is parsed as a query or script. Check the body parser and query parser: JSON bodies and `qs`/PHP bracket parsing deliver objects; Flask/Django/Go form and query values are always strings.
- **Operator injection needs an object**: if a value is provably a string at the sink (explicit cast, typed DTO, request validation schema), operator injection is not possible. A Mongoose/ODM model schema type on the queried field does NOT count: ODM query filters accept operator objects on typed fields. Do not report it, but still check the same sink for `$regex`, `$where`, and concatenation risks.
- **Login and token queries are authentication bypass**: operator injection into a login, reset-token, API-key, or session lookup lets the attacker authenticate as another user without credentials. State this plainly in Impact and treat it as the highest priority.
- **`strictQuery` is not a sanitizer**: it drops unknown fields only. Only `sanitizeFilter`, `express-mongo-sanitize`/`mongo-sanitize`, explicit type enforcement, or schema validation that rejects objects count as mitigations.
- **Middleware order matters**: a sanitizer or validator mounted after the route, or covering only `req.body` while the query uses `req.query`, does not protect the sink.
- **`$where`, `$function`, `$accumulator`, and `mapReduce` are code execution on the database**: any user influence is at least Likely Vulnerable, even when only a fragment of the script is controlled.
- **`$regex` from user input is a finding**: unescaped input allows data enumeration and ReDoS. Escaping plus anchoring plus a length cap makes it Not Vulnerable.
- **Whole-object filters are red flags**: `find(req.body)`, `find(req.query)`, `find(request.json)`, `Model.objects(**request.json)` are Vulnerable unless a sanitizer is demonstrably in front of them.
- **Stored values are tainted**: if user input is stored and later used as a filter, pipeline, or script fragment, trace the write path and treat missing validation at write time as a finding.
- **Do not duplicate other checks**: SQL stores are sqli, GraphQL document abuse is graphql, `eval` outside a database call is rce, whole-object writes are massassignment. Redis keys chosen by the user without any injectable delimiter are an IDOR concern, not NoSQL injection.
- When in doubt, classify as "Needs Manual Review" rather than "Not Vulnerable". False negatives are worse than false positives in security assessment.
- Clean up intermediate files: delete `sast/nosqli-recon.md` and all `sast/nosqli-batch-*.md` files after the final `sast/nosqli-results.md` is written.
