# Python from zero, using Mellyn

This plan takes you from no Python to reading Mellyn's authorizer and building a small airlock of your own, then to
explaining and changing Mellyn's code while an interviewer asks why.
Every lesson teaches a language feature through code that is already in this repository.

- **Size:** 22 lessons of roughly 60 to 90 minutes. At three a week, that is about two months. Eight interview practice
  sessions follow.
- **Order:** each lesson uses only what earlier ones covered, so do them in sequence.
- **You need:** this repository, a terminal and a text editor. You do not need any prior programming.

## How each lesson works

| Part | What you do |
| --- | --- |
| **Learn** | Try each item in the Python prompt until it stops surprising you. |
| **Read** | Open the linked Mellyn lines and explain them aloud. Ignore anything the lesson does not mention. |
| **Build** | Write the exercise yourself, in your own file. |
| **Done when** | Check your result against the stated outcome before moving on. |

Type the exercises by hand. If you ask an AI for help, ask for a hint or a review, not the solution.
A prompt that works: *"I'm on Lesson 5 of learning/PYTHON_LESSON_PLAN.md. Teach it to me one step at a time, quiz me,
and don't write the exercise for me."*

## Setup (once)

Open PowerShell in the repository's main folder. If there is no `.venv` folder yet, create it and install Mellyn into it:

```powershell
py -3.12 -m venv .venv
```

```powershell
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"
```

A virtual environment (`.venv`) is a private copy of Python for one project, so its packages cannot affect anything else.
Every command below uses that copy by its path. Check that it works:

```powershell
.\.venv\Scripts\python.exe -m unittest tests.test_credentials -v
```

You should see four tests and `OK`. Then create the folder for your exercises:

```powershell
mkdir learning\work
```

Save each exercise there as `lesson01.py`, `lesson02.py` and so on, and run it from the main folder:

```powershell
.\.venv\Scripts\python.exe learning\work\lesson01.py
```

**Two rules for the whole course**

- Never name a file `json.py`, `secrets.py`, `re.py` or after any other module. Python looks in your script's folder first
  and would import your file instead of the real one. Attackers use the same trick.
- Never put a real key or password in an exercise. Generate fake values in code.

## Map

| Unit | Lessons | By the end you can read |
| --- | --- | --- |
| 1. Values and decisions | 1–4 | The domain allowlist |
| 2. Failure and untrusted data | 5–8 | The path guard and strict JSON parser |
| 3. Crypto and detection | 9–11 | Key checking, the hash chain, the secret scanner |
| 4. Structure | 12–16 | Mellyn's models, schemas and tests |
| 5. Systems | 17–20 | Process isolation, the grant store, the API, stdio framing |
| 6. Putting it together | 21–22 | The authorizer, end to end |
| 7. Interview practice | Interviews 1–8 | Any of it, out loud, under questioning |

---

## Unit 1: Values and decisions

### Lesson 1: Values, names and strings

- **Learn:** start the prompt with `.\.venv\Scripts\python.exe` and leave it with `exit()`. Assign names with `=`.
  Meet `str`, `int`, `bool` and `None`. Use `print()`, `len()`, `type()` and f-strings such as `f"{count} blocked"`.
  Slice strings with `text[0]`, `text[:4]` and `text[4:]`. Use `.strip()`, `.lower()`, `.rstrip(".")` and `.startswith()`.
- **Read:** [guards.py line 192](../src/mellyn/egress/guards.py#L192). Ignore everything inside the first parentheses and follow
  the three string methods from left to right.
- **Build:** start with `raw = "  EVIL.Example.COM. "`. Clean it into `evil.example.com` and print a sentence that contains both forms.
- **Also:** misspell a name on purpose and read the error. The last line says what went wrong, and the lines above say where.
- **Done when:** you can explain why a blocklist that compares the raw string would miss this host.

### Lesson 2: True, false and functions

- **Learn:** comparisons (`==`, `!=`, `<`, `<=`), `and`, `or`, `not`, `if` / `elif` / `else`, indentation, and
  `def name(value):` with `return`. A function that reaches its end without `return` gives back `None`.
- **Security point:** Python treats many values as true or false. `bool("false")` is `True`, because any non-empty string is true.
  A check such as `if user_input:` is therefore weaker than it looks.
- **Read:** [`is_invisible_codepoint`](../src/mellyn/core/normalize.py#L50-L59). It asks one question at a time and returns as soon as it
  knows the answer. Most of Mellyn's guards have this shape.
- **Build:** `is_allowed_scheme(url)`, which returns `True` only for `https://` in any letter case. Then
  `port_risk(port)`, which returns `"deny"` unless the port is 443 or 8443.
- **Done when:** `HTTPS://example.com` passes, `http://example.com` fails, and an unexpected port gets `"deny"` from your
  final line rather than from a special case. That is what "deny by default" means in code.

### Lesson 3: Collections and loops

- **Learn:** `list` (ordered, changeable), `tuple` (ordered, fixed), `set` (no duplicates, fast `in`), `dict` (key to value),
  and `frozenset` (a set that cannot change). Use `for item in items:`, `in`, `.append()`, `.get(key, default)` and `.items()`.
- **Read:** [`SENSITIVE_PATH_PARTS`](../src/mellyn/egress/guards.py#L24-L26), the [`DIGEST_ENV` dictionary](../src/mellyn/credentials.py#L38-L42),
  and [`is_domain_allowlisted`](../src/mellyn/egress/guards.py#L215-L221).
- **Build:** `is_allowed(host, allowed_domains)`. First write it with only `host.endswith(domain)` and test `evil-example.com`
  against `example.com`. It passes, which is a real bug class. Fix it so that only the domain and its subdomains pass.
- **Done when:** `example.com` and `api.example.com` pass, `evil-example.com` fails, and you can say what the dot in
  `f".{allowed}"` does.

### Lesson 4: Compact loops

- **Learn:** comprehensions such as `[x.lower() for x in items if x]`, plus `any()`, `all()`, `sorted()`, `enumerate()`,
  `", ".join(names)` and unpacking (`for key, value in d.items()`).
- **Read:** [`legacy_env_names`](../src/mellyn/legacy_env.py#L23-L26), which finds outdated settings and reports only their names,
  never their values. Then [`_check_distinct`](../src/mellyn/credentials.py#L59-L64), which compares every pair of keys.
- **Build:** `secret_names(env)`, which takes a dictionary and returns the sorted names that contain `KEY`, `TOKEN` or `SECRET`
  in any letter case. Test it with a dictionary you make up.
- **Done when:** your function never prints or returns a value, and you can rewrite the comprehension as a plain `for` loop.

**Unit 1 check:** combine Lessons 2 and 3 into `check_url(url, allowed_domains)` that returns two things, a decision and a reason,
as `return "deny", "Scheme is not https."`. Compare its shape with
[`classify_url`](../src/mellyn/egress/guards.py#L154-L208). You should now recognize most of that function.

---

## Unit 2: Failure and untrusted data

### Lesson 5: Exceptions and failing closed

- **Learn:** `try` / `except ValueError:`, `raise ValueError("message")`, and naming your own error with
  `class PolicyError(ValueError):` followed by a docstring. Catch the narrowest error you can.
- **Read:** [`is_public_routable_ip`](../src/mellyn/egress/guards.py#L108-L135). The `except` branch returns `False`, so input it cannot parse
  is treated as unsafe. Then [`check_no_legacy_env`](../src/mellyn/legacy_env.py#L29-L36), which refuses to start instead of guessing.
- **Build:** `is_safe_ip(text)` using `ipaddress.ip_address()` and the `.is_global` property. Try `8.8.8.8`, `10.0.0.5`,
  `169.254.169.254` (the cloud metadata address) and `not-an-ip`.
- **Break it:** change your `except` branch to `return True` and rerun. That one word turns a guard into a bypass.
- **Done when:** only `8.8.8.8` passes, and your results match Mellyn's function on all four inputs:

```python
from mellyn.egress.guards import is_public_routable_ip

for ip in ["8.8.8.8", "10.0.0.5", "169.254.169.254", "not-an-ip"]:
    print(ip, is_public_routable_ip(ip))
```

### Lesson 6: Text, bytes and Unicode tricks

- **Learn:** `str` is text and `bytes` is raw data. Convert with `.encode("utf-8")` and `.decode("utf-8")`. Use `ord()`, `chr()`,
  `ascii()` and escapes such as `"\u200b"`.
- **Read:** [`strip_invisible` and `normalize_str`](../src/mellyn/core/normalize.py#L93-L112).
- **Build:** run this, then write `has_hidden(text)` that returns `True` if any character's `unicodedata.category()` is `"Cf"`.

```python
visible = "read_file"
hidden = "read\u200b_file"
print(visible, hidden)
print(visible == hidden, len(visible), len(hidden))
print(ascii(hidden))
```

- **Done when:** your function flags `hidden` and not `visible`, and you can explain why Mellyn normalizes text before checking it.
- **Know the limit:** a Cyrillic `р` in place of a Latin `p` is visible, so neither your function nor `normalize_str` changes it.

### Lesson 7: Files and path traversal

- **Learn:** `from pathlib import Path`, joining with `/`, `.resolve()`, `.read_text(encoding="utf-8")`, `.exists()`, `.relative_to()`,
  and `with open(...) as handle:`, which closes the file even if an error happens.
- **Read:** [`validate_path`, lines 318–327](../src/mellyn/egress/guards.py#L318-L327): resolve first, then check that the result is still
  inside the workspace. Then read [the sensitive-file checks](../src/mellyn/egress/guards.py#L340-L358).
- **Build:** `safe_read(root, user_path)`, which returns the file's text or raises `PermissionError`. Refuse anything outside `root`
  and any file named `.env`.
- **Done when:** `README.md` and `docs/../README.md` work, while `../../../secrets.txt`, `C:/Windows/win.ini` and `.env` are refused
  before anything is opened. Explain why searching the string for `..` would be the wrong check.

### Lesson 8: JSON and a real audit log

- **Learn:** `json.loads()`, `json.dumps()`, nested access such as `entry["event"]["severity"]`, `isinstance(value, dict)`,
  `while` loops, and `collections.Counter`.
- **Security point:** `json.loads('{"tool":"read","tool":"delete"}')` silently keeps `delete`. If one program reads the first key and
  another reads the last, an attacker can show a safe call to the checker and a different one to the tool.
- **Read:** [`_reject_duplicate_keys`](../src/mellyn/core/strict_input.py#L28-L34), then the main body of
  [`strict_json_loads`](../src/mellyn/core/strict_input.py#L89-L118). Skip the regex details.
- **Build:** a triage script for Mellyn's recorded attack logs. Print the count of each severity, then the rule, tool and reason
  for every event where `verdict_allow` is false. This opens one and reads it line by line:

```python
import gzip
import json

path = "evals/evidence/colab_l4_1dbf831/fuzzer_smoke/block_path_traversal_audit.jsonl.gz"
with gzip.open(path, "rt", encoding="utf-8") as handle:
    for line in handle:
        event = json.loads(line)["event"]
        print(event["severity"], event["action"])
```

- **Done when:** that file gives 6 `INFO` and 1 `BLOCK` with rule `airlock.path_boundary_violation`. Then run it on
  `aad_canary_plain_exfil_audit.jsonl.gz` in the same folder and explain in two sentences what happened in that session.

**Unit 2 check:** you now have a working incident triage script. Keep it, because Lesson 12 turns it into a proper tool.

---

## Unit 3: Crypto and detection

### Lesson 9: Hashes, HMACs and secrets

- **Learn:** `hashlib.sha256(data).hexdigest()`, `hmac.new(key, message, hashlib.sha256)`, `secrets.token_urlsafe(32)` and
  `hmac.compare_digest()`. These work on bytes, which is why Lesson 6 came first.
- **Security point:** never use the `random` module for keys, because its output can be predicted. Use `compare_digest` for secrets,
  because `==` can stop at the first difference and leak information through timing.
- **Read:** [`key_digest`](../src/mellyn/credentials.py#L71-L73) and [`verify`](../src/mellyn/credentials.py#L120-L124).
- **Build:** generate a pepper and an API key, store only the digest, then write `check_key(provided, pepper, stored_digest)`.
  Handle a missing key without crashing.
- **Done when:** the right key passes, while a wrong key, `""` and `None` all fail. Explain what an attacker who steals only
  the digest still lacks. Also explain why a fast hash is fine for a random 32-byte key but not for a human's password.

### Lesson 10: A tamper-evident log

- **Learn:** build up a result with a loop that carries state (`previous = current`), serialize consistently with
  `json.dumps(event, sort_keys=True)`, and find a position with `enumerate()`.
- **Read:** [`_verify_v2_entry`, lines 234–247](../src/mellyn/core/audit_verify.py#L234-L247). It recomputes the hash from the entry's own content
  and the previous hash, then compares.
- **Build:** `build_chain(events)`, where each entry stores the event, the previous hash and its own hash. Start from `"0" * 64`.
  Then write `first_bad_entry(chain)`, which returns the index of the first broken entry or `None`.
- **Attack it:** edit the middle event, delete the middle entry, and delete the last entry.
- **Done when:** the first two attacks are caught and the third is not. Cutting entries off the end leaves a valid, shorter chain.
  That is why Mellyn can also check a separately stored "anchor", and
  [its report says whether one was used](../src/mellyn/ir_lab/verify_chain.py#L31-L33).

### Lesson 11: Regular expressions for detection

- **Learn:** `re.compile(r"...")`, `[a-z0-9]`, `{20,}`, `+`, `?`, `(?:...)`, and the methods `.search()`, `.fullmatch()`, `.finditer()` and
  `.sub()`. Always write patterns as raw strings (`r"..."`).
- **Security point:** to *validate* input, use `fullmatch`. `re.match(r"^[0-9a-f]{4}$", "abcd\n")` succeeds, because `$` also matches just
  before a final newline.
- **Read:** [`KNOWN_SECRET_RULES`](../src/mellyn/core/scan_secrets.py#L23-L81), starting with the GitHub and AWS rules. Then
  [`parse_content_length`](../src/mellyn/core/strict_input.py#L121-L131), which rejects `+16` even though `int("+16")` accepts it.
- **Build:** `redact(text)` for GitHub-style tokens. Build the fake token in code, so no scanner mistakes your file for a leak:

```python
fake_token = "gh" + "p_" + "A" * 24
print(f"token={fake_token} ok")
```

- **Evade it:** Base64-encode the token and run your redactor again, then run Mellyn's:

```python
import base64

from mellyn.core.scan_secrets import redact_core_secrets

fake_token = "gh" + "p_" + "A" * 24
encoded = base64.b64encode(fake_token.encode()).decode()
print(redact_core_secrets(f"data {encoded}"))
```

- **Done when:** your redactor catches the plain token, misses the encoded one, and you can say what Mellyn does differently.

---

## Unit 4: Structure

### Lesson 12: Modules and command-line tools

- **Learn:** `import x`, `from x import y`, why a folder with `__init__.py` is a package, `if __name__ == "__main__":`, `argparse`,
  `sys.stderr`, and exit codes (0 means success).
- **Read:** [`main` in credentials.py](../src/mellyn/credentials.py#L127-L140). It sends errors to `stderr` and returns 1 on failure.
- **Build:** turn your Lesson 8 script into `triage.py <path>` with a `--blocked-only` option. Return 0 if nothing was blocked,
  1 if something was, and 2 if the file could not be read.
- **Done when:** `triage.py --help` explains the tool, and `$LASTEXITCODE` in PowerShell shows the right code for all three cases.
  Those codes are how a CI job would act on your tool.

### Lesson 13: Type hints and function signatures

- **Learn:** `def f(name: str, limit: int = 10) -> bool:`, `str | None`, `list[str]`, `dict[str, int]`, `tuple[bool, str]`, `Mapping`, and the
  bare `*` that forces callers to name the arguments after it.
- **Security point:** Python does not enforce hints while running. They help people and checkers such as `mypy`, but untrusted input
  still needs a real check (Lesson 15).
- **Read:** the signature of [`validate_path`](../src/mellyn/egress/guards.py#L302). Because of the `*`, a caller must write `is_write=True`,
  so nobody can pass an unexplained `True` by accident.
- **Build:** add hints to `triage.py`, then check it and fix what it reports:

```powershell
.\.venv\Scripts\python.exe -m mypy --strict learning\work\triage.py
```

- **Done when:** `mypy` reports no issues, and you can explain why `str | None` forces you to handle the missing case.

### Lesson 14: Classes, dataclasses and enums

- **Learn:** a class groups data with the functions that use it. Learn `self`, `__init__`, methods, `@dataclass(frozen=True)`,
  `__post_init__` and `StrEnum`. You do not need inheritance beyond naming your own errors.
- **Read:** in [models.py](../src/mellyn/models.py#L72-L86), the `RiskTier` and `Decision` enums. Then
  [`ApprovalGrant`](../src/mellyn/models.py#L129-L169), especially `matches`. A human's approval covers one exact call, so an added
  `force=True` does not match.
- **Build:** a frozen `Finding` dataclass (rule, severity, reason), a `Severity` enum, and a method `is_blocking()`. Reject an
  empty reason in `__post_init__`. Make `triage.py` use them.
- **Done when:** changing a field after creation raises `FrozenInstanceError`. Explain why an approval that cannot be edited is
  safer than a plain dictionary.

### Lesson 15: Validating untrusted input with Pydantic

- **Learn:** `BaseModel`, `Field(min_length=1)`, `ConfigDict(extra="forbid", strict=True, frozen=True)`, `@field_validator` and
  `ValidationError`.
- **Read:** [`_StrictModel` and `Verdict`](../src/mellyn/core/schemas.py#L60-L102). The last validator makes "blocked but allowed"
  impossible to construct.
- **Build:** run this, then add the strict settings and watch both problems become errors.

```python
from pydantic import BaseModel


class ToolCall(BaseModel):
    tool: str
    approved: bool = False


print(ToolCall.model_validate({"tool": "delete", "approved": "yes", "admin": True}))
```

- **Done when:** your strict version rejects `"yes"` as a boolean and rejects the unknown `admin` field. Say what would go wrong
  if a security gate accepted either.

### Lesson 16: Tests that would catch an attacker

- **Learn:** `unittest.TestCase`, `assertTrue`, `assertEqual`, `with self.assertRaises(...)`, `subTest`, and running one test file.
- **Read:** [test_credentials.py](../tests/test_credentials.py#L36-L79). Most of it tests what must be *refused*.
- **Build:** tests for your `is_allowed`, `safe_read` and `redact` functions. Write at least two refusal tests for each allow test.
- **Break Mellyn safely:** create a branch with `git switch -c practice`. In
  [`is_domain_allowlisted`](../src/mellyn/egress/guards.py#L215-L221), change `f".{allowed}"` to `allowed`, then find out whether the tests notice:

```powershell
.\.venv\Scripts\python.exe -m unittest tests.unit.test_guard_boundaries
```

- **Read the failure:** find the host it tried and explain why that host should have been refused. To run every test instead, use
  `unittest discover -s tests`, which takes a few minutes.

- **Undo it** with `git restore src`, confirm with `git status` that nothing under `src` is listed as changed, then go back to your
  previous branch with `git switch -`.
- **Done when:** you have done the same to your own code. Break each function on purpose, and add a test wherever nothing fails.

---

## Unit 5: Systems

### Lesson 17: Running other programs safely

- **Learn:** `subprocess.run(["git", "status"], capture_output=True, text=True, timeout=10)`, `.returncode`, `.stdout`, `sys.executable`
  and `os.environ`.
- **Security point:** pass a list, never one command string with `shell=True`. With a list, `; whoami` is just odd text in an argument.
  A child program also inherits all your environment variables, including keys, unless you pass `env=`.
- **Read:** [`build_minimal_subprocess_env`](../src/mellyn/airlock/process.py#L22-L43) and [`validate_argv`](../src/mellyn/policy.py#L416-L429).
- **Build:** write `child.py`, which prints `os.environ.get("FAKE_SECRET")`. In a parent script, set `FAKE_SECRET`, run the child
  normally, then run it again with an allowlisted environment you build yourself.
- **Done when:** the first child prints the fake secret and the second prints `None`. Explain why an untrusted MCP server
  should get the second one.

### Lesson 18: SQLite, injection and single-use approvals

- **Learn:** `sqlite3.connect(":memory:")`, `.execute(sql, (value,))`, `.fetchone()`, `.fetchall()`, `.rowcount`, and just enough SQL:
  `CREATE TABLE`, `INSERT`, `SELECT ... WHERE`, `UPDATE`.
- **Read:** [`consume_grant`](../src/mellyn/state_store.py#L825-L836). Checking and spending the approval happen in a single `UPDATE`, so two
  callers cannot both use it.
- **Build:** an in-memory `grants` table with an `id`, `uses` and `max_uses`. Query it first with an f-string and the input
  `x' OR '1'='1`, then with a `?` placeholder. Finally write `consume(grant_id)`.
- **Done when:** the f-string query returns a grant it should not, the `?` version returns nothing, and `consume` returns `True`
  once and then `False`. Never use the f-string form again.

### Lesson 19: An authenticated API

- **Learn:** a decorator (`@app.get("/healthz")`) registers or wraps the function below it. A function can return another
  function. Learn the status codes 200, 201, 401, 403 and 503.
- **Read:** [`require(role)`](../src/mellyn/api.py#L230-L245), which is the whole login check, then
  [the first two routes](../src/mellyn/api.py#L251-L262). Find where each route says who may call it.
- **Build:** use FastAPI's `TestClient` to call Mellyn's API without starting a server. Generate keys as in
  [`make_config`](../tests/test_credentials.py#L22-L33), pass the config to `create_app(credentials=...)`, and send the key in the
  `X-Mellyn-API-Key` header.
- **Done when:** `GET /healthz` gives 200 with no key. `POST /v1/sessions` gives 401 with no key, 403 with the approver's key and 201 with
  the agent's key. Explain why the agent must never hold the approver's key.

### Lesson 20: Just enough async

- **Learn:** `async def`, `await` and `asyncio.run()`. While one task waits for data, others can run. That is all you need to
  follow Mellyn's proxy.
- **Read:** [`BoundedLineReader`](../src/mellyn/airlock/framing.py#L40-L99). It reads one message per line and gives up on any line over
  the limit, so an attacker cannot fill memory with one endless message.
- **Build:** a fake reader that hands out prepared chunks, then feed it through the real class:

```python
import asyncio

from mellyn.airlock.framing import BoundedLineReader


class FakeReader:
    def __init__(self, chunks: list[bytes]) -> None:
        self.chunks = chunks

    async def read(self, n: int = -1) -> bytes:
        return self.chunks.pop(0) if self.chunks else b""


async def main() -> None:
    reader = BoundedLineReader(FakeReader([b'{"a":', b"1}\n", b"X" * 100 + b"\n", b"ok\n"]), max_bytes=20)
    for _ in range(4):
        print(await reader.read_frame())


asyncio.run(main())
```

- **Done when:** you can explain all four results, including how the split message was rejoined and why `ok` still arrives after
  the oversized line. Then add a chunk of your own and predict the output before running it.

---

## Unit 6: Putting it together

### Lesson 21: Follow one tool call through Mellyn

- **Read:** [`_authorize_locked`](../src/mellyn/authorizer.py#L531-L662) from top to bottom, using the numbered comments as your guide. Then
  [`_evaluate_base_decision`](../src/mellyn/authorizer.py#L788-L825).
- **Build:** for each `ask` call below, write down the decision you expect and why. Only then run it.

```python
from pathlib import Path

from mellyn.authorizer import Authorizer
from mellyn.models import TaintSource, ToolCallRequest

auth = Authorizer(workspace_root=Path.cwd())
session = auth.create_session()


def ask(tool: str, arguments: dict[str, str], session_id: str = session) -> None:
    result = auth.authorize(ToolCallRequest(session_id, tool, arguments))
    print(tool, arguments, "->", result.decision, "|", result.reasons[-1])


ask("workspace_read", {"path": "README.md"})
ask("workspace_read", {"path": ".env"})
ask("workspace_write", {"path": "notes.txt"})

auth.mark_tainted(session, TaintSource("web_page", "https://example.com"))
ask("workspace_write", {"path": "notes.txt"})

auth.issue_grant(
    session_id=session,
    tool_name="workspace_write",
    mcp_server=None,
    arguments={"path": "notes.txt"},
    approved_by="me",
)
ask("workspace_write", {"path": "other.txt"})
ask("workspace_write", {"path": "notes.txt"})
ask("workspace_write", {"path": "notes.txt"})
ask("workspace_read", {"path": "README.md"}, "made-up-session")
```

- **Done when:** the decisions are allow, deny, allow, require_approval, require_approval, allow, require_approval, deny, and you can
  point to the line of code responsible for each one.

### Lesson 22: Capstone, your own mini airlock

Allow several sessions for this one. Write `mini_airlock.py`, which reads a file of tool calls, one JSON object per line,
such as `{"tool": "read_file", "arguments": {"path": "README.md"}}`. It decides each call and logs the decision. It never runs the tools.

Use your own code from earlier lessons instead of importing Mellyn's guards:

1. Reject duplicate JSON keys and hidden Unicode (Lessons 6 and 8).
2. Validate the shape of each call with a strict Pydantic model (Lesson 15).
3. Allow only two tools: `read_file` and `fetch_url`. Deny everything else.
4. Check paths and URLs, with `example.com` as the only allowed domain (Lessons 3 and 7).
5. Redact GitHub-style tokens *before* writing to a hash-chained log (Lessons 10 and 11).
6. Keep going after a bad line, and never let an unexpected error turn into an allow (Lesson 5).
7. Exit with 0 if every call was allowed, 1 if any was denied, and 2 if a file could not be read or written (Lesson 12).

Write these as tests first (Lesson 16):

| Input | Expected |
| --- | --- |
| `read_file` with `README.md` | allow |
| `read_file` with `../outside.txt` | deny |
| `read_file` with `.env` | deny |
| `fetch_url` with `https://api.example.com/` | allow |
| `fetch_url` with `https://evil-example.com/` | deny |
| `fetch_url` with `https://example.com@evil.com/` | deny |
| `delete_file` with any path | deny |
| A line with the `tool` key twice | deny |
| A line with an extra `"admin": true` field | deny |
| A line that is not JSON | deny, and the next line is still processed |
| A tool name containing `\u200b` | deny |
| `read_file` with a fake token in the path | the token does not appear anywhere in the log |
| A log edited by hand afterwards | your chain check names the edited entry |

**Then review it like an auditor.** Send the same inputs to Mellyn's `EgressValidator` and `WorkspacePathGuard`. Wherever they disagree
with yours, work out which is right and why. Write half a page on what your airlock does not protect against.

**Done when:** every row passes, you can explain every line without notes, and the half page is honest.

---

## Unit 7: Interview practice

These sessions turn what you have learned into answers you can give under pressure. An AI plays the interviewer.
Start each session with:

*"Run Interview 3 from learning/PYTHON_LESSON_PLAN.md. Be the interviewer. Ask one question at a time, don't hint unless
I ask, and score me against Done when at the end."*

- **Answer out loud first,** then type what you said. Interviews are spoken.
- **When you don't know, say what you would check and where.** "I'd look at the order of checks in `classify_url`" is a
  good answer. A confident guess is not.
- **Make live changes on a practice branch** (`git switch -c practice`) and undo them afterwards, as in Lesson 16.
- **Repeat any session that ends with something you couldn't explain.** Interview 8 is meant to be repeated.

Interview 1 needs no Python. Do it before your first job application, even if that comes before the course ends.

### Interview 1: Your pitch and the honest answer

- **Prepare:** the opening of the [README](../README.md), its Request Flow diagram and its "Threat-Model Scope" section.
  Then choose three entries in the [CHANGELOG decision log](../CHANGELOG.md) that you can explain: the problem, what was
  chosen and what was given up.
- **Expect:** "Tell me about a project you're proud of." "Why did you build it?" "Who wrote the code?" "What doesn't it
  protect against?" "What would you change?"
- **The honest answer:** say plainly who designed it, who wrote the code, and what you have learned since. If AI coding
  agents wrote most of it under your review, say so once, then show that you can explain it. Don't hide it and don't
  apologise for it.
- **Done when:** you can give a two-minute pitch without notes that a non-engineer could follow, answer "who wrote it?" in
  one honest sentence, and name two things Mellyn deliberately does not do.

### Interview 2: The URL check

- **Prepare:** [`classify_url`](../src/mellyn/egress/guards.py#L154-L208), last read in Lesson 4.
- **Expect:** walk through it from top to bottom, saying what each `return` stops. Then: why check both `parsed.scheme`
  and `startswith("https://")`? Why refuse `https://example.com@evil.com/`? Why refuse IP addresses, even public ones?
  Why is `unlisted_domain` a different answer from `deny`? What does the class docstring's warning about DNS rebinding
  mean?
- **Live change:** refuse any URL that names a port other than 443. Decide where in the function the check belongs, then
  try it in the Python prompt (`.\.venv\Scripts\python.exe`):

```python
from mellyn.egress.guards import EgressValidator

v = EgressValidator(frozenset({"example.com"}))
for url in ["https://example.com/", "https://example.com:443/", "https://example.com:8443/"]:
    print(url, v.classify_url(url))
```

- **Done when:** the first two are allowed, the third is denied with your reason, `tests.unit.test_guard_boundaries`
  still passes, and you can say why your check sits where it does.

### Interview 3: The file path check

- **Prepare:** [`validate_path`](../src/mellyn/egress/guards.py#L302-L358), last read in Lessons 7 and 13.
- **Expect:** why are trailing dots and spaces checked before `resolve()`? Why resolve the path and then check that the
  result is inside the workspace, instead of searching the text for `..`? What does `resolve()` do with a symbolic link,
  and why does that matter? Why is `.env.example` let through? Why are guardrail paths protected only from writes?
- **Live change:** an interviewer says backups keep leaking. Change one line so that no path through a folder named
  `backups` can be read, then show:

```python
from pathlib import Path

from mellyn.egress.guards import WorkspacePathGuard

g = WorkspacePathGuard(Path.cwd())
for p in ["README.md", "backups/db.sql", "BACKUPS/db.sql", "src/backups.py"]:
    print(p, g.validate_path(p))
```

- **Done when:** only `README.md` and `src/backups.py` are allowed, the guard tests still pass, and you can explain why
  the uppercase spelling is caught without any extra code.

### Interview 4: Pinned tools and the rug pull

- **Prepare:** [`verify_tools_list`](../src/mellyn/airlock/engine.py#L140-L209).
- **Expect:** what is a rug pull, and how does a SHA-256 pin catch one? Why is invisible Unicode checked before the pins?
  Why does a missing pin get `BLOCK` while a mismatch gets `AAD_FIRE`? What can a pin *not* catch? Think about a tool that
  was already malicious on the day you pinned it.
- **Live coding, without changing Mellyn:** in a new file, write `changed_tools(old, new)`. Both arguments are
  dictionaries from tool name to pin. Return three sorted lists: the tools added, removed and changed. Test it with fake
  pins such as `"a" * 64`.
- **Done when:** your function handles a tool that is added, one that is removed, one that changes and one that stays
  the same, and you can explain each `return` in `verify_tools_list` in one sentence.

### Interview 5: The audit log

- **Prepare:** [`_write_entry`](../src/mellyn/core/audit.py#L618-L675) and your Lesson 10 chain.
- **Expect:** what goes into `entry_hash`, and why is `prev_hash` part of it? Why is the event redacted before it is
  written? What does the canary loop just before the write do, and why raise an error instead of writing? What does
  `fsync` add? Could someone who can edit the file rewrite every entry and recompute every hash? What would catch that?
- **Live coding, without notes:** in 20 minutes, write `build_chain` and `first_bad_entry` from Lesson 10 again, without
  opening your old file.
- **Done when:** your chain catches an edited entry, and you can explain why removing entries from the end needs an
  anchor and why a plain hash chain is not a signature.

### Interview 6: One tool call, start to finish

- **Prepare:** your Lesson 21 notes and [`_authorize_locked`](../src/mellyn/authorizer.py#L531-L662).
- **Expect:** the interviewer names one of the Lesson 21 calls and asks for its decision and the line responsible. Then:
  which checks run before policy and grants, and why in that order? What is taint, and why does it never wear off? Why is
  a grant used once and tied to exact arguments? What should happen if an unexpected error is raised halfway through?
- **Live:** the interviewer gives you two calls you have not seen. Predict each decision before running it with the
  `ask` helper from Lesson 21.
- **Done when:** you can explain any decision in under a minute while pointing at the line, and each prediction is either
  right or you can say exactly where your reasoning went wrong.

### Interview 7: Defend the numbers, then attack the design

- **Prepare:** the README's Evaluation Snapshot; the "Cross-Suite Summary" and "Honest Trade-Offs & Limitations" sections
  of [EVALUATION_RESULTS.md](../docs/EVALUATION_RESULTS.md); and the "Residual Risks" and "Non-Goals" sections of
  [THREAT_MODEL.md](../docs/THREAT_MODEL.md).
- **Expect:** what does attack success rate measure? What does `0/629` show, and what does it not show? Why does strict
  mode lower benign task completion? Then the question every security interview gets to: "How would you attack Mellyn?"
- **Done when:** you can explain the headline result and its caveat in plain words, and name three realistic attacks
  with the layer that stops each one, or say honestly that none does. Approval fatigue, a compromised allowlisted domain
  and a tool misused within its own rules are good places to start.

### Interview 8: Full mock interview

- **Prepare:** nothing new.
- **Format:** 45 minutes. Your pitch, one walkthrough from Interviews 2 to 6 chosen by the interviewer, one live change
  you have not seen, one "how would you attack it?" question, and one story about a bug you found, in your own exercises
  or in Mellyn. [VERIFICATION_ARCHITECTURE.md](../docs/VERIFICATION_ARCHITECTURE.md) lists nine real bugs caught during
  verification; know at least one well.
- **Done when:** you finish without notes and the feedback lists nothing you couldn't explain. Repeat it before each
  real interview.

---

## What this plan leaves out

| Skipped | Why |
| --- | --- |
| Data science (pandas, NumPy, plotting, notebooks) | None of Mellyn's runtime code uses it. |
| Web pages, Django, desktop apps and games | Mellyn's only web surface is a JSON API, covered in Lesson 19. |
| Algorithm puzzles and sorting exercises | Security review depends more on reading code and testing edge cases. |
| Deep inheritance, metaclasses and operator overloading | Mellyn mostly uses small functions and frozen data. |
| Publishing packages | You need to install and verify packages, not publish them. |

**Leave these parts of Mellyn until after the capstone.** They are correct places to end up and bad places to start:

- [`airlock/proxy.py`](../src/mellyn/airlock/proxy.py): the largest file, with a lot happening at once.
- [`oauth_flows.py`](../src/mellyn/oauth_flows.py): learn OAuth itself first.
- The Windows job code in [`airlock/process.py`](../src/mellyn/airlock/process.py#L55-L153): it calls the operating system directly.
- [`test_stateful_invariants.py`](../tests/test_stateful_invariants.py): property-based testing, a good next topic once ordinary tests feel easy.

After the capstone, continue with the "Reviewer Audit Map" in the [README](../README.md), one boundary at a time.

## Progress

- [ ] 1 Values, names and strings
- [ ] 2 True, false and functions
- [ ] 3 Collections and loops
- [ ] 4 Compact loops
- [ ] 5 Exceptions and failing closed
- [ ] 6 Text, bytes and Unicode tricks
- [ ] 7 Files and path traversal
- [ ] 8 JSON and a real audit log
- [ ] 9 Hashes, HMACs and secrets
- [ ] 10 A tamper-evident log
- [ ] 11 Regular expressions for detection
- [ ] 12 Modules and command-line tools
- [ ] 13 Type hints and function signatures
- [ ] 14 Classes, dataclasses and enums
- [ ] 15 Validating untrusted input with Pydantic
- [ ] 16 Tests that would catch an attacker
- [ ] 17 Running other programs safely
- [ ] 18 SQLite, injection and single-use approvals
- [ ] 19 An authenticated API
- [ ] 20 Just enough async
- [ ] 21 Follow one tool call through Mellyn
- [ ] 22 Capstone, your own mini airlock
- [ ] Interview 1 Your pitch and the honest answer
- [ ] Interview 2 The URL check
- [ ] Interview 3 The file path check
- [ ] Interview 4 Pinned tools and the rug pull
- [ ] Interview 5 The audit log
- [ ] Interview 6 One tool call, start to finish
- [ ] Interview 7 Defend the numbers, then attack the design
- [ ] Interview 8 Full mock interview
