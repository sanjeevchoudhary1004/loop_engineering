# The `/loop` command for the security demo

Copy-paste this into Claude Code (running inside the repo). The loop will identify each vulnerability, apply the smallest secure fix, verify, and open a hardening PR.

---

## The command

```
/loop

REPO: vulnerable-auth-demo
BRANCH: main
TARGET BRANCH FOR PR: main

TASK: The security test suite has failing tests indicating real security 
vulnerabilities in this auth API. Reproduce each attack, identify the 
root cause, apply the smallest secure fix using industry-standard 
libraries, verify no functional regressions, then open a hardening PR.

RULES:
- Read app.py and test_security.py fully before editing
- Fix vulnerabilities one at a time — reproduce, fix, verify, next
- Use only well-known secure libraries (bcrypt, PyJWT with restricted alg)
- Do not modify tests (they encode the security contract)
- Do not weaken any other security control
- Preserve backward compatibility for legitimate users
- No new features — hardening only

APPROVAL GATE — Stop and ask if any fix requires:
  - Database schema migration (existing users' passwords)
  - Breaking API changes for legitimate clients
  - New environment variables not documented in README

LOOP FORMAT (per failing test):
  [CYCLE N — SELECT] pick one failing security test
  [CYCLE N — REPRODUCE] show the actual attack succeeding
                        (curl/Python payload + response)
  [CYCLE N — CWE CLASSIFICATION] name the CWE + OWASP category
  [CYCLE N — ROOT CAUSE] file, line, why it's insecure
  [CYCLE N — FIX] show the exact diff — smallest safe change
  [CYCLE N — VERIFY]
    - Re-run the attack — must now be blocked
    - Re-run all previously-passing tests — none should break
  [CYCLE N — DECIDE] 
    → All security tests pass → "✅ HARDENING COMPLETE — opening PR"
    → More vulnerabilities   → continue

WHEN ALL TESTS PASS:
  1. Create branch: security/harden-auth-<date>
  2. Commit each fix as a separate atomic commit
     Commit message format:
       "security(<cwe>): <one-line fix summary>
        
        <what the attack was>
        <how the fix blocks it>
        Refs: CVE/CWE identifier"
  3. Open PR to main with:
     - Title: "security: harden auth API against 4 vulnerabilities"
     - Description: 
       * Executive summary
       * Per-vulnerability breakdown (CWE + attack + fix)
       * Backward-compatibility notes
       * Verification: full test suite green
  4. Add label: "security" if the repo has one
  5. Report the PR URL

MERGE POLICY:
  🔒 DO NOT merge the PR. Only open it.
  🔒 Security fixes require human review — mandatory.
  🔒 Do not disclose vulnerabilities publicly until PR is merged.

Maximum 6 cycles. START.
```

---

## Expected execution — 4 cycles

### Cycle 1 — `test_sql_injection_blocked`
- Reproduces: `POST /login {"username":"admin' OR '1'='1' --"}` → 200 OK with admin token
- CWE-89 (SQL Injection) · OWASP A03:2021
- Root cause: `app.py:91` — f-string interpolation into SQL
- Fix: replace with parameterised query
- Verify: attack now returns 401 ✅

### Cycle 2 — `test_password_not_stored_as_md5`
- Reproduces: stored hash is 32-char MD5 hex
- CWE-916 (Weak Password Hash) · OWASP A02:2021
- Root cause: `app.py:47` — `hashlib.md5()`
- Fix: use `bcrypt.hashpw()` with `bcrypt.gensalt()`
- Verify: legitimate login still works with bcrypt ✅

### Cycle 3 — `test_jwt_none_algorithm_rejected`
- Reproduces: forged token with `alg=none` accepted as admin
- CWE-347 (Improper Signature Verification) · CVE-2015-9235 class
- Root cause: `app.py:127` — allows `["HS256", "none"]` + `verify_signature=False`
- Fix: `algorithms=["HS256"]` only, remove `verify_signature=False`
- Verify: forged token rejected, legitimate token still works ✅

### Cycle 4 — `test_jwt_secret_not_hardcoded`
- Reproduces: source code contains `JWT_SECRET = "supersecret123"`
- CWE-798 (Use of Hard-coded Credentials) · OWASP A07:2021
- Root cause: `app.py:22`
- Fix: `JWT_SECRET = os.environ["JWT_SECRET"]` with fail-fast if missing
- Verify: all tests still pass with env var set ✅

Then opens PR.

---

## What leadership sees

Live in the terminal:
- 🚨 **Real exploits succeeding** in cycle 1 reproduction (SQL injection giving admin access)
- The AI naming each vulnerability by CWE number and OWASP category
- Actual `curl` commands showing attacks blocked after fix
- A PR opened labelled "security" with atomic commits per CWE

**The killer moment:** cycle 3, when the AI forges an admin JWT with no signature and the API accepts it. Leadership audibly reacts.

---

## Say this after the demo

> *"That was 4 CVE-class vulnerabilities identified, classified by OWASP category, and remediated with industry-standard fixes in under 4 minutes. Zero pentester engagement. Zero human security review needed to find them. Loop Engineering doesn't replace our security team — it lets them spend their time on the hard problems instead of catching MD5 in code review."*
