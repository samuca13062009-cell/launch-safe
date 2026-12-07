# Launch-Safe

Security fix + retest for apps built by non-coders with Lovable, Bolt or Cursor
(React/Vite or Next.js frontends, Supabase or Firebase backends).

This repo contains step 1 of the service:

- `CHECKLIST.md`: the manual audit checklist (secrets, RLS/rules, API auth, storage, CORS/headers,
  dependencies, backups, logging), with the items the scanner automates marked.
- `scanner/launchsafe.py`: a static scanner for a local project folder. Python 3, standard library only.

## Scope limit

**Static only.** The scanner reads files on disk. It makes no network calls and never probes a live
system, database or URL. **Scan only code you own or have written permission to scan.**
A clean scan does not mean the app is secure: complete the manual checklist too.

## Usage

```
python scanner/launchsafe.py <path-to-project> [--json reports/out.json] [--md reports/report.md]
```

- Exit code `0`: no HIGH findings. `1`: at least one HIGH finding. `2`: bad path.
- Each finding: id, severity (HIGH/MEDIUM/LOW), check, `file:line`, evidence (secrets masked), fix hint.
- Skips `node_modules`, `.git`, `dist`, `build` (plus `.next`, `coverage`, caches).
- Suppress a reviewed false positive by adding `launchsafe-ignore` on that line.

## Checks

| Area | Check IDs |
|---|---|
| Secrets | SEC-SUPABASE-SERVICE-ROLE (JWT decoded, role=service_role), SEC-SUPABASE-SECRET, SEC-STRIPE-LIVE, SEC-STRIPE-TEST, SEC-OPENAI, SEC-AWS-ACCESS-KEY, SEC-AWS-SECRET-KEY, SEC-PRIVATE-KEY, PUBLIC-ENV-SECRET |
| Env files | ENV-NOT-IGNORED (.gitignore evaluated), ENV-TRACKED (read from .git/index) |
| Supabase SQL | RLS-MISSING, RLS-DISABLED, POLICY-PERMISSIVE-WRITE, POLICY-PUBLIC-READ, VIEW-BYPASSES-RLS, STORAGE-PUBLIC-BUCKET |
| Firebase | FIREBASE-RULES-OPEN, FIREBASE-RULES-PUBLIC-READ, FIREBASE-RULES-TESTMODE, FIREBASE-RULES-ANY-AUTH, FIREBASE-RTDB-OPEN, FIREBASE-RTDB-PUBLIC-READ |
| API routes | API-NO-AUTH (heuristic, MEDIUM, "verify manually"): Next.js pages/app routes, Express, Supabase edge, Netlify/Vercel functions |
| CORS | CORS-WILDCARD-CREDENTIALS (HIGH), CORS-WILDCARD (LOW) |
| Dependencies | DEP-NO-LOCKFILE |

## Tests

```
cd launch-safe
python -m unittest -v
```

The tests build three apps in a temp dir at runtime (`tests/fixtures.py`): a broken lovable-style
Vite+Supabase app, a broken bolt-style Next.js+Firebase app (each with an expected-findings manifest)
and a clean app. They assert 100% of planted issues are found, 0 HIGH on the clean app, correct exit
codes, and that no full secret appears in any output. Fake keys are assembled from fragments at
runtime, so no realistic key is stored in the repo.

## Known limitations
- Git-ignored, untracked `.env` files are not scanned for secrets (they are not in the repo). Check the hosting env vars by hand.
- Quoted table names are lower-cased, so `"Orders"` and `orders` are treated as one table. Check case-sensitive names by hand.
- Regex/heuristic analysis: no AST, no data-flow. API-NO-AUTH is a hint, not proof either way.
- Only reads repo files: deployed RLS/rules, dashboard settings and hosting env vars may differ.
- No git-history scan; `.git/index` v4 is not parsed.
- No dependency CVE lookup (offline by design): run `npm audit` manually.
- Generic secrets (passwords, random tokens without a known prefix) are not detected.
