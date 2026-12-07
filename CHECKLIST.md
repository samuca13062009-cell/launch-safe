# Launch-Safe manual audit checklist

Target: apps built with Lovable, Bolt or Cursor (React/Vite or Next.js + Supabase or Firebase).
Scope rule: audit only code/projects you own or have **written permission** to audit. Live checks
(marked *live*) are run only against the client's own project, with their written go-ahead.

Legend: **Auto** = `scanner/launchsafe.py` check ID that automates it (static). **Manual** = do by hand.
Severity: HIGH = data/money exposure likely; MEDIUM = exposure possible, verify; LOW = hygiene.

## 1. Secrets

| # | What to check | How to check | Sev | One-line fix | Auto |
|---|---|---|---|---|---|
| S1 | Supabase `service_role` key in code or env | Search for JWTs; decode payload, look for `"role":"service_role"`; also `sb_secret_` keys | HIGH | Rotate; keep only in server/edge-function secrets; browser uses anon/publishable key | SEC-SUPABASE-SERVICE-ROLE, SEC-SUPABASE-SECRET |
| S2 | Stripe secret keys (`sk_live_`, `rk_live_`, `sk_test_`) | grep source, env, configs | HIGH (live) / MEDIUM (test) | Roll key in Stripe dashboard; use only server-side | SEC-STRIPE-LIVE, SEC-STRIPE-TEST |
| S3 | OpenAI / LLM keys (`sk-...`) | grep; check AI calls made from the browser | HIGH | Rotate; proxy AI calls through a server function | SEC-OPENAI |
| S4 | AWS keys (`AKIA...`, secret access key) | grep | HIGH | Deactivate in IAM; use scoped role/env vars | SEC-AWS-ACCESS-KEY, SEC-AWS-SECRET-KEY |
| S5 | Private keys / Firebase service account JSON | grep `BEGIN ... PRIVATE KEY`; look for `serviceAccount*.json` | HIGH | Delete key in GCP IAM, create new, store outside repo | SEC-PRIVATE-KEY |
| S6 | Secrets in browser-exposed env vars (`VITE_`, `NEXT_PUBLIC_`, `REACT_APP_`) | grep var names containing SECRET/SERVICE_ROLE/PRIVATE | HIGH | Drop the public prefix, use server-side only, rotate | PUBLIC-ENV-SECRET |
| S7 | `.env` files committed / not git-ignored | `git ls-files | grep .env`; read `.gitignore` | HIGH | Add `.env*` + `!.env.example` to .gitignore; `git rm --cached`; rotate | ENV-NOT-IGNORED, ENV-TRACKED |
| S8 | Secrets in git history | `git log -p --all -S "sk_live"` (or gitleaks/trufflehog, offline) | HIGH | Rotate (history rewrite is optional; rotation is mandatory) | Manual |
| S9 | Secrets in the built bundle | Build locally, grep `dist/` / `.next/static` | HIGH | Same as S1-S6 | Manual (scanner skips build output) |
| S10 | Hosting env vars (Vercel/Netlify/Lovable) hold secrets with public prefix | Review dashboard env list with owner | HIGH | Rename + rotate | Manual |

Note: Firebase web `apiKey` (`AIza...`) and the Supabase **anon** key are public by design. Not a finding on their own; security depends on rules/RLS.

## 2. Database access (Supabase RLS / Firebase rules)

| # | What to check | How to check | Sev | One-line fix | Auto |
|---|---|---|---|---|---|
| D1 | Every `public` table has RLS enabled | Migrations: `create table` without `enable row level security`; dashboard / `select relname, relrowsecurity from pg_class` | HIGH | `alter table <t> enable row level security;` + policies | RLS-MISSING |
| D2 | RLS later disabled | Grep `disable row level security` in later migrations | HIGH | Re-enable; fix the policy instead | RLS-DISABLED |
| D3 | Write policies with `using (true)` / `with check (true)` | Read `create policy` for insert/update/delete/all | HIGH | Use `auth.uid() = user_id` (or role check) | POLICY-PERMISSIVE-WRITE |
| D4 | Public read policies (`for select using (true)`) | Check the table holds no PII | LOW (scanner); raise to HIGH by hand if the table holds PII | Restrict to owner or authenticated where needed | POLICY-PUBLIC-READ |
| D5 | Views in `public` bypass RLS (security definer default) | `create view` without `security_invoker = true` | MEDIUM | `with (security_invoker = true)` or move schema | VIEW-BYPASSES-RLS |
| D6 | `security definer` functions callable via RPC | Review functions in `public`; `search_path` set; grants | MEDIUM | Revoke execute from anon; set `search_path`; move to private schema | Manual |
| D7 | *live* RLS test with the anon key on the owner's project | With owner permission: as anon and as user A, try to read/update user B rows | HIGH | Fix policies until cross-user access fails | Manual |
| D8 | Firestore/Storage rules `allow read, write: if true` or unconditional `allow` | Read `firestore.rules`, `storage.rules` | HIGH | Require `request.auth.uid == userId` style rules | FIREBASE-RULES-OPEN, FIREBASE-RULES-PUBLIC-READ |
| D9 | Firebase "test mode" date rules | `request.time < timestamp.date(...)` | HIGH | Replace with per-user rules | FIREBASE-RULES-TESTMODE |
| D10 | `request.auth != null` on writes (any user edits all docs) | Read rules | MEDIUM | Add ownership check | FIREBASE-RULES-ANY-AUTH |
| D11 | Realtime DB `".read"/".write": true` | `database.rules.json` | HIGH (write) / MEDIUM (read) | `auth.uid === $uid` rules | FIREBASE-RTDB-OPEN, FIREBASE-RTDB-PUBLIC-READ |
| D12 | Deployed rules = repo rules | Compare Firebase console / Supabase dashboard vs repo (owner present) | HIGH | Redeploy from repo | Manual |

## 3. Auth on API routes / server functions

| # | What to check | How to check | Sev | One-line fix | Auto |
|---|---|---|---|---|---|
| A1 | Next.js `pages/api/*`, `app/**/route.ts`, Express routes, Supabase edge functions, Netlify/Vercel functions verify the caller | Read each handler: first lines must get the user (getUser/getServerSession/verifyIdToken) | MEDIUM (heuristic) | Verify token at top of handler; return 401 | API-NO-AUTH (verify manually) |
| A2 | Authorisation, not just authentication (user A cannot act on user B's IDs) | Trace IDs taken from request body/query | HIGH | Check ownership server-side | Manual |
| A3 | Admin routes check role server-side, not only hidden in UI | Search admin pages/routes | HIGH | Role check in handler/RLS | Manual |
| A4 | Edge functions with `verify_jwt = false` | `supabase/config.toml` | MEDIUM | Re-enable or verify inside function | Manual (noted in API-NO-AUTH) |
| A5 | Webhooks verify signatures (Stripe `constructEvent`) | Read webhook handler | HIGH | Verify with webhook secret | Manual |
| A6 | Auth settings: email confirmation, password length, rate limits, redirect URL allow-list | Supabase/Firebase auth settings with owner | MEDIUM | Harden settings | Manual |

## 4. Storage buckets

| # | What to check | How to check | Sev | One-line fix | Auto |
|---|---|---|---|---|---|
| B1 | Supabase buckets marked public | `insert into storage.buckets ... true`; dashboard | MEDIUM | Private bucket + signed URLs | STORAGE-PUBLIC-BUCKET |
| B2 | `storage.objects` policies with `true` on insert/update/delete | Migrations | HIGH | Scope to `auth.uid()::text = (storage.foldername(name))[1]` | POLICY-PERMISSIVE-WRITE |
| B3 | Firebase Storage rules open / test mode | `storage.rules` | HIGH | Per-user path rules | FIREBASE-RULES-* |
| B4 | Upload limits: file type and size | Rules / bucket config | LOW | Set allowed MIME types + size limit | Manual |

## 5. CORS and security headers

| # | What to check | How to check | Sev | One-line fix | Auto |
|---|---|---|---|---|---|
| C1 | `Access-Control-Allow-Origin: *` or origin reflection (`origin: true`) **with credentials** | Code + `vercel.json`/`netlify.toml` headers | HIGH | Explicit allow-list of own domains | CORS-WILDCARD-CREDENTIALS |
| C2 | Wildcard CORS on non-public endpoints | Same | LOW | Restrict origins | CORS-WILDCARD |
| C3 | Security headers: CSP, HSTS, X-Frame-Options/frame-ancestors, X-Content-Type-Options, Referrer-Policy | Hosting config; *live* view own response headers in browser devtools | MEDIUM | Add headers in hosting config | Manual |
| C4 | Source maps shipped publicly | Build config (`sourcemap: true`) | LOW | Disable or upload privately | Manual |

## 6. Dependencies

| # | What to check | How to check | Sev | One-line fix | Auto |
|---|---|---|---|---|---|
| P1 | Lockfile committed | Look next to `package.json` | LOW | Commit lockfile | DEP-NO-LOCKFILE |
| P2 | Known vulnerable packages | `npm audit --omit=dev` (needs registry access; run with owner) | MEDIUM-HIGH | `npm audit fix` / upgrade | Manual |
| P3 | Framework versions with known critical CVEs (e.g. Next.js middleware bypass class) | Compare versions vs vendor advisories | HIGH | Upgrade | Manual |
| P4 | Unused / typo-squatted packages | Review `package.json` | LOW | Remove | Manual |

## 7. Backups and recovery

| # | What to check | How to check | Sev | One-line fix | Auto |
|---|---|---|---|---|---|
| R1 | Automated DB backups exist (plan tier, PITR) | Supabase/Firebase dashboard with owner | HIGH | Enable backups/PITR or scheduled `pg_dump`/Firestore export | Manual |
| R2 | A restore has been tested | Ask; restore to a scratch project | MEDIUM | Do a test restore, document steps | Manual |
| R3 | Schema is in version control (migrations) | Repo has `supabase/migrations` / rules files | MEDIUM | `supabase db pull`, commit | Manual |
| R4 | Key rotation runbook (who rotates what, where) | Ask | LOW | Write 1-page runbook | Manual |

## 8. Logging and monitoring

| # | What to check | How to check | Sev | One-line fix | Auto |
|---|---|---|---|---|---|
| L1 | Errors are captured (Sentry or platform logs) | Ask / check config | MEDIUM | Add error tracking | Manual |
| L2 | Logs do not contain secrets, tokens or PII | grep `console.log` of req bodies/headers | MEDIUM | Remove/redact | Manual |
| L3 | Auth events and admin actions are logged | Supabase auth logs / custom audit table | LOW | Add audit log | Manual |
| L4 | Spend / usage alerts on paid APIs (OpenAI, Stripe, Firebase) | Dashboards | MEDIUM | Set budget alerts + hard caps | Manual |

## Retest

After fixes: re-run `python scanner/launchsafe.py <path> --md reports/retest.md`, repeat D7 (live RLS test,
with permission), and confirm every rotated key is revoked at the provider.
