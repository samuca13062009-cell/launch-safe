"""Test fixture builder for Launch-Safe.

Generates, at test time in a temp dir, three small apps:
  * lovable-style: Vite + React + Supabase, with planted issues
  * bolt-style:    Next.js + Firebase, with planted issues
  * clean:         Vite + Supabase done right (must yield 0 HIGH findings)

IMPORTANT: no realistic-looking key is stored in this file. Every fake secret is
assembled from harmless fragments at runtime, so GitHub push protection and
secret scanners never see a full key in the repository.
"""
import base64
import json
import os


# --------------------------------------------------------------------------
# Fake secrets (built at runtime from fragments)
# --------------------------------------------------------------------------

def _b64url(obj) -> str:
    raw = json.dumps(obj, separators=(",", ":")).encode()
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def fake_jwt(role: str) -> str:
    header = _b64url({"alg": "HS256", "typ": "JWT"})
    payload = _b64url({"iss": "supabase", "ref": "launchsafefixture", "role": role,
                       "iat": 1700000000, "exp": 1900000000})
    signature = "LAUNCHSAFE" + "_fake_signature_" + "not_valid"
    return ".".join([header, payload, signature])


def fake_secrets() -> dict:
    return {
        "stripe_live": "sk" + "_li" + "ve_" + "LAUNCHSAFE" + "FAKE" + "0000" + "TEST" + "1234",
        "stripe_test": "sk" + "_te" + "st_" + "LAUNCHSAFE" + "FAKE" + "0000" + "TEST" + "5678",
        "openai": "sk" + "-pr" + "oj-" + "LaunchSafe" + "Fake" + "Test" + "0123456789",
        "aws_access": "AK" + "IA" + "LSFAKE" + "TEST" + "000000",
        "private_key_body": "TEFVTkNI" + "U0FGRS1G" + "QUtFLUtFWQ",
        "service_jwt": fake_jwt("service" + "_role"),
        "anon_jwt": fake_jwt("anon"),
    }


def _private_key_json_value(body: str) -> str:
    begin = "-----BEGIN " + "PRIVATE " + "KEY-----"
    end = "-----END " + "PRIVATE " + "KEY-----"
    return begin + "\\n" + body + "\\n" + end + "\\n"


def _write(root: str, rel: str, content: str) -> None:
    path = os.path.join(root, *rel.split("/"))
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(content)


def _exp(check, file, severity, match=None, desc=""):
    return {"check": check, "file": file, "severity": severity, "match": match, "desc": desc}


# --------------------------------------------------------------------------
# 1. lovable-style app: Vite + React + Supabase
# --------------------------------------------------------------------------

LOVABLE_MIGRATION = "supabase/migrations/20240101000000_init.sql"
LOVABLE_MIGRATION_2 = "supabase/migrations/20240102000000_tweaks.sql"
LOVABLE_EDGE = "supabase/functions/admin-delete-user/index.ts"

LOVABLE_MANIFEST = [
    _exp("SEC-SUPABASE-SERVICE-ROLE", "src/integrations/supabase/client.ts", "HIGH",
         desc="service_role JWT hardcoded in browser client"),
    _exp("SEC-SUPABASE-SERVICE-ROLE", ".env", "HIGH", desc="service_role JWT in committed .env"),
    _exp("ENV-NOT-IGNORED", ".env", "HIGH", desc=".env not covered by .gitignore"),
    _exp("PUBLIC-ENV-SECRET", ".env", "HIGH", desc="VITE_ prefixed service role var"),
    _exp("PUBLIC-ENV-SECRET", "src/lib/ai.ts", "HIGH", desc="VITE_OPENAI_SECRET used in browser"),
    _exp("SEC-STRIPE-LIVE", "src/lib/payments.ts", "HIGH", desc="Stripe live key in frontend"),
    _exp("SEC-OPENAI", "src/lib/ai.ts", "HIGH", desc="OpenAI key in frontend"),
    _exp("RLS-MISSING", LOVABLE_MIGRATION, "HIGH", match="public.orders",
         desc="orders table without RLS"),
    _exp("RLS-DISABLED", LOVABLE_MIGRATION_2, "HIGH", match="public.messages",
         desc="RLS enabled then disabled in a later migration"),
    _exp("POLICY-PERMISSIVE-WRITE", LOVABLE_MIGRATION, "HIGH", match="Anyone can update profiles",
         desc="update using (true)"),
    _exp("POLICY-PERMISSIVE-WRITE", LOVABLE_MIGRATION, "HIGH", match="insert anything",
         desc="insert with check (true)"),
    _exp("STORAGE-PUBLIC-BUCKET", LOVABLE_MIGRATION, "MEDIUM", desc="public invoices bucket"),
    _exp("VIEW-BYPASSES-RLS", LOVABLE_MIGRATION, "MEDIUM", match="public.order_totals",
         desc="security definer view"),
    _exp("API-NO-AUTH", LOVABLE_EDGE, "MEDIUM", desc="edge function deletes users with no auth"),
    _exp("CORS-WILDCARD-CREDENTIALS", LOVABLE_EDGE, "HIGH", desc="'*' origin + credentials"),
    _exp("DEP-NO-LOCKFILE", "package.json", "LOW", desc="no lockfile"),
]


def build_lovable(root: str) -> list:
    s = fake_secrets()
    _write(root, "package.json", json.dumps({
        "name": "lovable-style-app", "private": True, "type": "module",
        "scripts": {"dev": "vite", "build": "vite build"},
        "dependencies": {"@supabase/supabase-js": "^2.45.0", "react": "^18.3.1",
                         "react-dom": "^18.3.1", "stripe": "^16.0.0"},
        "devDependencies": {"vite": "^5.4.0"}}, indent=2))
    _write(root, ".gitignore", "node_modules\ndist\n")          # does NOT cover .env
    _write(root, ".env",
           "VITE_SUPABASE_URL=https://launchsafefixture.supabase.co\n"
           f"VITE_SUPABASE_ANON_KEY={s['anon_jwt']}\n"
           f"VITE_SUPABASE_SERVICE_ROLE_KEY={s['service_jwt']}\n")
    _write(root, "index.html", "<!doctype html><html><body><div id=\"root\"></div>"
           "<script type=\"module\" src=\"/src/main.tsx\"></script></body></html>\n")
    _write(root, "src/main.tsx", "import React from 'react';\nimport ReactDOM from 'react-dom/client';\n"
           "import App from './App';\nReactDOM.createRoot(document.getElementById('root')!).render(<App />);\n")
    _write(root, "src/App.tsx", "export default function App() { return <h1>Shop</h1>; }\n")
    _write(root, "src/integrations/supabase/client.ts",
           "import { createClient } from '@supabase/supabase-js';\n"
           "const SUPABASE_URL = 'https://launchsafefixture.supabase.co';\n"
           "// using the service key so the admin page can see all orders\n"
           f"const SUPABASE_KEY = '{s['service_jwt']}';\n"
           "export const supabase = createClient(SUPABASE_URL, SUPABASE_KEY);\n")
    _write(root, "src/lib/payments.ts",
           "import Stripe from 'stripe';\n"
           f"export const stripe = new Stripe('{s['stripe_live']}');\n"
           "export async function charge(amount: number) {\n"
           "  return stripe.paymentIntents.create({ amount, currency: 'eur' });\n}\n")
    _write(root, "src/lib/ai.ts",
           f"const OPENAI_KEY = import.meta.env.VITE_OPENAI_SECRET ?? '{s['openai']}';\n"
           "export async function ask(prompt: string) {\n"
           "  return fetch('https://api.openai.com/v1/chat/completions', {\n"
           "    method: 'POST', headers: { Authorization: `Bearer ${OPENAI_KEY}` },\n"
           "    body: JSON.stringify({ model: 'gpt-4o-mini', messages: [{ role: 'user', content: prompt }] }),\n"
           "  });\n}\n")
    _write(root, LOVABLE_MIGRATION,
           "-- initial schema generated by the builder\n"
           "create table public.profiles (\n  id uuid primary key references auth.users,\n"
           "  full_name text\n);\n"
           "alter table public.profiles enable row level security;\n"
           "create policy \"Anyone can update profiles\" on public.profiles for update using (true);\n"
           "create policy \"insert anything\" on public.profiles for insert with check (true);\n"
           "\n"
           "create table public.orders (\n  id bigint generated always as identity primary key,\n"
           "  user_id uuid references auth.users,\n  total numeric not null\n);\n"
           "\n"
           "create table public.messages (id bigint primary key, body text);\n"
           "alter table public.messages enable row level security;\n"
           "\n"
           "create view public.order_totals as select user_id, sum(total) as spent "
           "from public.orders group by user_id;\n"
           "\n"
           "insert into storage.buckets (id, name, public) values ('invoices', 'invoices', true);\n"
           "\n"
           "create function public.handle_new_user() returns trigger language plpgsql "
           "security definer as $$\nbegin\n  insert into public.profiles (id) values (new.id);\n"
           "  return new;\nend;\n$$;\n")
    _write(root, LOVABLE_MIGRATION_2,
           "-- quick fix: messages were not showing up\n"
           "alter table public.messages disable row level security;\n")
    _write(root, LOVABLE_EDGE,
           "import { createClient } from 'https://esm.sh/@supabase/supabase-js@2';\n"
           "const corsHeaders = {\n"
           "  'Access-Control-Allow-Origin': '*',\n"
           "  'Access-Control-Allow-Credentials': 'true',\n"
           "  'Access-Control-Allow-Headers': 'authorization, x-client-info, apikey, content-type',\n"
           "};\n"
           "Deno.serve(async (req) => {\n"
           "  if (req.method === 'OPTIONS') return new Response('ok', { headers: corsHeaders });\n"
           "  const admin = createClient(Deno.env.get('SUPABASE_URL')!, "
           "Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')!);\n"
           "  const { userId } = await req.json();\n"
           "  await admin.from('profiles').delete().eq('id', userId);\n"
           "  return new Response(JSON.stringify({ ok: true }), { headers: corsHeaders });\n"
           "});\n")
    return LOVABLE_MANIFEST


# --------------------------------------------------------------------------
# 2. bolt-style app: Next.js + Firebase
# --------------------------------------------------------------------------

BOLT_MANIFEST = [
    _exp("ENV-NOT-IGNORED", ".env.local", "HIGH", desc="no .gitignore at all"),
    _exp("SEC-STRIPE-TEST", ".env.local", "MEDIUM", desc="Stripe test key in committed env"),
    _exp("FIREBASE-RULES-OPEN", "firestore.rules", "HIGH", desc="allow read, write: if true"),
    _exp("FIREBASE-RULES-TESTMODE", "storage.rules", "HIGH", desc="test-mode date rule"),
    _exp("FIREBASE-RTDB-OPEN", "database.rules.json", "HIGH", desc='".write": true'),
    _exp("FIREBASE-RTDB-PUBLIC-READ", "database.rules.json", "MEDIUM", desc='".read": true'),
    _exp("API-NO-AUTH", "pages/api/users.ts", "MEDIUM", desc="lists all users, no auth"),
    _exp("API-NO-AUTH", "app/api/admin/route.ts", "MEDIUM", desc="admin POST, no auth"),
    _exp("PUBLIC-ENV-SECRET", "app/api/admin/route.ts", "HIGH", desc="NEXT_PUBLIC_ secret var"),
    _exp("SEC-AWS-ACCESS-KEY", "lib/aws.ts", "HIGH", desc="AWS key id hardcoded"),
    _exp("SEC-STRIPE-TEST", "lib/stripe.ts", "MEDIUM", desc="Stripe test key hardcoded"),
    _exp("SEC-PRIVATE-KEY", "serviceAccountKey.json", "HIGH", desc="Firebase service account key"),
    _exp("CORS-WILDCARD-CREDENTIALS", "server.js", "HIGH", desc="origin:true + credentials:true"),
    _exp("API-NO-AUTH", "server.js", "MEDIUM", desc="express refund route, no auth"),
]


def build_bolt(root: str) -> list:
    s = fake_secrets()
    _write(root, "package.json", json.dumps({
        "name": "bolt-style-app", "private": True,
        "scripts": {"dev": "next dev", "build": "next build"},
        "dependencies": {"next": "14.2.5", "react": "^18.3.1", "firebase": "^10.12.0",
                         "firebase-admin": "^12.2.0", "express": "^4.19.2", "cors": "^2.8.5"}},
        indent=2))
    _write(root, "package-lock.json", json.dumps({"name": "bolt-style-app", "lockfileVersion": 3}))
    # no .gitignore at all
    _write(root, ".env.local",
           "NEXT_PUBLIC_FIREBASE_PROJECT_ID=launchsafe-fixture\n"
           f"STRIPE_SECRET_KEY={s['stripe_test']}\n")
    _write(root, "firestore.rules",
           "rules_version = '2';\nservice cloud.firestore {\n"
           "  match /databases/{database}/documents {\n    match /{document=**} {\n"
           "      allow read, write: if true;\n    }\n  }\n}\n")
    _write(root, "storage.rules",
           "rules_version = '2';\nservice firebase.storage {\n  match /b/{bucket}/o {\n"
           "    match /{allPaths=**} {\n"
           "      allow read, write: if request.time < timestamp.date(2027, 1, 1);\n"
           "    }\n  }\n}\n")
    _write(root, "database.rules.json",
           "{\n  \"rules\": {\n    \".read\": true,\n    \".write\": true\n  }\n}\n")
    _write(root, "lib/firebase.ts",
           "import { initializeApp } from 'firebase/app';\n"
           "export const app = initializeApp({ projectId: "
           "process.env.NEXT_PUBLIC_FIREBASE_PROJECT_ID });\n")
    _write(root, "lib/aws.ts",
           "import { S3Client } from '@aws-sdk/client-s3';\n"
           "export const s3 = new S3Client({ region: 'eu-west-1', credentials: {\n"
           f"  accessKeyId: '{s['aws_access']}',\n  secretAccessKey: process.env.S3_KEY! }} }});\n")
    _write(root, "lib/stripe.ts",
           f"import Stripe from 'stripe';\nexport const stripe = new Stripe('{s['stripe_test']}');\n")
    _write(root, "serviceAccountKey.json", json.dumps({
        "type": "service_account", "project_id": "launchsafe-fixture",
        "private_key_id": "0000", "client_email": "fixture@launchsafe-fixture.invalid"}, indent=2)
        [:-2] + ",\n  \"private_key\": \"" + _private_key_json_value(s["private_key_body"]) + "\"\n}\n")
    _write(root, "pages/api/users.ts",
           "import { getFirestore } from 'firebase-admin/firestore';\n"
           "export default async function handler(req, res) {\n"
           "  const snap = await getFirestore().collection('users').get();\n"
           "  res.status(200).json(snap.docs.map((d) => d.data()));\n}\n")
    _write(root, "app/api/admin/route.ts",
           "import Stripe from 'stripe';\n"
           "const stripe = new Stripe(process.env.NEXT_PUBLIC_STRIPE_SECRET_KEY!);\n"
           "export async function POST(request: Request) {\n"
           "  const { paymentIntent } = await request.json();\n"
           "  const refund = await stripe.refunds.create({ payment_intent: paymentIntent });\n"
           "  return Response.json(refund);\n}\n")
    _write(root, "server.js",
           "const express = require('express');\nconst cors = require('cors');\n"
           "const app = express();\n"
           "app.use(cors({ origin: true, credentials: true }));\n"
           "app.use(express.json());\n"
           "app.post('/api/refund', async (req, res) => {\n"
           "  res.json({ refunded: req.body.orderId });\n});\n"
           "app.listen(3001);\n")
    _write(root, "app/page.tsx", "export default function Page() { return <main>Bolt app</main>; }\n")
    return BOLT_MANIFEST


# --------------------------------------------------------------------------
# 3. clean app: Vite + Supabase done right
# --------------------------------------------------------------------------

def build_clean(root: str) -> list:
    s = fake_secrets()
    _write(root, "package.json", json.dumps({
        "name": "clean-app", "private": True, "type": "module",
        "dependencies": {"@supabase/supabase-js": "^2.45.0", "react": "^18.3.1"}}, indent=2))
    _write(root, "package-lock.json", json.dumps({"name": "clean-app", "lockfileVersion": 3}))
    _write(root, ".gitignore", "node_modules\ndist\n.env\n.env.*\n!.env.example\n")
    _write(root, ".env",                     # ignored; anon key is public by design
           "VITE_SUPABASE_URL=https://launchsafefixture.supabase.co\n"
           f"VITE_SUPABASE_ANON_KEY={s['anon_jwt']}\n")
    _write(root, ".env.local",               # ignored, server-only variable name
           f"SUPABASE_SERVICE_ROLE_KEY={s['service_jwt']}\n")
    _write(root, ".env.example",
           "VITE_SUPABASE_URL=https://your-project.supabase.co\n"
           "VITE_SUPABASE_ANON_KEY=your-anon-key\nSUPABASE_SERVICE_ROLE_KEY=set-in-edge-function-secrets\n")
    _write(root, "src/lib/supabase.ts",
           "import { createClient } from '@supabase/supabase-js';\n"
           "export const supabase = createClient(import.meta.env.VITE_SUPABASE_URL, "
           "import.meta.env.VITE_SUPABASE_ANON_KEY);\n")
    _write(root, "src/index.css",
           ".sk-fading-circle-container-large { width: 40px; }\n")   # must not look like a key
    # Secrets inside skipped folders must be ignored by the scanner
    _write(root, "node_modules/some-pkg/index.js", f"module.exports = '{s['stripe_live']}';\n")
    _write(root, "dist/assets/index-abc123.js", f"const k='{s['service_jwt']}';\n")
    _write(root, "supabase/migrations/20240101000000_init.sql",
           "create table \"public\".\"todos\" (\n  id bigint generated always as identity primary key,\n"
           "  user_id uuid not null default auth.uid(),\n  title text -- may contain ; and 'quotes'\n);\n"
           "alter table \"public\".\"todos\" enable row level security;\n"
           "create policy \"own todos\" on public.todos for all\n"
           "  using (auth.uid() = user_id) with check (auth.uid() = user_id);\n"
           "\n"
           "create table if not exists products (id bigint primary key, name text);\n"
           "alter table products enable row level security;\n"
           "create policy \"Public can read products\" on public.products for select using (true);\n"
           "\n"
           "create view public.my_todos with (security_invoker = true) as "
           "select * from public.todos;\n"
           "create function public.make_tmp() returns void language plpgsql as $fn$\n"
           "begin\n  execute 'create table public.scratch (id int)';\nend;\n$fn$;\n"
           "create temp table session_tmp (id int);\n")
    _write(root, "supabase/functions/send-email/index.ts",
           "import { createClient } from 'https://esm.sh/@supabase/supabase-js@2';\n"
           "const corsHeaders = {\n  'Access-Control-Allow-Origin': '*',\n"
           "  'Access-Control-Allow-Headers': 'authorization, x-client-info, apikey, content-type',\n};\n"
           "Deno.serve(async (req) => {\n"
           "  const supabase = createClient(Deno.env.get('SUPABASE_URL')!, "
           "Deno.env.get('SUPABASE_ANON_KEY')!, {\n"
           "    global: { headers: { Authorization: req.headers.get('Authorization')! } } });\n"
           "  const { data: { user } } = await supabase.auth.getUser();\n"
           "  if (!user) return new Response('Unauthorized', { status: 401, headers: corsHeaders });\n"
           "  return new Response(JSON.stringify({ sent: true }), { headers: corsHeaders });\n"
           "});\n")
    return []


BUILDERS = {
    "lovable-style": build_lovable,
    "bolt-style": build_bolt,
    "clean": build_clean,
}
