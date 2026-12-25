# AegisTrace Web — Tactical Radar & Oscilloscope Signal Console

Next.js 15 (App Router, TS, Tailwind v4, framer-motion). Browser talks only to
the web origin; `/api/:path*` rewrites to `API_INTERNAL_URL || NEXT_PUBLIC_API_URL`
(default `http://localhost:8000`), so session cookies stay first-party HttpOnly.
API base in UI code: `/api/v1` (see `src/lib/api.ts`, CSRF `X-Requested-With`
header on mutations + one refresh retry on 401).

Routes: `/` landing (Canvas2D radar + packet arcs), `/login`, `/register`,
`/app` overview, `/app/firewall`, `/app/nhi`, `/app/policies`, `/app/audit`,
`/app/billing`, `/app/settings`. Shell: top telemetry ticker + bottom command
dock + Cmd+K palette. Motion Full/Kinetic/Reduced persisted in
`localStorage["aegistrace-motion-v1"]`.

```bash
npm install
NEXT_PUBLIC_API_URL=http://localhost:8000 npm run dev   # :3000
npm run build && npm start
```

Demo station: `demo@aegistrace.dev` / `aegistrace-demo` (seeded sample data).
Docker: standalone output, `NEXT_PUBLIC_API_URL` is a build ARG.
