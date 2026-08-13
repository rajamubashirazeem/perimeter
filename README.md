# Perimeter — VirusTotal URL & Hash Scanner (Convex backend)

A one-page React + Tailwind + Framer Motion dark-theme UI for scanning URLs
and file hashes against VirusTotal, backed by Convex.

## Why Convex fits here

- **The API key never reaches the browser.** `convex/virustotal.ts` runs
  server-side only, and reads the key from Convex's own environment variable
  store (`npx convex env set`), not from anything bundled into the frontend.
- **No separate server process to run.** Convex's `action` functions replace
  the Express proxy you'd otherwise have to write and host yourself — VirusTotal
  has no browser CORS support, so *something* server-side has to sit in between.
- **Live feed for free.** Every completed scan is written to a `scans` table,
  and the UI subscribes to it with a Convex `query`. Open the app in two tabs
  and scan in one — the "LIVE FEED" panel in the other updates instantly, with
  no polling code written for it.

## Project layout

```
convex/
  schema.ts        table definition for stored scans
  virustotal.ts     actions that call VirusTotal + the live feed query
src/
  App.jsx           UI: scan console, results gauge, vendor list, live feed
  main.jsx          wraps the app in ConvexProvider
```

## Setup

```bash
npm install
npx convex dev
```

The first run of `npx convex dev` will:
- open a browser to log you into (or create) a Convex account
- create a Convex project and deployment
- write `.env.local` with `VITE_CONVEX_URL` for you
- generate `convex/_generated/` (typed client bindings)
- push `schema.ts` and `virustotal.ts` to your dev deployment
- keep watching for changes — leave this terminal running

In a **second terminal**, set your VirusTotal key on the Convex deployment
(not in any local file):

```bash
npx convex env set VT_API_KEY <your key>
```

Then start the frontend:

```bash
npm run dev:web
```

Open http://localhost:5173.

Once the first-time login/setup above is done, you can use `npm run dev`
on future runs to start both Convex and Vite together in one terminal.

## About the key you shared earlier

If you pasted a live VirusTotal API key into a chat at any point, treat it as
exposed — regenerate it at https://www.virustotal.com/gui/my-apikey and set
*only* the new key via `npx convex env set VT_API_KEY ...`. Never put a real
key in `.env.local`, `schema.ts`, or any file under `src/` — those either
ship to the browser or are easy to accidentally commit.

## Notes

- VirusTotal's public/free tier is rate-limited (typically ~4 requests/min) —
  the UI surfaces an error message if you hit that limit.
- URL scans are asynchronous: `submitUrlScan` kicks off the analysis,
  `pollAnalysis` is called from the browser every 2 seconds until VirusTotal
  reports `completed`.
- Hash lookups only work for files VirusTotal has already seen before —
  there's no file-upload flow in this build.
- Deploying to production: `npx convex deploy` pushes your functions to a
  production deployment, and `npx convex env set VT_API_KEY ... --prod` sets
  the key there separately from dev.
