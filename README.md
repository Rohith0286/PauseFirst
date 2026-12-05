# PauseFirst

A mobile-friendly scam-awareness app: pause, understand the evidence, and choose a safer next step.

## Run locally

Requires Node.js 22.13+.

1. Run `npm install`.
2. Copy `.env.example` to `.dev.vars`.
3. Set `GEMINI_API_KEY` to your own Gemini API key in `.dev.vars`. Never commit it.
4. Optionally set `GEMINI_MODEL` to a model available to your account; the default is `gemini-2.5-flash`.
5. Run `npm run dev` and open the local URL printed by Vite.

Without a key, prepared example walkthroughs and Help me pause work. Personal submissions return an explicit setup error. They are never silently replaced with demo results.

## What works

- Paste messages, describe a phone call (or dictate with voice input), or upload PNG/JPEG/WebP screenshots (4 MB limit).
- Client-side and server-side auto-masking for card numbers, PAN, Aadhaar numbers, and explicit OTP/PIN/password values before AI processing.
- Deterministic link safety inspection (URL shorteners, raw IP links, `http://`, punycode lookalikes, risky TLDs, and brand-impersonation domains) without ever fetching untrusted URLs.
- Server-side Gemini analysis with structured output, validated responses, secondary key fallback (`GEMINI_API_KEY_FALLBACK`), and normalized quote grounding.
- Optional explanation language selector (`English` default, plus Hindi, Tamil, Telugu, Kannada, Bengali, and Marathi).
- Read-aloud guidance (Text-to-Speech), dark mode toggle, and PWA Web Share Target support (`manifest.webmanifest`).
- Verified official reporting helplines (`1930`, `cybercrime.gov.in`, `sancharsaathi.gov.in`, `cert-in.org.in`) and privacy-safe helpfulness feedback.
- A context follow-up that rechecks the original submission with the user's answer.
- Evidence-grounded escalation timelines when supported by multiple conversation messages.
- Immediate guidance without any AI request through Help me pause.
- Prepared examples: banking, family impersonation, recruitment, and an ordinary reminder.
- Copy next steps, clear inputs, cancel checks, accessible keyboard tabs and dialogs.
- Mobile layouts, reduced-motion support, clear failure and uncertainty states.

## Implementation

React + TypeScript with the Vinext/Vite starter and Cloudflare Worker backend.
`worker/index.ts` routes `/api/status`, `/api/analyze`, `/api/feedback`, and `/api/metrics` to `lib/fraud.mjs`, and adds security headers to page responses.
`app/page.tsx` contains the UI. `lib/examples.ts` holds explicitly labelled offline examples.

No database, accounts, analytics, submission history in browser storage, or submission logging is added (`localStorage` is used only for the light/dark theme preference).
Live input is processed by Google Gemini and subject to its API data policies; hosting providers may process request metadata.
Evidence quotations from screenshots rely on model transcription and are not independently OCR-verified.
A result is not identity verification, professional advice, a guaranteed scam verdict, or a payment-blocking service.

## Validate

```sh
npm test
npm run eval
npm run lint
npm run typecheck
npm run build
```

Automated tests (22 unit tests) cover input limits, invalid images, output validation, invented quotes, prompt separation, cross-origin rejection, missing keys, provider failures, incomplete responses, Luhn/card/OTP redaction, negated OTP rules, and URL inspection. `npm run eval -- --live` runs 24 golden cases against Gemini (`24/24` passed, `0.0%` false-reassurance rate, `0.0%` false-alarm rate on the current benchmark). Mocked provider tests do not guarantee detection accuracy or resistance to all prompt injection.

## Deployment

This project includes a Sites hosting manifest. Configure `GEMINI_API_KEY` as a secret in the hosting environment and optionally `GEMINI_MODEL` before publishing a live AI deployment. Local `.dev.vars` is ignored and is not deployed.
The development server is local only. A public hackathon submission needs a public repository, accessible deployment and LinkedIn post, as specified by the event.

The in-memory request limit is best-effort per Worker isolate. Before a large public launch add a shared rate limiter and provider spending limits. The app does not fetch submitted URLs.

## Threat model & honest limitations

- **What this does not do**: PauseFirst cannot verify a caller's identity, bank account, company registration, or cloned voice; it never fetches untrusted links; and it cannot block a payment once sent.
- **Screenshot grounding & privacy**: Uploaded screenshots are resized and stripped of EXIF metadata on your device via `<canvas>`, but visible text/names inside the screenshot still reach Gemini (and screenshot quotes rely on model transcription rather than independent OCR).
- **API & production infra notes**: On Google's free Gemini API tier, submitted data may be used by Google per API terms; production deployments should use paid API billing, Cloudflare Rate Limiting / Durable Objects + Turnstile (replacing the per-isolate `Map`), Workers Analytics Engine (replacing in-memory counters), and a hard Google spending cap.
- **Voice dictation**: Optional browser speech input (`SpeechRecognition`) sends audio through the browser/OS speech service.

## Demo script (60-second walkthrough)

1. Open **Describe it** ("I'm on a call right now") and test a digital-arrest or UPI QR pressure scenario.
2. Upload a screenshot (notice EXIF stripping + extracted transcription check) or click the **Banking** example.
3. Open **Help me pause** → **I already sent money or details** to show offline golden-hour guidance (`1930`, freeze cards/UPI, save UTRs).

## Sources

- CERT-In scam prevention: https://www.cert-in.org.in/s2cMainServlet?VLCODE=CIAD-2024-0050&pageid=PUBVLNOTES02
- India cybercrime reporting: https://cybercrime.gov.in/
- Gemini API: https://ai.google.dev/api/generate-content
- Gemini data terms: https://ai.google.dev/gemini-api/terms

