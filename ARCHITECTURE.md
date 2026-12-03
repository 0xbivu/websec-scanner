# Architecture

The Rust 2021 workspace ships one binary. The core owns audit orchestration, HTTP policy, capture import, the event bus, and storage. The crawler package parses documents and extracts inventory without fetching links. Checks evaluate structured evidence. The report package renders JSON, HTML, Markdown, and SARIF. The web package embeds HTML, CSS, and JavaScript and serves the Axum API. The CLI shares the same engine.

## Input and transport

The server requires explicit authorization and validates the target URL. Live jobs resolve DNS and reject out-of-policy addresses before each connection. Reqwest pins DNS to the validated addresses, validates TLS certificates, disables proxies and retries, and sends a read-only GET. Redirects stay within the same origin or upgrade to HTTPS on the same host and default ports. The engine blocks common state-changing paths and limits live jobs to four total requests. A shared clock spaces request attempts by at least 200 ms. Each attempt is recorded with its method, URL, and time before sending. The report also records observed response status codes.

Internal addresses require an explicit opt-in from a loopback UI request or a password-authenticated UI session. Link-local and reserved addresses are blocked. The body reader is limited to 1 MiB before HTML or JSON parsing. Offline HAR mode accepts up to 2 MiB and reviews up to 30 distinct same-origin responses, preserving changes in evidence for the same path and status. Offline OpenAPI mode accepts up to 2 MiB of JSON and reads up to 250 inline operations without making network requests. The contract review maps operation authentication declarations without dereferencing server URLs or document references. Only parsed evidence, result summaries, and URL paths are stored. Query strings, raw response bodies, cookie values, and form values are discarded.

## Results and events

Each check produces a result of finding, clear, observed, or skipped. Findings carry severity, confidence, evidence, remediation, OWASP/CWE mappings, and the captured response URL where relevant. A clear result means no indicator was observed in the available evidence. Observed covers technology, edge markers, and advertised limits. Skipped results retain the applicability reason after HAR aggregation. Direct configuration findings score 65 or 75. Indirect indicators such as cookie purpose and CSRF-token visibility score below 50 and are labeled tentative. [OWASP header guidance](https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html) · [OWASP Top 10 (2021)](https://owasp.org/Top10/2021/)

The synchronous event journal assigns increasing sequence numbers and publishes events through a Tokio broadcast channel. SSE subscribes and snapshots under one lock, supports `Last-Event-ID`, and closes after `complete`. Stop and server shutdown cancel pending operations and finalize available evidence. The store writes finished records atomically to the data directory and retains up to 64 scans in the web registry. Older finished records remain as JSON files. Audit events contain summary facts and never contain captured payload bodies.

The report validates evidence availability before it is saved. Explicit edge challenges, response errors, unavailable bodies, and truncated inputs limit the coverage. Connection and read timings use a monotonic clock. Individual requests record elapsed time to headers or an error. Offline reviews record processing time with zero request attempts. The CLI optionally enforces required check IDs so an unevaluated check cannot silently pass a configured gate.

Technology hints record their layer and matching evidence from delivered headers or same-origin markup. HAR findings can be traced back to their recorded response URLs. Observed paths populate the target field for a user-initiated follow-up audit. [Next.js asset convention](https://nextjs.org/docs/app/api-reference/config/next-config-js/assetPrefix) · [Astro asset convention](https://docs.astro.build/en/reference/configuration-reference/#buildassets)

## HTTP API

| Route | Contract |
| --- | --- |
| `POST /api/scans` | JSON `{"target":"https://example.test","authorized":true}` with optional `target_port`, `allow_internal`, `source`, and one of `capture` or `openapi`. Returns `202` and an ID for an accepted job. |
| `GET /api/scans` | List the newest retained audits. |
| `GET /api/scans/{id}` | Return job status and report when available. |
| `GET /api/scans/{id}/events` | Replay then stream events. Returns `204` once the terminal event has already been read. |
| `POST /api/scans/{id}/stop` | Request cancellation. Partial results are saved at completion. |
| `GET /api/scans/{id}/report.{json\|html\|md\|sarif}` | Download the rendered report. Returns `409` while the audit runs. |

`source` accepts `{"kind":"source","text":"..."}` for markup or script text or `{"kind":"paths","text":"..."}` for a line-separated list, up to 256 KiB. `capture` accepts HAR text and `openapi` accepts OpenAPI or Swagger JSON text. Each switches the job to its respective offline review.
