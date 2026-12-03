# WebSec Scanner

A local Rust tool for reviewing web application responses, browser captures, and API contracts. It records what it inspected, explains what it skipped, and produces reports you can review in a browser or use in CI.

| Audit mode | What you supply | What it inspects |
| --- | --- | --- |
| **Live page** | An authorized HTTP or HTTPS URL | One GET to the selected URL, plus up to three in-scope redirects. The report includes headers, page or API evidence, and same-origin paths. |
| **Offline HAR capture** | A sanitized browser HAR and the matching target origin | Up to 30 distinct same-origin responses. The audit sends zero requests to the target. |
| **Offline OpenAPI contract** | An OpenAPI 3.x or Swagger 2.0 JSON document | Up to 250 inline operations and their declared security requirements. The audit sends zero requests to the target. |

## Quick start

Install the stable Rust toolchain, then clone the repository and start the local server.

```sh
git clone https://github.com/0xbivu/websec-scanner.git
cd websec-scanner
cargo run --locked --release --jobs 2
```

1. Open [localhost:9000](http://localhost:9000) and enter the URL of the page or API you’re authorized to review.
2. Choose an audit mode. For a local development app, open **Scan options** and enable **Allow private and localhost targets in this audit**. Set **Target port** if you need to override the port in the URL.
3. Confirm authorization and select **Start scan**. The live log shows the phases and request counts. **Stop scan** keeps partial results.
4. Open **View report** for findings, evidence, remediation, and downloads in JSON, HTML, Markdown, or SARIF. **Saved reports** lists the latest 64 audits. Older reports remain on disk.

For a follow-up, select **Use as next target** next to a path in **Endpoint inventory**. It fills in the URL for your next audit. You can also supply up to 256 KiB of saved HTML, JavaScript, or a text path list with a live or HAR audit.

### Docker

```sh
mkdir -p data
docker compose up --build
```

Compose publishes port 9000 on the host loopback interface and mounts `./data` for reports. If the directory belongs to a user with a different UID or GID than 1000, set `SCANNER_UID` and `SCANNER_GID` before starting Compose.

To reach an authorized app running on your Docker host, set `UI_PASSWORD`, enable the private-target option, and enter `http://host.docker.internal:PORT`. Compose configures the Linux host gateway. The target app must listen on an address the container can reach.

### Configuration

| Setting | Default | Override |
| --- | --- | --- |
| UI port | `9000` | `--port` or `PORT` |
| Concurrent audits | `4` | `--max-scans` or `MAX_SCANS` |
| Report directory | `./data` | `--data-dir` or `SCAN_DATA_DIR` |
| UI password | Unset | `UI_PASSWORD` for Basic authentication with username `operator` |

Keep the UI on a trusted local network. Use Basic authentication and TLS for remote access. Reports can include application paths and form metadata. Finished reports and event history are stored in `<scan-id>.json`. Live request attempts are recorded in `<scan-id>.jsonl`. Keep those files and any uploaded captures private. [Security scope](SECURITY.md)

## CLI and CI

Install the CLI from this checkout.

```sh
cargo install --locked --jobs 2 --path crates/cli
```

```sh
websec-scanner scan https://app.example.test --i-have-authorization --format json
websec-scanner scan https://app.example.test --i-have-authorization --har browser.har > captured.json
websec-scanner scan https://app.example.test --i-have-authorization --openapi api.json > current.json
websec-scanner compare baseline.json current.json --fail-on medium > changes.json
```

Use `--allow-internal` for authorized private targets, `--target-port` to override the port, and `--source` to include a source file or a `.txt` path list. Export HAR files using **Save as HAR (sanitized)** in your browser's Network panel. HAR and OpenAPI input files are limited to 2 MiB each. [Chrome DevTools HAR export](https://developer.chrome.com/docs/devtools/network/reference#save-as-har)

Compare JSON reports for the same target and mode. The comparison distinguishes new, escalated, retained, cleared, and unassessed findings. If a check loses its evidence between runs, the previous finding becomes unassessed.

Use `--fail-on` to gate a scan on findings at or above a severity, or a comparison on newly added or escalated findings. Repeat `--require-check` with check IDs such as `headers.csp` to require evidence. A live gate rejects redirects and unsuccessful HTTP responses. Explicit edge challenges also fail a gate. For HAR, the gate requires at least one successful response and successful-response evidence for required application checks.

| Exit code | Meaning |
| --- | --- |
| `0` | Completed and satisfied any configured gate |
| `1` | Error, interrupted audit, or insufficient evidence for the configured gate |
| `2` | Findings met the configured severity threshold |

## What the findings cover

| Evidence | Examples of checks or observations | Mappings |
| --- | --- | --- |
| HTTP headers and cookies | HTTPS, HSTS, CSP, framing, CORS, MIME sniffing, referrer policy, Secure, HttpOnly, SameSite | OWASP A02, A05 / CWE-319, CWE-693, CWE-1021, CWE-942, CWE-200, CWE-614 |
| HTML and forms | Mixed content, subresource integrity, password handling, visible CSRF token fields | OWASP A01, A02, A08 / CWE-319, CWE-494, CWE-598, CWE-352 |
| Captured API responses | Token response caching, stack traces, database diagnostics, GraphQL schema data | OWASP API8:2023 / CWE-525, CWE-209, CWE-200 |
| HTTP capabilities and contracts | Advertised TRACE, declared authentication, undefined schemes, HTTP servers, API keys in URLs | OWASP A05, API2:2023, API8:2023 / CWE-749, CWE-862, CWE-16, CWE-319, CWE-598 |
| Supplied HTML or JavaScript | Direct URL reads in HTML-writing expressions | OWASP A03 / CWE-79 |
| Technology and delivery | Product families, matching header or markup clues, rate-limit signals, and edge challenges | Observations |

Use **Evidence validation** to see response coverage and phase timings. **Skipped** means a check lacked the evidence it needs. **Observed** records a signal such as a technology marker or an HTTP 429. A finding is a heuristic result and includes its evidence and confidence so you can review it in context.

HTML and JSON response bodies can be parsed from live traffic or from plain-text and Base64-encoded HAR entries. XML, SOAP, gRPC, Protobuf, multipart forms, and event streams are identified from their declared media types. Auth evidence describes visible Bearer, OAuth-style and JWT or JWE metadata while omitting token and claim values.

Runtime injection testing, blind SQL injection and timing attacks, token signature validation, OAuth flow validation, authorization, and business logic require separate verification. Contract findings describe API declarations. Technology hints identify likely products from delivered evidence. [Architecture](ARCHITECTURE.md)

## Development

```sh
cargo fmt --all --check
cargo clippy --locked --workspace --all-targets --jobs 2 -- -D warnings
cargo test --locked --workspace --jobs 2
```

See the [contribution guide](CONTRIBUTING.md) for adding a check. Development by **0xbivu**, with implementation and testing assistance from **Codex**.
