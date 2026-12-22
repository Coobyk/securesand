<p align="center">
  <img src="assets/icon.svg" width="72" height="72" alt="SecureSand">
</p>

<h1 align="center">SecureSand</h1>

<p align="center">
  Paste a URL, GitHub repo, shell script, or <code>curl | sh</code> command.<br>
  SecureSand runs it in a disposable ComputeSDK sandbox, watches what it reads, touches, and sends, then hands you a verdict.
</p>

---

## What it does

- **Auto-detects the input**: GitHub/GitLab/Codeberg repos are cloned, GitHub `blob` URLs become raw file downloads, generic URLs are fetched (HTML, scripts, archives, binaries), and pasted scripts/commands are written into the sandbox.
- **Runs everything inside a disposable sandbox**: each scan creates one `xsmall` ComputeSDK sandbox, installs a monitoring harness, plants fake credentials, fetches the artifact, and executes it. Nothing untrusted runs on your machine.
- **Watches syscalls, network, and files**:
  - `strace` captures file opens, writes/deletes, `execve`, `connect`, and payloads sent over sockets (HTTP requests, TLS SNI, DNS queries, raw data).
  - `tcpdump` runs alongside as supplementary packet capture.
  - A before/after filesystem snapshot catches new, modified, and deleted files outside and inside the workspace.
  - Decoy credentials (SSH keys, AWS/GCP/Docker/Kube configs, browser cookies, `.env`, shell history, wallets) are planted in the sandbox home and tagged with `SECURESANDCANARY`, so reading or uploading them is unambiguous evidence.
- **LLM analyst agent (optional)**: an OpenAI-compatible tool-calling loop can inspect files, run the artifact under monitoring, start/stop background processes, review evidence, and write an analyst summary. If no LLM is configured, the key is rate-limited, or the request fails, SecureSand falls back to deterministic probes and a rule-based report.
- **In-sandbox coding agent (optional, experimental)**: with **Let a coding agent explore and run it** enabled, SecureSand installs [OpenCode](https://opencode.ai) inside the disposable sandbox, points it at your configured LLM endpoint, and gives it a mission: read the project, install dependencies the way a developer would, run tests or the entrypoint, and report back. The agent and everything it spawns run under `strace`/`tcpdump`, so the report shows the commands it actually ran (from observed `execve`s, not self-report), files it touched, and network traffic. Its own state lives under `/tmp/monitor/agent-home`, and the LLM endpoint is excluded from "unknown endpoint" scoring. The agent's narrative is attached as `harness.transcript`/`harness.commands`. **The LLM key is present inside the sandbox while untrusted code runs**, so rotate it if the verdict is dangerous.
- **Deterministic verdict engine**: indicators (canary exfiltration, credential reads, uploads, cloud metadata access, unknown endpoints, persistence, destructive commands, static code patterns, …) produce a severity-weighted score internally and a verdict: `clean`, `suspicious`, `dangerous`, or `inconclusive`. The UI presents these simply as **Safe**, **Questionable**, or **Unsafe**, with a short checklist and collapsed advanced details.
- **Safe by construction**: the sandbox is destroyed immediately after evidence collection, with an idle reaper as a safety net (2 minutes after last interaction) and a hard **$0.10 per-scan cost cap** enforced from the quoted sandbox rate.
- **Browser-only keys and history**: the Compute SDK API key, optional LLM key, settings, and up to 25 scan reports live in `localStorage`. Keys are sent only to the SecureSand backend handling the scan (your local server or the deployed Cloudflare Worker) and are never stored server-side.

## Quick start

Requirements: **Node.js ≥ 22.6** (Node 26 is used in development; it runs TypeScript directly) and a **ComputeSDK API key** from [platform.computesdk.com](https://platform.computesdk.com).

```bash
# install dev dependencies (TypeScript types only; the app has zero runtime deps)
bun install

# start the server (defaults to http://127.0.0.1:3000)
bun start          # or: node src/server.ts
# PORT=3001 HOST=0.0.0.0 node src/server.ts  # custom bind
```

Open <http://127.0.0.1:3000>. Paste a link, repo, script, or `curl | sh` command into the centered pill and click the arrow; if no Compute SDK key is saved, SecureSand asks for one right below the input. While scanning, the page shows only a progress bar, percentage, and time estimate; steps and logs sit behind **Details**. Finished scans show a **Safe / Questionable / Unsafe** verdict and checklist, with full findings, network, files, runs, analyst notes, and raw logs behind **Advanced details**. You can also configure the key and optional LLM analyst in **Settings**. History and Settings sit below the input pill; reports are saved locally.

### Local CLI

The CLI runs the scan controller on your computer and uses the same disposable ComputeSDK sandbox for executing artifacts.

```bash
git clone https://github.com/Coobyk/securesand.git
cd securesand
bun install
bun link
export COMPUTE_API_KEY='csk_…'
securesand sharkdp/fd
```

Pass a URL, `owner/repo`, command, or script as the final argument. Use `securesand --json <input>` for a JSON report, or `securesand --agent <input>` to let a coding agent explore and run the project inside the sandbox (requires LLM env settings). See `securesand --help` for options. The key stays in your shell environment and is not saved by the CLI.

## Deploying

The hosted instance runs at **<https://securesand.coobyk.com>** (Cloudflare Workers with static assets, custom domain on `coobyk.com`). The Worker fallback is also available at <https://securesand.coobyk.workers.dev>.

The app has a Node backend, so it is deployed as a Worker (Pages-style static hosting alone cannot run the scan API). `src/worker.ts` is a thin Web-standard adapter around the same scan engine used by `src/server.ts`; the sandbox harness scripts are bundled into the Worker via Wrangler text rules, and `public/` is served as static assets.

```bash
# requires an authenticated wrangler (already logged in on this machine)
bun run deploy      # wrangler deploy
```

`wrangler.toml` defines the Worker, static assets, and the `securesand.coobyk.com` custom domain. Remove the `[[routes]]` block to deploy only to `workers.dev`.

> **Plan note:** Workers Free allows ~**50 external subrequests** per invocation. SecureSand tracks a soft budget (~46), caps the LLM agent to a few steps, and always tries to leave room to destroy the sandbox. Upgrade to Workers Paid (and set `SECURESAND_SUBREQUEST_BUDGET=10000`) for longer analyst runs.

### Settings

- **Compute SDK API key** (required): stored in `localStorage` under `securesand.settings` and sent to `/api/scan` and `/api/validate-key`. Can also be provided via the `COMPUTE_API_KEY` environment variable as a fallback.
- **Compute API base URL** (advanced): defaults to `https://platform.computesdk.com/api/v1`. Override per browser in Settings, or via `SECURESAND_COMPUTE_API_URL` / `COMPUTE_API_URL` for the backend. Useful for proxies or local mocks.
- **LLM analyst**: presets for OpenCode Zen (default, free model `deepseek-v4.1-flash-free`, key optional), OpenRouter, OpenAI, **Groq** (`https://api.groq.com/openai/v1`, default `openai/gpt-oss-120b`), local Ollama, or any custom OpenAI-compatible endpoint. Set the preset to **Off — deterministic probes only** to skip the LLM entirely. Backend environment fallbacks: `LLM_BASE_URL`, `LLM_MODEL`, `LLM_API_KEY` / `GROQ_API_KEY` / `GROQ_MODEL` (and `LLM_PROVIDER`).
- **Test buttons**: **Validate key** checks `/me` and quotes an `xsmall` sandbox rate; **Test LLM** sends a tiny completion request.
- **Investigation mode → Let a coding agent explore and run it** (experimental): runs OpenCode inside the sandbox driven by the LLM endpoint above. Only available when an LLM is enabled; the scan budget expands to 7 minutes. The scan UI and report show a **Coding agent in sandbox** section with the model, endpoint, mission prompt, observed commands, and the agent's report.

## How a scan works

1. **Resolve input** — `src/input.ts` classifies the text and builds a fetch plan (`git`, `http`, `paste`, or `command`).
2. **Quote + create sandbox** — `ComputeClient.planSandbox()` uses `dryRun: true` to get the sandbox's per-second rate; the scan budget and sandbox lifetime are derived from the $0.10 cap and a 240 s ceiling.
3. **Bootstrap** — the backend detects whether the sandbox is root or an unprivileged user, creates/uses an unprivileged `uno` user when possible, ensures `/workspace` exists, installs `strace`, `tcpdump`, `curl`, and `sudo` via the sandbox's package manager when missing, and writes `/tmp/monitor/env.sh` describing the target user/home. This keeps the harness portable across ComputeSDK providers with different base images.
4. **Upload harness** — `decoys.sh`, `run_monitored.sh`, `evidence.py`, and `static_scan.py` are written into `/tmp/monitor/` (base64 chunks over the command API, since the command endpoint has a 64 KB limit).
5. **Plant decoys** — fake credentials and personal data are written into the sandbox home; the workspace gets a decoy `.env`.
6. **Fetch artifact** — clone into `/workspace/artifact` (`git`), download and unpack/rename (`http`), or write the pasted script directly. If coding-agent mode is on, OpenCode is installed before this step, while monitors are not yet armed, so its own install traffic is never attributed to the artifact.
7. **Static scan** — inventories files, detects kind, extracts URLs/domains, previews text files, and matches suspicious patterns (remote pipe-to-shell, base64 execution, credential access, persistence, destructive commands, crypto miners, reverse shells, …), and suggests runnable entrypoints (`bash install.sh`, `npm install`, `python3 main.py`, …).
8. **Baseline snapshot + monitors** — snapshot metadata for `/home`, `/root`, `/workspace`, `/etc`, `/usr/local/bin`, `/opt`, cron, and `/tmp`; start `tcpdump`. If the coding-agent mode is enabled, this is also where the agent's config (under `/tmp/monitor/agent-home`) and mission prompt are written, after static scan hints are available.
9. **Investigation** — either the in-sandbox coding agent (`src/harness.ts`, when enabled), the LLM analyst agent (`src/agent.ts`), or the deterministic probe fallback (`src/scan.ts`) executes the artifact via `run_monitored.sh` under `strace`. Interactive installers get an automatic `printf 'y\ny\ny\ny\ny\n' | …` retry if they appear to prompt.
10. **Evidence collection** — stop `tcpdump`, take the after snapshot, run `evidence.py` to parse strace/pcap/snapshots/canaries into JSON, and grab a strace excerpt.
11. **Kaboom** — destroy the sandbox immediately (`DELETE /sandboxes/{id}`) and emit the `kaboom` event.
12. **Analyze + report** — `src/analyze.ts` computes indicators, score, verdict, headline, and rule-based summary; optionally an LLM rewrites the headline/summary over the deterministic evidence brief (the verdict and score never come from the LLM). The report streams back over NDJSON and is saved to browser history.

## Architecture

```
src/
  server.ts     Node http server, static files, API routes, NDJSON streaming
  worker.ts     Cloudflare Worker adapter (same API + NDJSON streaming, ASSETS binding)
  env.ts        Safe env lookup shared by Node and Workers
  scan.ts       Scan orchestration: budget, idle reaper, runtime tools, report build
  input.ts      Input auto-detection and fetch plans
  compute.ts    ComputeSDK REST client (plan/create/command/destroy, chunked file upload)
  llm.ts        OpenAI-compatible chat client, presets, env config, loose JSON parsing
  agent.ts      LLM tool-calling analyst loop (list/read/inspect/run/background/evidence/finish)
  harness.ts    In-sandbox coding agent (OpenCode) install, config, mission prompt, command
  analyze.ts    Deterministic rule engine, verdict scoring, LLM evidence brief
  types.ts      Shared types (Evidence, StaticScan, ScanReport, ScanEvent, …)

bin/
  securesand.ts  Local CLI entry point

sandbox/
  decoys.sh          Plants fake credentials/canaries in the sandbox home + workspace .env
  run_monitored.sh   Runs a command under strace with canary env vars and timeout
  static_scan.py     Static artifact inventory/pattern scan → /tmp/monitor/static.json
  evidence.py        Parses strace, pcap, canaries, and snapshot diffs → evidence JSON

public/
  index.html    App shell
  styles.css    Minimal dark theme, responsive layout, history drawer, kaboom overlay
  fonts/        Self-hosted Geist and Geist Mono
  app.js        Frontend: settings, key setup gate, history drawer, NDJSON scan stream, report renderer
  _headers      Security/cache headers for Cloudflare static assets

wrangler.toml   Cloudflare Worker + static assets + custom domain config

tests/
  harness.test.ts       OpenCode config/command/mission building
  input.test.ts         Input detection cases
  analyze.test.ts       Rule engine / verdict thresholds
  evidence.test.ts      evidence.py parsing with synthetic strace + packets
  agent.test.ts         LLM tool loop against a mock LLM server
  mock-compute.test.ts  End-to-end scan against a mock ComputeSDK API + LLM fallback
```

### Backend API

| Method | Path | Purpose |
| --- | --- | --- |
| `GET` | `/api/health` | `{ ok, version }` |
| `GET` | `/api/config` | LLM presets, env key flags, limits |
| `POST` | `/api/validate-key` | Validate Compute SDK key via `/me` and quote a sandbox |
| `POST` | `/api/test-llm` | Send a tiny completion to the configured LLM |
| `POST` | `/api/scan` | Start a scan; returns `application/x-ndjson` event stream |

`/api/scan` streams events with `type`: `phase`, `log`, `sandbox`, `agent_step`, `cost`, `kaboom`, `report`, `error`. If the client aborts (Cancel scan or closing the tab), the server aborts the scan and destroys the sandbox.

### LLM agent tools

`list_files`, `read_file`, `inspect_command` (read-only, unmonitored), `run_monitored`, `start_background`, `stop_background`, `get_evidence`, `finish`. The agent is capped at 14 steps and checks the remaining time/cost budget before each model call.

## Security & sandbox lifecycle

- **Untrusted code only runs inside the sandbox.** The backend never executes artifacts locally; the browser only renders report data using `textContent`/DOM APIs (no `innerHTML` with untrusted content).
- **Immediate destruction**: after evidence is collected the scan calls `DELETE /sandboxes/{id}` and reports whether destruction succeeded. Any error/abort path also destroys the sandbox in `finally`.
- **Idle reaper**: a 5-second interval destroys the sandbox if there has been no sandbox interaction for 2 minutes while no command is in flight.
- **Cost cap**: from the `dryRun` quote's per-second rate, SecureSand computes the maximum milliseconds that fit under **$0.10**, shortens the scan budget accordingly, and aborts/cleans up when time or budget runs out. If the quoted rate makes even 25 seconds exceed the cap, the scan is refused before creating a sandbox. Free/promo sandboxes with a $0 rate use the default 240 s scan budget and 300 s sandbox timeout.
- **Monitoring caveats**:
  - `strace` payload capture is the authoritative source for artifact network activity; `tcpdump` is supplementary and can be affected by namespace traffic or link-layer differences (handled link types include Ethernet, Linux SLL/SLL2, raw IP).
  - `evidence.py` restricts pcap payload analysis to IPs the artifact connected to, avoiding unrelated platform daemon traffic in the same network namespace.
  - The sandbox is intentionally disposable and **not hardened**; isolation is the sandbox boundary, not in-sandbox security.
- **Decoys**: all fake secrets contain the marker `SECURESANDCANARY`. Detection of that marker in an outbound payload is treated as critical canary exfiltration.

## Verdict scoring

Weights: `critical` = 50, `high` = 25, `medium` = 10, `low` = 4, capped at 100.

- `dangerous` if any critical indicator exists or score ≥ 45
- `suspicious` if score ≥ 10
- `inconclusive` if nothing was run and no indicators were found
- `clean` otherwise

Indicators include: canary exfiltration, sensitive credential reads, data uploads, cloud metadata access (`169.254.169.254`), unknown external endpoints (standard package/CDN domains are treated as benign), persistence (shell rc files, autostart, systemd, cron, authorized_keys), destructive commands, staged files in `/tmp` with suspicious names, deleted files, system modifications, static critical/high/medium patterns, and more. Duplicate static findings are suppressed when runtime evidence already covers them.

## Testing

```bash
bun run typecheck   # tsc --noEmit
bun run test        # node --test tests/*.test.ts
```

The end-to-end test spins up a mock ComputeSDK API server that emulates `POST /sandboxes` (dryRun + create), `POST /sandboxes/{id}/commands`, `DELETE /sandboxes/{id}`, and `GET /me`, then asserts the full NDJSON event stream, sandbox destruction ordering, evidence mapping, verdict, and LLM fallback behavior. No real API key or network access is required for tests.

## Limitations

- **Coding-agent mode is experimental and privileged**: the agent can do whatever a developer with shell access could do inside the sandbox, and your LLM API key is written to the sandbox config (under `/tmp/monitor/agent-home`, readable by the artifact user) while it runs. Install of OpenCode needs the sandbox to reach `opencode.ai` (or npm/bun registries as fallback); if install fails, SecureSand falls back to the LLM analyst or deterministic probes and says so in the report. Agent runs are slower and less deterministic than direct probes.
- **Heuristic verdicts**: a `clean` verdict is not a guarantee — artifacts can behave differently based on environment, timing, or user interaction, and static rules/decoy detection are not exhaustive.
- **No browser rendering**: HTML artifacts are statically inspected but not opened in a browser, so client-side-only behavior is not observed.
- **Local CLI**: `bun link` installs the `securesand` command from a clone; scans use the local Node backend and the configured ComputeSDK sandbox.
- **LLM optional**: without an LLM key the analyst is deterministic; with a key the LLM only adds narrative and tool-driven probing, while the verdict remains evidence-based.
- **Sandbox images vary by provider**: SecureSand installs missing `strace`/`tcpdump` and creates an unprivileged user when it has root, but package installation requires the sandbox to have network access and a supported package manager. If `strace` cannot be installed, the scan still runs with snapshot/static evidence and says so in the logs.
- **Hosted runtime limits**: on Cloudflare Workers Free, a scan shares the per-request 10 ms CPU and 50-subrequest budgets. Deterministic scans fit; long LLM agent runs may hit the subrequest cap, so Workers Paid is recommended if you use the LLM analyst heavily. If the Worker is interrupted before its idle reaper runs, the sandbox is still bounded by its ComputeSDK lifetime timeout (up to ~8 minutes) rather than leaking indefinitely.
- **Deployment propagation**: immediately after a fresh deploy, Cloudflare may briefly return `404 / error code: 1042` on `workers.dev` while routing propagates (usually seconds, up to 1–2 minutes).
