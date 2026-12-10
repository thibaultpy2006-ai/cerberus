# Cerberus

[![tests](https://github.com/thibaultpy2006-ai/cerberus/actions/workflows/tests.yml/badge.svg)](https://github.com/thibaultpy2006-ai/cerberus/actions/workflows/tests.yml)

A **defensive deception and automated response** framework: fake services (decoys) detect an attacker, an explainable score rates how dangerous they are, and a response engine blocks them, behind guardrails.

> A learning project in defensive security (SOC / Blue Team). It is not a production product: see [Known limitations](#known-limitations).

## Why decoys?

No legitimate user has any reason to touch a fake service. Every interaction is therefore a signal: very few alerts, but almost all of them relevant. Cerberus then chains triage and response, the way a SOC does.

```text
   DETECT                  DECIDE                    ACT
┌────────────┐        ┌─────────────────┐        ┌──────────────────┐
│ SSH decoy  │ ─────▶ │ Score 0-100     │ ─────▶ │ SOAR engine      │
│ (asyncssh) │ events │ 4 criteria,     │ score  │ allowlist        │
└────────────┘        │ reasons +       │ ≥ 50   │ 1 h block        │
      │               │ MITRE ATT&CK    │        │ nftables         │
      ▼               └─────────────────┘        └──────────────────┘
FastAPI API ──▶ SQLite (Decoys · Events · Incidents · BlockedIPs)
```

## Quick start

```bash
python3 -m venv venv && venv/bin/pip install -r requirements.txt
venv/bin/pytest   # 58 tests

# API (SIMULATION mode by default: nothing is actually blocked)
export CERBERUS_API_KEY="a-key-of-at-least-16-characters"
venv/bin/uvicorn cerberus.main:app --port 8000

# SSH decoy, in another terminal (listens on 127.0.0.1:2222 by default)
venv/bin/python -m cerberus.decoy_ssh
```

The application code contains no hard-coded key, and the API refuses to start without a key of at least 16 characters. Only the demo script uses a throwaway key, inside its isolated network.

## End-to-end demo with real nftables

```bash
bash demo/enforce_demo.sh   # detects venv/; otherwise: PY=/path/to/python bash demo/enforce_demo.sh
```

The script creates a **throwaway network namespace** (`unshare -Urn`, no root needed): the nftables rules do not affect the host and disappear at the end. Observed result:

| Step | Result |
|---|---|
| SSH brute force from an unprotected IP | 15 attempts refused by the decoy, then **silence** (packets dropped) on the 16th |
| Firewall | `{ 10.99.0.2 timeout 12s ... }` in the real nftables set |
| Same attack from an allowlisted IP | 40 attempts, score 50 (high), **never blocked** |
| After expiry | the kernel removes the entry on its own; the IP is served again |

Requirements: Linux, `nft`, `ip`, and unprivileged user namespaces. Verified on kernel 6.8, nftables 1.0.2, Python 3.10. **Not verified on WSL2 or on a real network card** (demo traffic goes through the loopback interface).

## Scoring

Rules, not machine learning: every point comes with a readable reason (returned by the API).

| Criterion | Points |
|---|---|
| Severity of the most serious action | scan 5 · connect 8 · login_attempt 25 · command 30 |
| Repetition (5 min) | ≥3 events: 6 · ≥5: 12 · ≥10: 20 · ≥30: 25 |
| Number of different decoys touched | 2: 10 · 3 or more: 20 |
| Suspicious content (per family) | 12 per family, max 25 |

Levels: `low` < 30 ≤ `medium` < 50 ≤ `high`. Blocking starts at `high`. A moderate brute force (12 attempts in 5 min) scores 45; a sustained one (≥30) reaches 50. All settings are at the top of `cerberus/scoring.py`.

Each incident is annotated with the **attempted MITRE ATT&CK techniques** (T1110 Brute Force, T1046, T1105, etc., with links); this annotation does not affect the score.

## API

Every route except `/health` requires the `X-API-Key` header.

| Route | Purpose |
|---|---|
| `POST /decoys` | register a decoy |
| `POST /events` | receive an event (validate, attach to the IP's incident, rescore, decide) |
| `GET /incidents` | incidents with score, level, reasons, ATT&CK techniques |
| `GET /blocked` | active blocks (or all of them with `?active_only=false`) |
| `POST /blocked/{id}/release` | manual release by the analyst |

## Automatic blocking guardrails

- **Simulation by default**: the engine logs "I would have blocked X". Real mode requires `CERBERUS_MODE=enforce`.
- **Allowlist mandatory in real mode** (`CERBERUS_WHITELIST`); loopback is always protected. IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) cannot bypass the list.
- **Temporary blocks** (1 h by default), expired **by the kernel** (nftables timeout) even if the application crashes.
- **One active block per IP and one open incident per IP**, enforced by unique indexes in the database (not only by code).
- **No shell**: `nft` commands are run with an argument list, and the IP is revalidated right before.
- **Untrusted input**: actions restricted to a closed list, payload truncated to 4096 characters, IP normalised, API key compared in constant time.
- If the firewall call fails, the IP is **not** marked as blocked in the database.

## Known limitations

- **No real validation on WSL2/Kali or on a physical network interface** (see the demo).
- **No repeat-offender memory**: after expiry, a returning attacker starts a fresh incident (score back to zero).
- **Keyword-based detection, easy to evade** (encoding, obfuscation). It catches noisy attackers and bots, not stealthy ones.
- **ATT&CK mapping is a heuristic**: a decoy sees *attempts*, not compromises. Technique IDs were checked on 2026-11-23; ATT&CK evolves.
- **The SSH decoy is low-interaction**: it refuses every login, so it never sees commands or payloads (content families are tested on the scoring engine, not yet fed by a decoy that would accept a session).
- **Thresholds tuned by hand**, without sustained real traffic. Blocking thresholds need adjusting on real data.
- SQLite, single process, **no schema migrations**, no per-user authentication, no encryption between decoy and API (put it behind TLS).
- No Dockerfile yet.

## What this project is not

Honeypots such as Cowrie, OpenCanary or T-Pot, or Wazuh's active response, already exist and are more complete. Cerberus rebuilds the whole chain (detection → triage → response) to understand it end to end.

## Roadmap

- Repeat-offender memory, HTTP decoy, medium-interaction SSH decoy
- WebSocket alerts and a dashboard
- Dockerfile, migrations (Alembic)
- Validation on a real network interface

## Transparency

This project was designed and validated module by module with the help of an AI assistant (Claude). Every module comes with tests; design choices and their trade-offs are documented in the code.

## Responsible use

Deploy only on systems you own or are responsible for. Do not expose the decoy on a network without deciding so explicitly (`CERBERUS_DECOY_BIND`). Real blocking can lock you out: fill in the allowlist.

## Licence

MIT, see [LICENSE](LICENSE).
