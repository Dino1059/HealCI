# Deployment with Docker Compose

```mermaid
flowchart LR
    B[Browser on the host] -->|"127.0.0.1:8765 (the only published port)"| W
    subgraph private["compose network healci_private (nothing here is published)"]
        W["web: nginx, :8080<br/>static dashboard, CSP, /api proxy"] -->|"http://api:9100"| A["api: gunicorn + Flask, :9100<br/>scanner, agents, KB, models"]
        A -.->|"http://ollama:11434 (profile llm)"| O["ollama :11434"]
        C["cli: one-shot healci commands<br/>(profile tools)"]
    end
    A --- V[("volume healci-data<br/>/app/data")]
    C --- V
    O --- M[("volume ollama-models")]
    A -->|outbound only| N[(Internet: scan targets, NVD/OSV/KEV/EPSS)]
```

## What is published

| service | image | listens on | reachable from |
|---|---|---|---|
| `web` | nginx-unprivileged 1.30 (alpine) | 8080, published as `127.0.0.1:${HEALCI_PORT:-8765}` | the host, over loopback only |
| `api` | python 3.12-slim, gunicorn | 9100 | `web`, over the private network |
| `ollama` (profile `llm`) | ollama 0.40.14 | 11434 | `api` and `cli`, over the private network |
| `cli` (profile `tools`) | same image as `api` | none | runs a command and exits |

The `api` container has no port binding (`docker inspect` shows `PortBindings: {}`). `expose` in the compose file only documents 9100.
Service names (`api`, `ollama`) resolve through Docker's DNS on the `private` network, so no address is configured anywhere.

## Commands

```bash
docker compose up -d --build                    # build and start web + api; waits for health checks
docker compose --profile llm up -d              # also start the local Ollama service
docker compose run --rm cli kb-collect          # KB download (set NVD_API_KEY for speed)
docker compose run --rm cli kb-build
docker compose run --rm cli lab-run --n 300 --seed 1 --shadow --no-models
docker compose run --rm cli build-datasets
docker compose run --rm cli train
docker compose run --rm cli experiments
docker compose run --rm cli scan targets/lab.yaml --profile passive
docker compose logs -f api
docker compose down                             # keep the data volume
docker compose down -v                          # also delete it
```

Run `kb-collect` and `kb-build` before `lab-run` on an empty volume; the order is the same as in the README quick start.

## Settings

Put overrides in `.env` next to `compose.yaml` (see `.env.example`).

| variable | default | meaning |
|---|---|---|
| `HEALCI_BIND` | `127.0.0.1` | host address the front end listens on |
| `HEALCI_PORT` | `8765` | host port of the front end |
| `HEALCI_UID`, `HEALCI_GID` | `10001` | user the backend runs as; on Linux set them to `id -u` and `id -g` when using bind mounts |
| `HEALCI_CONFIG` | none | YAML merged over `config/default.yaml`, a path inside the container |
| `HEALCI_OLLAMA_URL` | `http://ollama:11434` | LLM endpoint; `http://host.docker.internal:11434` for an Ollama on the host |
| `NVD_API_KEY` | none | passed to the collectors |
| `COMPOSE_FILE` | `compose.yaml` | set to `compose.yaml:compose.bind.yaml` for host bind mounts |

## Where data and config live

* **Data** (`/app/data`: raw downloads, KB snapshot, store, datasets, models, reports) is the named volume `healci-data`
  (`healci_healci-data` with the default project name). It is not in any image. Back it up or export it with
  `docker compose cp api:/app/data/. ./data-export` (the stack must be running).
* **Existing data:** `docker/seed-data.sh [DIR]` streams a data directory into the volume as a tar archive, so no bind mount is needed.
* **`config/` and `targets/`** are baked into the image. After editing the scan gates, the opt-out list or a target registry, run
  `docker compose up -d --build`. Only the layers after the dependency install are rebuilt.
* **Bind mounts instead:** `docker compose -f compose.yaml -f compose.bind.yaml up -d` mounts `./data`, `./config` and `./targets`, so
  data is visible on the host and edits to config and targets apply on restart. Two conditions: Docker must be allowed to read the folder
  (on macOS, Docker Desktop is refused access to `~/Downloads`, `~/Desktop` and `~/Documents` unless you grant it in System Settings,
  Privacy & Security, or move the project), and no host process may use `./data/healci.sqlite` at the same time.

## Security measures

* The front end binds to loopback. The dashboard has **no login** and can start scans of registry targets, so do not publish it to a
  shared network without authentication in front of it.
* nginx accepts `GET` and `HEAD` on `/api/`, and `POST` only with `Content-Type: application/json`; everything else gets 415. A page on
  another origin cannot send that content type without a CORS preflight, and the API sends no CORS headers, so a cross-site form post
  cannot start a scan. It does not protect against DNS rebinding; the loopback binding and an authenticating proxy are the defences there.
* nginx sends a Content-Security-Policy (`default-src 'none'`, scripts and styles from `'self'`, no framing) and the usual hardening headers.
  The dashboard inserts remote data only through `textContent`, and the policy backs that up.
* Containers run as a non-root user with a read-only root filesystem, a tmpfs `/tmp`, all capabilities dropped and `no-new-privileges`.
* The scope guard, the process gates in `scan.*` and `docs/ETHICS_AND_SCOPE.md` apply unchanged inside the container.
* The private network is not an air gap. `api` and `cli` need outbound access to scan registry targets and to download the knowledge base,
  and `ollama` needs it once to pull a model.

## The local LLM

`docker compose --profile llm up -d`, then pull a model once: `docker compose exec ollama ollama pull qwen2.5:14b-instruct`.
A Linux Docker host with an NVIDIA GPU also needs the GPU reservation added to the `ollama` service. **On a Mac, containers cannot use
the GPU**, so a 14B model in the container is slow; run Ollama natively and set `HEALCI_OLLAMA_URL=http://host.docker.internal:11434`
instead, leaving the `llm` profile off.

## Verified on 2026-11-03 (Docker Desktop 29.8.1, macOS, Apple silicon)

* Both images build; the 20 tests pass inside the backend image; scikit-learn and numpy are pinned to the versions the models were
  trained with (`docker/constraints.txt`), and the severity, exploit and critic models load without warnings.
* The stack starts healthy from an empty volume (every endpoint returns 200) and from a volume seeded with the existing data
  (707 targets with findings, 325,880 CVEs in the KB). Data survives `down` and `up`.
* Only `127.0.0.1:8765` is published; the host cannot connect to port 9100; `web` reaches `api` by name; a container on another
  network cannot resolve `api`.
* Cross-site style POSTs get 415; JSON POSTs reach the API. All five dashboard tabs load behind the CSP with no console errors.
* The `api` container can reach the Internet. After `api` is stopped, the front end returns 502 for `/api` and recovers when `api`
  starts, without restarting `web`.
* `cli lab-run` ran against a scratch volume.

**Not verified:** the `ollama` service (the 3.4 GB image was not pulled; only `docker compose --profile llm config` was checked), the
bind-mount overlay (blocked on this machine by the macOS folder permission above), running on Linux or x86-64, a real scan started from the
dashboard inside the container, and long jobs such as the full NVD download inside the container.
