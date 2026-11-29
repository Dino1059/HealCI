# Manual (offline) scan from a capture bundle

`healci scan-zip` runs a full scan — fingerprint, KB match, validator, severity,
actor/critic heal loop, twin verification, EN/VI report — against a saved **capture
bundle** (`.zip`) instead of a live site. It uses the trained models already in
`data/models/*/LATEST`, needs no server and no network, and lets anyone reproduce or
hand off a scan with a single file.

```bash
# scan the shipped sample
.venv/bin/healci scan-zip samples/php-shop-demo.capture.zip --profile active_light

# then view it in the dashboard (pick the run in the "Scan run" dropdown)
.venv/bin/healci serve --port 8766
```

Flags: `--profile {passive,active_light}` (default `active_light`), `--actor
{rules,ollama}` (default `rules`), `--no-heal` to scan without the heal loop.

## From the dashboard

The **Targets & scan** tab has a **"Manual scan — upload a capture bundle (.zip)"**
card: choose a `.zip`, pick a profile, and click **Upload & scan**. It posts to
`POST /api/scan-zip` (multipart `file` + `profile`), runs the same offline scan in a
background job, and the new run appears in the **Scan run** filter when it finishes.
Uploads are capped at 32 MB.

The scope guard still applies: the bundle's `authorization.basis` must pass the same
check a registry target would (a synthetic demo uses `lab_local` with a `*.lab.test`
host; a capture of a real site you were authorised to fetch uses `consented` with a
`ref` and `granted_at`).

## Bundle format

A `.zip` containing `manifest.json` plus the body files it references:

```
my-site.capture.zip
├── manifest.json
├── index.html            # the home page body
└── files/
    ├── env               # body returned for /.env
    └── git-HEAD          # body returned for /.git/HEAD
```

`manifest.json`:

| field | meaning |
|---|---|
| `url` | origin to present, e.g. `http://shop.demo.lab.test/` |
| `authorization` | `{basis, ref, granted_at?, max_profile}` — as in `targets/*.yaml` |
| `org` | `{sector, size, province}` |
| `tags` | optional list |
| `default_headers` | lower-case header → value, sent on every response (set `server`, `x-powered-by`, …) |
| `set_cookie` | raw `Set-Cookie` lines, attached to HTML responses |
| `tls` | optional `{supported, protocol, cert, verify_error_class, …}`; omit for HTTP-only |
| `responses` | `path → {status, body_file \| body, content_type?}`. Must include `"/"`. Other paths answer the `active_light` probes (`/.env`, `/.git/HEAD`, `/phpinfo.php`, `/backup.sql`, `/server-status`, …). Unlisted paths return 404. |

Component versions are fingerprinted from exactly these inputs — the `server` /
`x-powered-by` banners, the home page's `<meta name="generator">` tag, and the asset
URLs it references — so an outdated stack in the bundle produces the same `COMP-VULN`
findings a live scan would.

## Making your own bundle

Edit `samples/php-shop-demo/` and regenerate, or copy the builder as a template:

```bash
python3 samples/build_capture_zip.py        # -> samples/php-shop-demo.capture.zip
```

To capture a real site you are authorised to scan, save its home page body and the
response headers into the layout above, set `authorization.basis: consented` with
your `ref`/`granted_at`, and list any extra paths under `responses`.
