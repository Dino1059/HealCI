# php-shop-demo — a sample PHP repo to test HealCI

A deliberately **outdated, insecure** PHP storefront ("Cửa Hàng Huyền"), built to
exercise the whole HealCI pipeline — scan → fingerprint → KB match → validate →
rate severity → propose a fix → verify on a twin → bilingual report — on a realistic
small-business PHP site, end to end.

It is the *input*; HealCI is the thing under test. Everything runs on `127.0.0.1`
and nothing is sent anywhere.

## What is wrong with it (on purpose)

| Layer | Problem baked in | HealCI rule(s) it should trip |
|---|---|---|
| Platform | `<meta generator>` says **PrestaShop 1.6.1.4** (end-of-life) | `COMP-VULN` (critical, ~43 CVEs) |
| Front-end libs | **jQuery 1.12.4** (exploited in the wild / KEV), **Bootstrap 3.3.7**, **moment.js 2.19.3**, loaded from CDNs with no SRI | `COMP-VULN` ×3, `CONTENT-NO-SRI` |
| Server stack | `Server: Apache/2.4.29`, `X-Powered-By: PHP/7.2.24` | `COMP-VULN` ×2, `HDR-SERVER-VERSION` |
| Transport | plain HTTP, password login form posts over `http://` | `TLS-NO-HTTPS`, `CONTENT-FORM-INSECURE` |
| Headers | no CSP / X-Frame-Options / X-Content-Type-Options / Referrer-Policy / Permissions-Policy | 5× `HDR-*-MISSING` |
| Cookies | `PHPSESSID` with no `HttpOnly` / `SameSite` | `COOKIE-NO-HTTPONLY`, `COOKIE-NO-SAMESITE` |
| Exposed files | `.git/HEAD`, `.env` (DB + Stripe secrets), `phpinfo.php`, `backup.sql`, `server-status` reachable | `EXP-GIT`, `EXP-ENV` (critical), `EXP-PHPINFO`, `EXP-BACKUP`, `EXP-SERVER-STATUS` |

## Files

```
php-shop-demo/
├── public/index.php      real front controller (the entry point Apache serves)
├── public/index.html     the rendered home page (served as-is by serve.py)
├── src/Product.php       catalogue model rendered into the page
├── composer.json         pins the outdated dependencies
├── .htaccess             Apache config — note what security rules are missing
├── .env                  committed secrets (the mistake EXP-ENV catches)
└── serve.py              local HTTP harness so it is scannable without PHP
```

## Run it

From the `healci/` project root, with the venv already set up:

```bash
# 1) serve the shop on 127.0.0.1:8099 (no PHP needed)
python3 samples/php-shop-demo/serve.py --port 8099 &

# 2) scan it with the trained models, heal, and write EN/VI reports
.venv/bin/healci scan targets/sample_php.yaml --profile active_light --actor rules

# 3) open the dashboard to see the run (uses data/models/*/LATEST)
.venv/bin/healci serve --port 8766     # http://127.0.0.1:8766
```

`targets/sample_php.yaml` is what authorises the scan: `basis: lab_local` keeps it
inside the scope guard's localhost allowance. `--profile active_light` is what lets
the scanner probe for the exposed `.env` / `.git` / backups (a `lab_local` target is
allowed to; a non-consented real site is not).

**With PHP installed** you can serve the genuine application instead and get the same
findings:

```bash
php -S 127.0.0.1:8099 -t samples/php-shop-demo/public
```

> This repo is synthetic and for testing only. The secrets in `.env` are fake.
