# Re-run on the expanded PHP-platform component universe (2026-11-04)

This run answers the request: *collect data from the top-50 open-source PHP platforms on GitHub
and a corpus of SME-style websites, then run the whole pipeline and models again.* It supersedes the
synthetic-data rows of [`EXPERIMENTS.md`](EXPERIMENTS.md); the real-public-data models (severity,
exploitation) are retrained on the same KB snapshot and are unchanged, which is the expected control.

## Scope and honesty (read first)

* **No real website was scanned.** The request originally named live sites (via hosocongty.vn, and later a
  list of Vietnamese banks, carriers and state enterprises). Those were **not** scanned: the scope guard
  (`scan/scope.py`) only admits `lab_local`, `lab_public` (test sites) or `consented` targets with a recorded
  `ref`/`granted_at`, and a chat assertion of consent is not a signed, scoped authorization — least of all for
  banking and critical infrastructure. See [`ETHICS_AND_SCOPE.md`](ETHICS_AND_SCOPE.md).
* The **SME corpus is synthetic** (`data_origin=lab_synthetic`, `*.lab.test`). Every probability in the
  generator is an assumed prior, not a measurement of the real Vietnamese SME web.
* The **GitHub top-50 PHP platforms** are real, public OSS. They are used two ways: (a) a reference catalog with
  real CVE/KEV counts, and (b) the 11 web-fingerprintable ones are wired into the synthetic generator so the
  pipeline has real CMS findings to process. Passive version detection is modelled only where a browser-visible
  signal (the `<meta name="generator">` tag) could realistically carry a version; platforms that do not disclose
  one are detected as *present, version unknown* and produce no CVE match.

## 1. Data constructed

### 1a. GitHub top-50 open-source PHP platforms
`data/datasets/php_platforms/github_top50_php.json` — 50 popular OSS PHP projects, each mapped to its NVD CPE and
OSV package, with **real counts from KB snapshot kb-20261103**.

| | |
|---|---|
| platforms | 50 (CMS, e-commerce, LMS, forums, CRM/ERP, frameworks, libraries, tools) |
| web-fingerprintable | 27 |
| wired into the running pipeline | 11 |
| distinct CVEs across mapped CPEs | **3,062** |
| CISA-KEV-listed among them | **26** |
| GitHub stars | fetched live for the top 21; null afterwards (public API rate limit — not fabricated) |

Highest CVE coverage (real): Magento 407 (6 KEV), Moodle 358, MediaWiki 284, Joomla 252 (2 KEV),
Nextcloud 216, GLPI 176, WordPress 159 (4 KEV), Drupal 135 (8 KEV), snipe-it 135, Dolibarr 133, phpMyAdmin 113.
Libraries/tools with no mapped CVE in this KB (composer, carbon, monolog, phpstan, php-parser, slim, bagisto,
passbolt) are reported with count 0 rather than dropped.

### 1b. Synthetic SME corpus
A new `php_app` archetype (lab/`php_catalog.py`, `gen.py`) makes synthetic SME sites run self-hosted PHP
platforms beside the existing WordPress / SaaS-builder / VPS / CDN / legacy-IIS / hardened mix.

* **550 unique sites** across seeds 1–3 (250 + 150 + 150), composition:
  wp_shared 156, **php_app 89**, saas_builder 87, vps_nginx 86, cdn_front 56, hardened 39, legacy_iis 37.
* **9,109 findings**; **1,716 COMP-VULN**, by component kind:
  WordPress core 477, JS library 460, server/PHP 460, WordPress extension 274, **new PHP CMS 45**
  (spread over all 11: PrestaShop, OpenCart, Joomla, Drupal, MediaWiki, Moodle, TYPO3, GLPI, Magento,
  Dolibarr, phpMyAdmin). The CMS share is deliberately modest because passive version disclosure is modelled
  conservatively and the agents run on the T0 (as-of-cutoff) KB view.

## 2. Pipeline outcomes (self-healing loop)

Shadow runs (heuristic validator, every candidate verified for labels) and the trained-model run:

| run | sites | findings | verified-fix | escalated | unresolved | rejected | advice-only |
|---|---|---|---|---|---|---|---|
| train1 (s1) shadow | 250 | 3,212 | 2,318 | 100 | 568 | 179 | 47 |
| train2 (s2) shadow | 150 | 1,954 | 1,402 | 70 | 361 | 91 | 30 |
| train3 (s3) shadow | 150 | 1,989 | 1,432 | 53 | 354 | 118 | 32 |
| **modelrun (s2) with trained models** | 150 | 1,954 | **1,491** | 77 | 274 | 73 | 39 |

The trained models lift verified-fix on the same seed-2 sites from 1,402 (heuristic/shadow) to 1,491 and cut
unresolved from 361 to 274.

## 3. Models

### 3a. Real-public-data models (temporal split, test = CVEs after T0 2025-01-01) — control, unchanged
| model | test | result | baseline |
|---|---|---|---|
| severity band (M-S), CVSS hidden | 133,927 | acc 0.608, macro-F1 0.433, **QWK 0.480**, within-one-band 96.0% | CWE-majority QWK 0.322; majority-class QWK 0 |
| exploitation (in KEV) | 138,661 (401 pos) | **AUROC 0.835**, AP 0.064, ECE 0.035 | CVSS-only AUROC 0.775, AP 0.013 |

Identical to the prior run, as expected: these train on the KB, not on the synthetic corpus. They confirm the
re-run is stable.

### 3b. Synthetic-corpus models (by-site split) — retrained on the expanded corpus
| model | test | result | baseline | change vs prior |
|---|---|---|---|---|
| validator (M-V), COMP-VULN | 253 matches | AUROC **0.930**, acc 0.870, ECE 0.056 | heuristic AUROC 0.912, ECE 0.245 | **now beats the heuristic and passes the gate** (prior: 0.905 < 0.920, failed → agents used the heuristic) |
| validator, all findings | 1,320 | AUROC 0.988, acc 0.975, ECE 0.010 | heuristic AUROC 0.985 | ~same |
| critic (M-C) | 3,818 | AUROC 0.988, ECE 0.013; top-1 of mixed sets verified **97.8%** | random pick 51.6% | ~same (prior 98.2% / 52.4%) |

The headline change from the new data: the extra CMS COMP-VULN variety gives the validator model enough signal
to **overtake the hand-written heuristic on component matches** (AUROC 0.905 → 0.930, ECE 0.25 → 0.06), which it
did not in the prior run. The orchestrator will now use the learned validator rather than falling back.

Datasets built (v2): severity train 167,409 / test 133,927; exploit train 167,645 / test 138,661;
validator train 5,118 / test 1,320; critic train 14,522 / test 3,818; actor-SFT train 8,027 / test 2,099.

## 4. Agent designs on held-out sites (seed 900, never trained on; sampling actor, 50% flawed)
| design | verified-fix (95% Wilson) | verifier calls / finding |
|---|---|---|
| single-shot, 1 candidate, no critic | 47.7% [45.4, 50.1] | 3.20 |
| multi-agent loop, 4 cand., 3 rounds, no critic | 77.2% [75.3, 79.1] | 4.81 |
| critic-selected, 4 cand., 1 round | 78.2% [76.3, 80.0] | 3.68 |
| **actor-critic loop, 4 cand., 3 rounds** | **78.9% [77.0, 80.7]** | 3.80 |
| template actor (no sampling noise; ceiling) | 89.9% [88.5, 91.2] | 3.79 |

Same story as before on the expanded held-out set that now includes php_app sites: the critic buys most of the
gain (single-shot → critic-selected is +30 points at *fewer* verifier calls than the uncritiqued loop), the full
actor-critic loop is the best non-oracle design, and ~10 points remain to the catalog ceiling.

## 5. Caveats
* Synthetic priors; not evidence about real sites (§Scope). Wilson intervals treat findings as independent, but
  same-site findings are correlated — use a site-level bootstrap in the thesis.
* The new CMS versions are passively detected only via the generator tag at modelled rates; a real deployment
  would also use active_light file-disclosure checks (e.g. CHANGELOG), which this prototype deliberately avoids
  storing bodies for. So CMS COMP-VULN counts here are a floor, not an estimate of real prevalence.
* KB snapshot kb-20261103; the as-of view hides post-cutoff advisories from the agents by design.
* Prior data (store, lab_truth, trajectories) backed up under `data/_pre_php50_backup/` for before/after
  comparison; original PowerPoint and thesis files untouched.
