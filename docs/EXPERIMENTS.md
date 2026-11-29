# Experiments run so far (2026-11-03)

All numbers below were produced by the code in this repository (`healci experiments`, `healci train`, the Ollama smoke test) and are stored in
`outputs/experiments/latest.json` and `data/models/*/*/metrics.json`. Read the caveats: three of the four experiments use synthetic data.

## 1. Models trained on real public data (temporal split, test = CVEs published after the T0 cutoff 2025-01-01)

Knowledge-base snapshot `kb-20261103`: 325,880 CVEs (2016 to 2026-11-03), 187,219 before T0 and 138,661 after; 1,567 of 1,766 CISA KEV entries
matched; 231k npm and 7.4k Packagist OSV advisories; 398,815 EPSS scores (2026-11-02); 1,046 CWE entries.

| model | test set | result | baseline |
|---|---|---|---|
| severity band (M-S), CVSS hidden | 133,927 CVEs | accuracy 0.608, macro-F1 0.433, **quadratic kappa 0.480**, within one band 96.0% | most-frequent band per CWE: kappa 0.322; majority class: 0 |
| severity band, NVD-scored subset | 31,061 | kappa 0.607, accuracy 0.664 | |
| severity band, CNA-scored subset | 102,866 | kappa 0.439, accuracy 0.591 | |
| exploitation (listed in KEV) | 138,661 CVEs, 401 positives | **AUROC 0.835**, average precision 0.064, ECE 0.035 | CVSS score alone: AUROC 0.775, AP 0.0126 |

Caveats. Labels are CVSS qualitative bands, a measure of severity rather than risk. 77% of post-T0 scores come from CNAs, not NVD, and the two
differ systematically (see the split rows). KEV labels are right-censored: recent CVEs have had less time to be listed, so true positives are
under-counted and AP is pessimistic. EPSS was deliberately not used as a feature because it encodes later observations. The class "low" is rare
(3,097 training examples) and is predicted poorly.

## 2. Models trained on synthetic lab data (assumed priors; not evidence about real sites)

| model | held-out sites | result | gate |
|---|---|---|---|
| validator (M-V) | 1,348 findings, 255 component matches | COMP-VULN: AUROC 0.905, accuracy 0.863, ECE 0.066 | heuristic: AUROC 0.920, accuracy 0.804, ECE 0.306. **Fails the AUROC gate, so agents use the heuristic.** |
| critic (M-C) | 3,696 candidates | AUROC 0.988, ECE 0.007; in 835 candidate sets mixing good and bad patches its top-1 is verified **98.2%** of the time | random pick 52.4% |

The heuristic validator encodes the same rules the generator uses (distribution banner, `?ver=` parameters), so on this benchmark it is
close to an oracle; the comparison says little about real sites. The critic's flaws (invalid header values, partial paths, scanner-gaming) are visible
in its features by construction; the result shows the mechanism works, not that it will transfer to LLM-generated patches.

## 3. Agent designs on held-out synthetic sites (150 sites, seed 900, never used in training; sampling actor with 50% flawed proposals)

| design | verified-fix rate (95% Wilson) | verifier stages per finding |
|---|---|---|
| single-shot, 1 candidate, no critic (single agent) | 47.5% [45.2, 49.8] | 3.16 |
| retry loop, 4 candidates, 3 rounds, no critic | 75.0% [73.0, 76.9] | 4.69 |
| critic-selected, 4 candidates, 1 round | 79.7% [77.8, 81.5] | 3.69 |
| **actor-critic loop**, 4 candidates, 3 rounds | **81.6% [79.8, 83.3]** | 3.80 |
| template actor, no sampling noise (ceiling for this catalog) | 88.6% [87.0, 90.0] | 3.75 |

Reading. The critic buys most of the gain. Critic selection alone (one round) beats the uncritiqued retry loop by 4.7 points while using 21% fewer
verifier stages; the full actor-critic loop beats it by 6.6 points with 19% fewer stages, and beats a single shot by 34 points. Extra rounds add about
2 points on top of critic selection (79.7% to 81.6%), within the overlap of the intervals. The remaining 7 points to the ceiling are findings for
which the catalog has no candidate that passes all verifiers.

Caveats. (a) Intervals treat findings as independent, but findings from one site are correlated, so they are too narrow; use a site-level bootstrap in
the thesis. (b) The sampling actor ignores critique text, so this experiment measures *selection and resampling*, not the value of critique
feedback; testing feedback needs an LLM actor. (c) "Verifier stages" counts V1-V4 stages executed, a cost proxy, not LLM tokens. (d) A bug found
while running this experiment (every candidate, not only the verified one, was excluded from later rounds) halved the retry loop's apparent
benefit (51.9% instead of 75.0%); it was fixed and all downstream data regenerated. This is the kind of error the experiment harness exists to catch.

## 4. Local LLM actor smoke test (Ollama `qwen2.5:14b-instruct`)

Single-shot, one candidate per finding, nine findings from easy-to-moderate rules on synthetic sites: **8 of 9 verified**; the failure was a partial
banner fix (removed `Server` but left `X-Powered-By`), caught by V4. An earlier prompt without per-operation examples produced two proposals
with malformed extra operations and two cookie patches that omitted the flag to set (rejected by V1/V2), which is why the prompt now includes an example for
every operation. Nine findings is a smoke test, not a result; a proper comparison needs hundreds of findings, several seeds and a prompt-only versus
fine-tuned contrast (`docs/ACTOR_TRAINING.md`).

## 5. Real network scan of sites published for scanner testing (passive profile)

Ten registry sites; four badssl.com hosts are built with known TLS faults. Across two runs all four faults were detected correctly
(`expired` certificate, `self-signed`, `untrusted-root`, `wrong.host` hostname mismatch); in a given run a host is missed when this network resets
the connection, and two vulnweb.com hosts time out from here and are reported as unreachable. The validator rejected the distribution-banner component
matches (Apache 2.4.7 Ubuntu: 61 advisories, 2 KEV; nginx 1.10.3 Ubuntu: 14) as probable back-ports, and the report lists them as "unconfirmed" with how to check.
This is a functional check of the scanner on ten sites, not a measurement of anything about SMEs.
