# Scope, consent and responsible conduct

HealCI can look at websites. That is useful for the owners of small businesses, and it is also exactly what an attacker does, so the
tool is built to refuse by default and to record why every target is in scope. This file is the policy the code enforces
(`code/healci/scan/scope.py`) and the process around it.

## What the code enforces

1. **Registry only.** A target is scanned only if it is in a registry file with a recorded `authorization.basis`:
   `lab_local` (your own fixture), `lab_public` (published for testing, needs an `evidence_url`), `consented` (needs `ref` and
   `granted_at`), `passive_public` (no consent).
2. **Passive, browser-equivalent profile** for everything without consent: DNS lookup, one TLS handshake, `GET /` over HTTPS and over HTTP,
   at most 3 same-site redirects, body capped at 1 MB, 1 request per second per host, a User-Agent that names the project, a contact
   address and an opt-out page. Nothing is submitted, guessed, crawled or fuzzed.
3. **Process gates for `passive_public`.** The scan is refused unless `scan.contact_email`, `scan.opt_out_url` and `scan.ethics_ref`
   are filled in. The ethics reference is the sign-off of your supervisor or ethics board for the list of sites.
4. **`active_light` only with consent or a test site.** It adds GET requests for a fixed list of 14 well-known paths (`/.git/HEAD`, `/.env`,
   `/phpinfo.php`, backup file names, `xmlrpc.php`, ...). Only status, content type, length and "did a signature match" are kept; the file
   contents are discarded immediately. No authentication, no payloads, no write methods.
5. **Always refused:** `.gov.vn`, `.mil.vn`, `.edu.vn`, `.gov`, `.mil`; IP literals; hosts resolving to private address space (unless
   `lab_local`); anything in `config/optout.txt`.
6. **Remote data is untrusted.** Text from scanned sites (titles, banners, evidence excerpts) is stored as data and shown in the
   dashboard with `textContent`; it is never executed and never used as instructions for an agent.
7. **Agents cannot widen scope.** The patch vocabulary is closed, A3 operations are rejected, and verification runs on a simulated copy
   of the site: no agent ever sends a write request to a real site.

## What the code cannot enforce, and you must

* **Consent.** For real SME sites, get written consent from the owner (a one-page form: who you are, what is looked at, what is kept, how
  to withdraw). Store its id in `ref`. A chamber of commerce, an SME association or the university's industry contacts are natural
  channels. Without consent you are limited to the passive profile, and you should still have your ethics approval first.
* **The law.** Vietnam's cybersecurity law and penal code, and the law where the site is hosted, treat unauthorised access to computer
  systems as an offence. Passive requests of the kind a browser makes are widely done in measurement research, but "widely done" is not
  a legal opinion: ask your supervisor and the university's legal or ethics office before scanning any real site, and keep their answer.
* **Coordinated disclosure.** Tell owners what you found, privately, with the Vietnamese report (`reports/<run>/<site>.vi.md`), before
  anything is published. Publish only aggregates in the thesis; never name a site with an unfixed serious finding.
* **Data minimisation.** Keep what the data format keeps (no bodies, no cookie values). Delete a site's records when its owner asks;
  add the domain to `config/optout.txt`.

## What the thesis may and may not claim

* Results on `lab_synthetic` data are results about the *method and the pipeline*, not about the Vietnamese SME web. Every probability
  in `lab/gen.py` is an assumed prior.
* Prevalence statements about real SME sites need real consented (or ethically approved passive) data, an estimate of selection bias,
  and confidence intervals computed per site, not per finding.
* A fix is "verified on a simulated copy". The report says so and lists what the simulation could not test.
