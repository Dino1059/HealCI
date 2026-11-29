"""Self-hosted PHP platforms the synthetic ``php_app`` sites run.

This is the subset of the GitHub top-50 open-source PHP platforms catalog
(``data/datasets/php_platforms/github_top50_php.json``) that a *passive* visit can
plausibly fingerprint with a version, so that the detect -> validate -> severity ->
heal -> verify pipeline has findings about real CMS to work on. As with everything in
``lab/gen.py`` the probabilities here are **assumed priors**, not measurements of the
real Vietnamese SME web; they exist to build a varied, controlled test bed.

Honesty about passive detection (see docs/ETHICS_AND_SCOPE.md and fingerprint.py):

* A ``<meta name="generator">`` tag identifies the platform. Some installs also leak
  the version there (WordPress and MediaWiki routinely do; others do so only when
  misconfigured or on older releases). ``p_ver`` is the modelled chance the version
  is exposed. When it is not, the platform is known but the version is not, which
  yields no COMP-VULN finding - the same honest behaviour as a version-less banner.
* ``versions`` were checked against snapshot kb-20261103: each hits real NVD CVEs
  (counts in the catalog JSON). A mix of old and recent versions gives label variety.
* A small share of exposed versions is marked as a stale-cache false positive
  (``profile["truth"]["false_positive_components"]``) so the validator still has to
  learn to discount an unreliable version claim.
"""
from __future__ import annotations

import random

# fp:        fingerprint name (must have a PRODUCT_MAP entry in scan/fingerprint.py)
# gen:       how the platform names itself in the <meta name="generator"> tag
# p_ver:     modelled probability the generator tag also carries the version
# versions:  representative versions, all verified to hit advisories in kb-20261103
# category:  for reporting only
PHP_APPS: list[dict] = [
    {"fp": "mediawiki", "gen": "MediaWiki", "p_ver": 0.85, "category": "wiki",
     "versions": ["1.31.0", "1.35.1", "1.37.1", "1.39.3", "1.41.0"]},
    {"fp": "joomla", "gen": "Joomla!", "p_ver": 0.45, "category": "cms",
     "versions": ["3.4.0", "3.9.0", "4.0.0", "4.2.0"]},
    {"fp": "drupal", "gen": "Drupal", "p_ver": 0.30, "category": "cms",
     "versions": ["7.67", "8.9.0", "9.3.0", "9.5.0", "10.1.0"]},
    {"fp": "moodle", "gen": "Moodle", "p_ver": 0.35, "category": "lms",
     "versions": ["3.5.0", "3.9.0", "3.11.0", "4.0.0", "4.1.0"]},
    {"fp": "magento", "gen": "Magento", "p_ver": 0.30, "category": "ecommerce",
     "versions": ["2.3.0", "2.4.0", "2.4.3"]},
    {"fp": "prestashop", "gen": "PrestaShop", "p_ver": 0.40, "category": "ecommerce",
     "versions": ["1.6.1.0", "1.7.6.0", "1.7.8.0", "8.0.0"]},
    {"fp": "typo3", "gen": "TYPO3 CMS", "p_ver": 0.35, "category": "cms",
     "versions": ["8.7.0", "9.5.0", "10.4.0", "11.5.0"]},
    {"fp": "opencart", "gen": "OpenCart", "p_ver": 0.40, "category": "ecommerce",
     "versions": ["2.3.0.2", "3.0.2.0", "3.0.3.8"]},
    {"fp": "dolibarr", "gen": "Dolibarr", "p_ver": 0.35, "category": "erp",
     "versions": ["11.0.0", "13.0.0", "16.0.0", "17.0.0"]},
    {"fp": "glpi", "gen": "GLPI", "p_ver": 0.35, "category": "itsm",
     "versions": ["9.4.0", "9.5.0", "10.0.0"]},
    {"fp": "phpmyadmin", "gen": "phpMyAdmin", "p_ver": 0.30, "category": "db-admin",
     "versions": ["4.8.0", "4.9.5", "5.0.2", "5.1.0"]},
]

# Relative weights for which platform a php_app site runs (CMS more common than ERP/ITSM for SMEs).
_WEIGHTS = [6, 10, 9, 5, 6, 8, 4, 7, 3, 3, 5]


def pick_php_app(rng: random.Random) -> dict:
    return rng.choices(PHP_APPS, _WEIGHTS)[0]
