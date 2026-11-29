#!/usr/bin/env bash
# Stage 1 - build the vulnerability knowledge base (KB) from public sources.
#   kb-collect : download NVD, OSV (npm+Packagist), CISA KEV, EPSS, CWE -> data/raw/
#   kb-build   : normalise them into data/kb/<snapshot>/kb.sqlite with a time-travel view
#
# Full collect is a large, slow download (NVD is rate-limited). Two ways to go faster:
#   * export NVD_API_KEY=...   (about 8x faster paging; get a free key from NVD)
#   * QUICK=1                  (only a few NVD pages -- enough to exercise the pipeline)
#
#   ./experiments/10_knowledge_base.sh
#   QUICK=1 ./experiments/10_knowledge_base.sh
#   NVD_API_KEY=xxxx ./experiments/10_knowledge_base.sh
. "$(dirname "$0")/lib.sh"

if [ -n "${NVD_API_KEY:-}" ]; then echo "Using NVD_API_KEY (faster)."; else
  echo "No NVD_API_KEY set: the NVD download will be slow. See the header of this script."; fi

banner "Collect raw sources -> data/raw/"
if [ "$QUICK" = "1" ]; then
  echo "QUICK=1: KEV/EPSS/CWE/OSV in full + only 3 NVD pages (not a real KB, just a smoke test)."
  run healci kb-collect --sources kev,epss,cwe,osv
  run healci kb-collect --sources nvd --max-pages 3
else
  run healci kb-collect
fi

banner "Normalise -> data/kb/<snapshot>/kb.sqlite"
run healci kb-build

echo; echo "KB ready. The snapshot id is the newest data/kb/kb-* folder."
echo "Next: ./experiments/20_generate_lab_data.sh"
