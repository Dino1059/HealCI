#!/bin/sh
# Copy an existing data directory (default ./data) into the compose data volume.
# The files are streamed through the Docker CLI as a tar archive, so no bind mount (and no host-folder permission) is needed.
#
#   docker/seed-data.sh [DIR]
#
# Stop anything that has DIR/healci.sqlite open first (for example a host `healci serve`), and stop the stack
# (`docker compose down`) if it is running, so the copy is consistent.
set -eu

SRC="${1:-data}"
cd "$(dirname "$0")/.."
[ -d "$SRC" ] || { echo "no such directory: $SRC" >&2; exit 1; }

# Fold the SQLite write-ahead log into the main file so the copy needs no -wal/-shm pair.
if [ -f "$SRC/healci.sqlite" ]; then
    python3 - "$SRC/healci.sqlite" <<'PY'
import sqlite3, sys
c = sqlite3.connect(sys.argv[1], timeout=10)
c.execute("PRAGMA wal_checkpoint(TRUNCATE)")
c.close()
PY
fi

echo "copying $SRC into the healci-data volume ($(du -sh "$SRC" | cut -f1)) ..."
# List every entry except "." itself: tar would otherwise try to change the mode of the volume root, which the image's user
# does not own, and exit non-zero. COPYFILE_DISABLE stops macOS tar adding ._ metadata files.
# No --user flag needed: the volume root is world-writable (see docker/api.Dockerfile), so the image's own user can extract.
export COPYFILE_DISABLE=1
(cd "$SRC" && find . -mindepth 1 \( -name '*.sqlite-shm' -o -name '*.sqlite-wal' \) -prune -o -print0) \
    | tar -C "$SRC" --null --no-recursion -T - -cf - \
    | docker compose run --rm -T --no-deps --entrypoint tar cli -xf - -m --no-same-owner -C /app/data
echo "done. Start the stack with: docker compose up -d --build"
