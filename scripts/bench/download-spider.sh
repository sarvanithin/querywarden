#!/usr/bin/env bash
# Download the official Spider 1.0 release (CC BY-SA 4.0) and extract the dev and
# test splits plus their SQLite databases into data/raw/spider/.
# Source: https://yale-lily.github.io/spider (Google Drive file linked there).
set -euo pipefail
cd "$(dirname "$0")/../.."
OUT=data/raw/spider
ZIP=data/raw/spider.zip
FILE_ID=1403EGqzIDoHMdQF4c9Bkyl7dZLZ5Wt6J
mkdir -p "$OUT"
if [ ! -s "$ZIP" ]; then
  echo "downloading Spider 1.0 (~200 MB)..."
  curl -fL --retry 3 -o "$ZIP" "https://drive.usercontent.google.com/download?id=${FILE_ID}&export=download&confirm=t"
fi
unzip -q -o "$ZIP" 'spider_data/dev.json' 'spider_data/test.json' 'spider_data/tables.json' 'spider_data/test_tables.json' \
  'spider_data/database/*' 'spider_data/test_database/*' 'spider_data/README.txt' -d "$OUT.tmp"
rm -rf "$OUT" && mv "$OUT.tmp/spider_data" "$OUT" && rm -rf "$OUT.tmp"
SHA=$(shasum -a 256 "$ZIP" | cut -d' ' -f1)
cat > data/raw/spider-manifest.json <<JSON
{
  "source": "https://yale-lily.github.io/spider",
  "file": "https://drive.google.com/file/d/${FILE_ID}/view",
  "license": "CC BY-SA 4.0",
  "downloaded": "$(date -u +%Y-%m-%d)",
  "zip_sha256": "${SHA}"
}
JSON
echo "done: $(ls "$OUT/database" | wc -l | tr -d ' ') dev/train dbs, $(ls "$OUT/test_database" | wc -l | tr -d ' ') test dbs"
