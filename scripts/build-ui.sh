#!/bin/sh
# Rebuild the web console assets (ADR 0034): Tailwind CSS, then deterministic gzip (-n: no name or timestamp) of the
# three files keygent embeds. Commit the results; release builds then need neither Node nor the Tailwind CLI.
#
#   TAILWIND=/path/to/tailwindcss scripts/build-ui.sh
#
# Use the pinned standalone CLI: Tailwind v4.3.5, checked against the release's sha256sums.txt.
set -eu
TW="${TAILWIND:-tailwindcss}"
cd "$(dirname "$0")/../src/ui/assets"
"$TW" -i input.css -o app.css --minify
for f in index.html app.css app.js; do
  gzip -9nc "$f" > "$f.gz"
done
wc -c index.html.gz app.css.gz app.js.gz
