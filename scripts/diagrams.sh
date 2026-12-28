#!/bin/sh
# Regenerate every diagram in docs/diagrams/ (sources and rendered SVG/PDF).
#
#   scripts/diagrams.sh
#
# Needs: the project's Python (.venv), Graphviz (dot) and rsvg-convert
# (brew install graphviz librsvg). scripts/diagrams.py writes architecture.dot
# from the imports and the sequence diagrams as SVG; benchmark.dot is written
# by hand. dot renders the .dot files, rsvg-convert turns SVG into PDF.
set -eu
cd "$(dirname "$0")/.."
PY=python
[ -x .venv/bin/python ] && PY=.venv/bin/python
OUT=docs/diagrams

"$PY" scripts/diagrams.py --out "$OUT"
for f in "$OUT"/*.dot; do
  dot -Tsvg "$f" -o "${f%.dot}.svg"
  dot -Tpdf "$f" -o "${f%.dot}.pdf"
done
for name in signing-sequential signing-batched mta; do
  rsvg-convert -f pdf "$OUT/$name.svg" -o "$OUT/$name.pdf"
done
ls -1 "$OUT"
