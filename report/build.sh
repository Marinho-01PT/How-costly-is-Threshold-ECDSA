#!/bin/sh
# Build the report PDF. Needs Tectonic (brew install tectonic); packages download on first run.
cd "$(dirname "$0")" && tectonic -X compile main.tex
