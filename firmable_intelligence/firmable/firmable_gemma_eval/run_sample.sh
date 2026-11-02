#!/usr/bin/env bash
set -euo pipefail
python runner.py "${1:-top_500.json}" --limit "${2:-10}" --output "${3:-results_sample}"
