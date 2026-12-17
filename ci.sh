#!/bin/sh
# Offline synthetic verification only. Never contacts a real WORM provider.
set -eu
cd "$(dirname "$0")"
python3 -m compileall -q eworm tests
python3 -m unittest discover -s tests -v
python3 -m eworm live-evaluate
python3 -m eworm simulate
python3 -m eworm verify-live-provider
python3 -m eworm verify-live-receipts
