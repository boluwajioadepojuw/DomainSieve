#!/bin/bash
# DomainSieve quickstart: fresh-machine install, tests, and the rule builder demo.
set -e
cd "$(dirname "$0")"
python3 -m pip install -r requirements.txt -q
python3 -m pytest -q
python3 sieve_rule_builder.py
