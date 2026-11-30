#!/bin/bash
# Runs every v2 scenario and prints the RESULT lines (outputs in *.out).
set -u
cd "$(dirname "$0")"
run() { local lib=$1 f=$2; echo "== $f"; proverif -lib "$lib" "$f.pv" > "$f.out" 2>&1; grep '^RESULT' "$f.out"; }
run ssi5g s0_reachability
run ssi5g p1_main
run ssi5g p2_credential_leak
run ssi5g p3_compromised_verifier
run ssi5g p3b_ablation_no_reverify
run mutant_no_binding m1_mutant_no_binding
