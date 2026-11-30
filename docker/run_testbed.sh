#!/bin/bash
# Non-emulated testbed: every component (issuer consortium, Network SSI
# Verifier, Authorization Server, UEs) runs as a separate Docker container
# on a Docker bridge network (kernel namespaces, veth/bridge forwarding),
# instead of Mininet. Cross-checks that timings are not an emulation
# artifact, using the same instrumentation as the Mininet experiments.
#
# Usage: ./docker/run_testbed.sh [N_ISSUERS] [T] [N_UES] [REPS]
set -euo pipefail

N=${1:-3}
T=${2:-$N}
N_UES=${3:-1}
REPS=${4:-10}
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
IMAGE=${IMAGE:-ssi-5g:latest}
NET=ssi5g-testbed
PY=/opt/ssi-5g/venv/bin/python3.8
NODE=/opt/ssi-5g/src/tss/frost-node/target/release/frost-node
RUN_DIR="$REPO_ROOT/runs/docker_testbed"
U="$(id -u):$(id -g)"

cleanup() {
    echo "*** Tearing down testbed containers"
    docker rm -f verifier authz $(seq -f "issuer%g" 1 "$N") $(seq -f "ue%g" 0 $((N_UES - 1))) >/dev/null 2>&1 || true
    docker network rm "$NET" >/dev/null 2>&1 || true
}
trap cleanup EXIT

rm -rf "$RUN_DIR" && mkdir -p "$RUN_DIR/policy" "$RUN_DIR/logs"
cp "$REPO_ROOT/.env" "$RUN_DIR/.env"
docker network rm "$NET" >/dev/null 2>&1 || true
docker network create "$NET" >/dev/null

# run_dir is bind-mounted at /run_dir in every container; processes run as the
# invoking user so that no root-owned files are left in the repository.
dr() { docker run --user "$U" -v "$RUN_DIR:/run_dir" -w /run_dir "$@"; }

echo "*** Subscriber records for the issuers"
dr --rm "$IMAGE" $PY -c "
import sys, json; sys.path.insert(0, '/opt/ssi-5g/src/tss')
from dotenv import load_dotenv; load_dotenv('/run_dir/.env')
from vc_message import build_subscribers
json.dump(build_subscribers($N_UES), open('/run_dir/policy/subscribers.json', 'w'))
json.dump([], open('/run_dir/policy/revocations.json', 'w'))"

echo "*** Starting $N issuer containers (t=$T)"
PEERS=""
for i in $(seq 1 "$N"); do PEERS="${PEERS}${PEERS:+,}${i}=issuer${i}"; done
for i in $(seq 1 "$N"); do
    dr -d --name "issuer${i}" --network "$NET" "$IMAGE" $NODE --id "$i" --n "$N" --min-signers "$T" \
        --base-port 8000 --peers "$PEERS" --subscribers /run_dir/policy/subscribers.json \
        --revocations /run_dir/policy/revocations.json >/dev/null
done

echo "*** DKG, $REPS timed issuances, enrollment of $N_UES UE(s), status list"
dr --rm --network "$NET" -e ISSUER_BASE_PORT=8000 "$IMAGE" $PY /opt/ssi-5g/src/tss/issuer_docker.py \
    --hosts "$(seq -s, -f "issuer%g" 1 "$N")" --min_signers "$T" --n_ues "$N_UES" --reps "$REPS" \
    --subscribers /run_dir/policy/subscribers.json --revocations /run_dir/policy/revocations.json \
    --out_dir /run_dir/issued --results /run_dir/logs/issuance_docker_results.csv \
    --nodes_results /run_dir/logs/issuance_docker_nodes.csv

echo "*** SSI/authz inputs"
mkdir -p "$RUN_DIR/inputs" && cp -r "$REPO_ROOT/src/ssi/inputs/certs" "$RUN_DIR/inputs/"
dr --rm "$IMAGE" $PY /opt/ssi-5g/src/ssi/init_json.py --issued_dir /run_dir/issued --out_dir /run_dir/inputs

echo "*** Authorization Server and Network SSI Verifier"
dr -d --name authz --network "$NET" "$IMAGE" $PY /opt/ssi-5g/src/ssi/authz_server.py \
    --authz_server_ip 0.0.0.0 --authz_server_port 9090 --input_folder /run_dir/inputs >/dev/null
dr -d --name verifier --network "$NET" "$IMAGE" $PY /opt/ssi-5g/src/ssi/verifier.py \
    --verifier_port 7000 --input_folder /run_dir/inputs --authz_server_ip authz --authz_server_port 9090 \
    --workers "${VERIFIER_WORKERS:-1}" >/dev/null
sleep 2

echo "*** UEs (sequential, one container each)"
for u in $(seq 0 $((N_UES - 1))); do
    dr --rm --name "ue$u" --network "$NET" "$IMAGE" $PY /opt/ssi-5g/src/ssi/user.py \
        --verifier_ip verifier --verifier_port 7000 --input_folder /run_dir/inputs --ue_id "$u" || true
done
sleep 1

grep -h "Elapsed time\|RESULT" "$RUN_DIR"/logs/user_*.log
grep -h "Elapsed\|Access\|aborted" "$RUN_DIR/logs/verifier.log" | tail -6
grep -h "DECISION\|Elapsed" "$RUN_DIR/logs/authz_server.log" | tail -4
echo "*** Artifacts in $RUN_DIR"
