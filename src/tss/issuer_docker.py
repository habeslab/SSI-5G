#!/usr/bin/env python3
"""Issuer consortium orchestrator for the Docker testbed (docker/run_testbed.sh):
issuers are containers addressed by name on a Docker bridge network.
Runs the DKG, measures --reps steady-state issuances (same measurement
layers as issuer.py / issuer_mininet.py), enrolls --n_ues UEs and
publishes the status list into --out_dir (consumed by ../ssi/init_json.py).
"""
import argparse
import json
import os

from dotenv import load_dotenv

import consortium as C
from vc_message import b64, build_subscribers, new_holder_key, raw_private, subscriber_id

load_dotenv()
p = argparse.ArgumentParser()
p.add_argument("--hosts", type=str, required=True, help="comma-separated container names, issuer id order")
p.add_argument("--min_signers", type=int, default=None)
p.add_argument("--base_port", type=int, default=int(os.getenv("ISSUER_BASE_PORT", "8000")))
p.add_argument("--subscribers", type=str, required=True)
p.add_argument("--revocations", type=str, required=True, help="the issuers' revocation file (bind-mounted)")
p.add_argument("--n_ues", type=int, default=1)
p.add_argument("--reps", type=int, default=10)
p.add_argument("--revoked", type=str, default="")
p.add_argument("--out_dir", type=str, default="./issued")
p.add_argument("--results", type=str, default="./logs/issuance_docker_results.csv")
p.add_argument("--nodes_results", type=str, default="./logs/issuance_docker_nodes.csv")
args = p.parse_args()

hosts = args.hosts.split(",")
n = len(hosts)
t = args.min_signers or n
cons = C.Consortium({i: f"{h}:{args.base_port + i - 1}" for i, h in enumerate(hosts, 1)})
with open(args.subscribers) as f:
    subscribers = json.load(f)
fields = {"tag": "docker", "n": n, "t": t, "latency_ms": "", "failed": 0}

cons.wait_up()
C.measure_dkg(cons, args.nodes_results, fields)
C.measure_issuance(cons, subscribers, args.results, args.nodes_results, fields, reps=args.reps)

os.makedirs(os.path.join(args.out_dir, "ues"), exist_ok=True)
group_key = None
for i in range(args.n_ues):
    sk = new_holder_key()
    vc, code, resp, _ = C.enroll(cons, 1, sk, subscriber_id(i), subscribers)
    if vc is None:
        raise SystemExit(f"enrollment {i} failed: {resp}")
    group_key = resp["group_key"]
    with open(os.path.join(args.out_dir, "ues", f"ue_{i}.json"), "w") as f:
        json.dump({"holder_sk": b64(raw_private(sk)), "subscriberId": subscriber_id(i), "vc": vc}, f, indent=2)
revoked = [int(x) for x in args.revoked.split(",") if x.strip()]
with open(args.revocations, "w") as f:  # issuers check the list against their own records
    json.dump(revoked, f)
status, _, _ = C.publish_status_list(cons, 1, revoked, 1024)
with open(os.path.join(args.out_dir, "issuer_output.json"), "w") as f:
    json.dump({"group_key": group_key, "n": n, "t": t, "status_list": status}, f, indent=2)
print(f"Docker consortium N={n} t={t}: {args.n_ues} credential(s) and status list -> {args.out_dir}")
