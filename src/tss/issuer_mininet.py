#!/usr/bin/env python3
"""Orchestrator for the issuer-consortium experiments on the Mininet
topology built by ../mininet/net_issuers.py (one namespace per issuer,
TCLink latency L on every issuer link). Runs on the near-zero-latency
`ctrl` host. Node processes are started/killed by net_issuers.py.

--phase dkg   : run the DKG and record per-node DKG time and bytes
--phase sign  : run --reps steady-state issuances (after DKG; possibly
                with some issuers crashed by net_issuers.py)
All timings come from inside the nodes (protocol layer) plus the client
round trip (end-to-end layer); see consortium.py.
"""
import argparse
import json
import os

from dotenv import load_dotenv

import consortium as C

load_dotenv()
p = argparse.ArgumentParser()
p.add_argument("--phase", choices=["dkg", "sign"], required=True)
p.add_argument("--n_signers", type=int, required=True)
p.add_argument("--min_signers", type=int, required=True)
p.add_argument("--latency_ms", type=float, required=True)
p.add_argument("--failed", type=int, default=0, help="number of issuers crashed before signing (logged)")
p.add_argument("--reps", type=int, default=10)
p.add_argument("--subscribers", type=str, required=True)
p.add_argument("--host_prefix", type=str, default="10.0.2.")
p.add_argument("--coordinator", type=int, default=1)
p.add_argument("--out", type=str, default="./logs/issuer_latency_results.csv")
p.add_argument("--nodes_out", type=str, default="./logs/issuer_latency_nodes.csv")
p.add_argument("--tag", type=str, default="mininet")
args = p.parse_args()

BASE = int(os.getenv("ISSUER_BASE_PORT", "8000"))
addrs = {i: f"{args.host_prefix}{i}:{BASE + i - 1}" for i in range(1, args.n_signers + 1)}
fields = {"tag": args.tag, "n": args.n_signers, "t": args.min_signers, "latency_ms": args.latency_ms,
          "failed": args.failed}
cons = C.Consortium(addrs, timeout=120)

if args.phase == "dkg":
    cons.wait_up()
    st = C.measure_dkg(cons, args.nodes_out, fields)
    print(f"DKG N={args.n_signers} t={args.min_signers} L={args.latency_ms}ms: "
          f"max {max(s['dkg_ms'] for s in st.values()):.1f} ms")
else:
    with open(args.subscribers) as f:
        subscribers = json.load(f)
    alive = {i: a for i, a in addrs.items() if cons.status(i) is not None}
    cons = C.Consortium(alive, timeout=120)
    ok = C.measure_issuance(cons, subscribers, args.out, args.nodes_out, fields, reps=args.reps,
                            coordinator=args.coordinator, signers=sorted(addrs))
    print(f"Signing N={args.n_signers} t={args.min_signers} L={args.latency_ms}ms failed={args.failed}: "
          f"{ok}/{args.reps} issued")
