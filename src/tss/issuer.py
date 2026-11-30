#!/usr/bin/env python3
"""Single-host issuer consortium driver.

Launches N frost-node processes on localhost, runs the DKG, enrolls
--n_ues UEs (each with its own holder key and subscriber record), issues
the consortium-signed status list, and writes:

  issued/issuer_output.json      group key + signed status list
  issued/ues/ue_<i>.json         holder key + VC of UE i (wallet content)
  logs/issuance_results.csv      one row per issuance (layers b and c)
  logs/issuance_nodes.csv        one row per node (DKG time, bytes, RSS)

--mode single runs the single-issuer Ed25519 baseline behind the very
same HTTP service, validation and client path (n is forced to 1).

Use --reps to repeat the issuance of UE 0's credential several times
(steady-state signing cost), separately from the one-off DKG.
"""
import argparse
import csv
import json
import os
import time

from dotenv import load_dotenv

import consortium as C
from vc_message import build_subscribers, new_holder_key, raw_private, b64, subscriber_id

load_dotenv()
p = argparse.ArgumentParser(description="Threshold VC issuance (single host)")
p.add_argument("--n_signers", type=int, required=True, help="number of issuers N")
p.add_argument("--min_signers", type=int, default=None, help="threshold t (default: N)")
p.add_argument("--mode", choices=["threshold", "single"], default="threshold")
p.add_argument("--n_ues", type=int, default=1, help="number of UE credentials to issue")
p.add_argument("--reps", type=int, default=1, help="extra timed issuances for UE 0 (steady state)")
p.add_argument("--revoked", type=str, default="", help="comma-separated revoked credential indices")
p.add_argument("--status_list_size", type=int, default=1024)
p.add_argument("--out_dir", type=str, default="./issued")
p.add_argument("--results", type=str, default="./logs/issuance_results.csv")
p.add_argument("--nodes_results", type=str, default="./logs/issuance_nodes.csv")
p.add_argument("--tag", type=str, default="", help="free-form label stored in the CSVs")
args = p.parse_args()

N = 1 if args.mode == "single" else args.n_signers
T = 1 if args.mode == "single" else (args.min_signers or N)
BASE = int(os.getenv("ISSUER_BASE_PORT", "8000"))
revoked = [int(x) for x in args.revoked.split(",") if x.strip()]


def append_csv(path, row):
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    new = not os.path.isfile(path)
    with open(path, "a", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(row))
        if new:
            w.writeheader()
        w.writerow(row)


def issuance_row(kind, ue, rep, code, resp, e2e_ms):
    t = resp.get("timings_ms", {})
    return {"tag": args.tag, "mode": args.mode, "n": N, "t": T, "kind": kind, "ue": ue, "rep": rep, "http": code,
            "attempts": resp.get("attempts"), "e2e_ms": round(e2e_ms, 4),
            "node_total_ms": t.get("total"), "commit_ms": t.get("commit"), "share_ms": t.get("share"),
            "aggregate_ms": t.get("aggregate"), "sign_ms": t.get("sign"), "validate_ms": t.get("validate")}


def main():
    binary = C.build_binary()
    os.makedirs(os.path.join(args.out_dir, "ues"), exist_ok=True)
    subscribers = build_subscribers(args.n_ues)
    # credentials are issued first and revoked afterwards (as in operation)
    sub_path, rev_path = C.write_policy_files(os.path.join(args.out_dir, "policy"), subscribers, [])

    procs, addrs = C.launch_local(N, max(T, 2) if args.mode == "threshold" else 1, BASE, sub_path, rev_path,
                                  mode=args.mode)
    try:
        cons = C.Consortium(addrs)
        cons.wait_up()
        st = cons.run_dkg()
        errors = {i: s.get("error") for i, s in st.items() if s.get("error")}
        if errors:
            raise SystemExit(f"DKG failed: {errors}")
        for i, s in sorted(st.items()):
            append_csv(args.nodes_results, {
                "tag": args.tag, "mode": args.mode, "n": N, "t": T, "node": i, "phase": "dkg",
                "dkg_ms": s.get("dkg_ms"), "tx_bytes": s["bytes"]["dkg_tx"], "rx_bytes": s["bytes"]["dkg_rx"],
                "rss_kb": s.get("rss_kb")})
        print(f"DKG done: max node-internal time {max((s.get('dkg_ms') or 0) for s in st.values()):.1f} ms")
        cons.reset_counters()

        group_key = None
        for i in range(args.n_ues):
            sk = new_holder_key()
            sid = subscriber_id(i)
            vc, code, resp, e2e = C.enroll(cons, 1, sk, sid, subscribers)
            append_csv(args.results, issuance_row("vc", i, 0, code, resp, e2e))
            if vc is None:
                raise SystemExit(f"issuance for {sid} failed: {resp}")
            group_key = resp["group_key"]
            with open(os.path.join(args.out_dir, "ues", f"ue_{i}.json"), "w") as f:
                json.dump({"holder_sk": b64(raw_private(sk)), "subscriberId": sid, "vc": vc}, f, indent=2)

        # steady-state repetitions on a fresh request each time (UE 0)
        for rep in range(1, args.reps + 1):
            _, code, resp, e2e = C.enroll(cons, 1, new_holder_key(), subscriber_id(0), subscribers)
            append_csv(args.results, issuance_row("vc", 0, rep, code, resp, e2e))

        st = cons.status_all()
        for i, s in sorted(st.items()):
            append_csv(args.nodes_results, {
                "tag": args.tag, "mode": args.mode, "n": N, "t": T, "node": i, "phase": "sign",
                "dkg_ms": s.get("dkg_ms"), "tx_bytes": s["bytes"]["sign_tx"], "rx_bytes": s["bytes"]["sign_rx"],
                "rss_kb": s.get("rss_kb")})

        C.write_policy_files(os.path.join(args.out_dir, "policy"), subscribers, revoked)
        status_list, resp, e2e = C.publish_status_list(cons, 1, revoked, args.status_list_size)
        append_csv(args.results, issuance_row("status_list", "", 0, 200, resp, e2e))
        with open(os.path.join(args.out_dir, "issuer_output.json"), "w") as f:
            json.dump({"group_key": group_key, "n": N, "t": T, "mode": args.mode,
                       "status_list": status_list}, f, indent=2)
        print(f"Issued {args.n_ues} credential(s) + status list -> {args.out_dir}")
    finally:
        C.stop(procs)


if __name__ == "__main__":
    main()
