#!/usr/bin/env python3
"""
E8 - Concurrent UE scalability on the Cloud RAN topology of net.py.

For each number of verifier worker processes W (VERIFIER_WORKERS_LIST)
and each number of concurrent UEs M (SCALABILITY_UE_LIST), repeated
SCALABILITY_N_REPEATS times: start one Network SSI Verifier (W pre-forked
workers) and one AS, launch M UEs at once, each presenting its OWN
credential (inputs/ues/ue_<i>.json: run issuer.py --n_ues >= max(M)
and init_json.py first), and record:

  success_rate     UEs that obtained the JWT / M
  makespan_s       first UE launch -> last successful completion
  throughput       successful authentications / makespan_s  [auth/s]
  latency          per-UE handshake time as measured by the UE
                   (mean, p50, p95, p99)
A UE that neither succeeds nor is rejected within
SCALABILITY_WAIT_TIMEOUT seconds counts as a failure; the timeout is
recorded in each row and does not enter the throughput computation.
"""
import csv
import datetime
import os
import re
import statistics
import time

from dotenv import load_dotenv

import net

load_dotenv()

N_UES_LIST = [int(x) for x in os.getenv("SCALABILITY_UE_LIST", "1,5,10,20,50,100").split(",")]
WORKERS_LIST = [int(x) for x in os.getenv("VERIFIER_WORKERS_LIST", "1").split(",")]
RESULTS_CSV = os.getenv("SCALABILITY_RESULTS_CSV", "./logs/scalability_results.csv")
WAIT_TIMEOUT_S = int(os.getenv("SCALABILITY_WAIT_TIMEOUT", "60"))
N_REPEATS = int(os.getenv("SCALABILITY_N_REPEATS", "10"))

ELAPSED_RE = re.compile(r"Elapsed time: ([0-9.eE+-]+)\. Communication volume")
TS_RE = re.compile(r"^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2},\d{3}) - INFO - RESULT: AUTHENTICATED", re.M)


def user_log_path(ue_id):
    return f"./logs/user_{ue_id}.log"


def clear_stale_logs(n_ues):
    for i in range(max(N_UES_LIST)):
        if os.path.exists(user_log_path(i)):
            os.remove(user_log_path(i))


def outcome(i):
    try:
        with open(user_log_path(i)) as f:
            text = f.read()
    except OSError:
        return None, None, None
    if "RESULT: AUTHENTICATED" in text:
        m, ts = ELAPSED_RE.search(text), TS_RE.search(text)
        done = datetime.datetime.strptime(ts.group(1), "%Y-%m-%d %H:%M:%S,%f").timestamp() if ts else None
        return "ok", float(m.group(1)) if m else None, done
    if "RESULT: REJECTED" in text:
        return "rejected", None, None
    return None, None, None


def wait_for_completion(n_ues, timeout_s):
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        if all(outcome(i)[0] for i in range(n_ues)):
            break
        time.sleep(0.2)
    return {i: outcome(i) for i in range(n_ues)}


def percentile(values, pct):
    if not values:
        return float("nan")
    values = sorted(values)
    k = (len(values) - 1) * pct
    lo, hi = int(k), min(int(k) + 1, len(values) - 1)
    return values[lo] + (values[hi] - values[lo]) * (k - lo)


def run_one_config(n_ues, workers):
    net.N_UEs = n_ues
    clear_stale_logs(n_ues)
    mn = net.create_cloud_ran()
    try:
        mn.start()
        net.start_authz_server(mn.get("authz"))
        c_bbu = mn.get("c_bbu")
        net.start_ssi_verifier(c_bbu, workers=workers)
        time.sleep(2)

        launch = time.time()
        for i in range(n_ues):
            net.start_ssi_user(mn.get(f"ue{i}"), c_bbu.IP(), ue_id=i, ram_monitor=False)
        res = wait_for_completion(n_ues, WAIT_TIMEOUT_S)

        lat = [r[1] for r in res.values() if r[0] == "ok" and r[1] is not None]
        done = [r[2] for r in res.values() if r[0] == "ok" and r[2] is not None]
        makespan = (max(done) - launch) if done else float("nan")
        return {
            "workers": workers, "n_ues": n_ues, "timeout_s": WAIT_TIMEOUT_S,
            "success": len(lat), "rejected": sum(r[0] == "rejected" for r in res.values()),
            "timed_out": sum(r[0] is None for r in res.values()),
            "success_rate": len(lat) / n_ues,
            "makespan_s": makespan,
            "throughput_auth_per_s": len(done) / makespan if done and makespan > 0 else 0.0,
            "mean_latency_s": statistics.mean(lat) if lat else float("nan"),
            "p50_latency_s": percentile(lat, 0.50),
            "p95_latency_s": percentile(lat, 0.95),
            "p99_latency_s": percentile(lat, 0.99),
        }
    finally:
        mn.stop()


def append_row(row):
    # one open/close per row: Mininet teardown has been observed to
    # interfere with file handles held open across runs
    new = not os.path.isfile(RESULTS_CSV)
    with open(RESULTS_CSV, "a", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(row))
        if new:
            w.writeheader()
        w.writerow(row)
        f.flush()
        os.fsync(f.fileno())


def main():
    os.makedirs("./logs", exist_ok=True)
    print(f"Results will be appended to {os.path.abspath(RESULTS_CSV)}")
    for workers in WORKERS_LIST:
        for n_ues in N_UES_LIST:
            for repeat in range(1, N_REPEATS + 1):
                print(f"\n=== W={workers} M={n_ues} (repeat {repeat}/{N_REPEATS}) ===")
                row = dict(run_one_config(n_ues, workers), repeat=repeat)
                print(row)
                append_row(row)


if __name__ == "__main__":
    main()
