"""Orchestration of the issuer consortium (frost-node), shared by the
single-host (issuer.py), Mininet (issuer_mininet.py) and Docker
(issuer_docker.py) drivers so that all three use identical measurement
boundaries.

Measurement layers (see the "measurement boundaries" table in the paper):
  (a) crypto only        -> frost-node/target/release/bench (no network)
  (b) protocol           -> timings measured *inside* the coordinator node
                            (commit round, share round, aggregation) and
                            DKG time measured inside each node
  (c) end-to-end service -> round trip of the POST /issue call as seen by
                            the requesting client (this module)
Status polling is used only to detect readiness/DKG completion and never
falls inside a measured region; all fan-out requests are concurrent.
"""
import concurrent.futures as cf
import json
import os
import subprocess
import time

import requests

HERE = os.path.dirname(os.path.abspath(__file__))
NODE_DIR = os.path.join(HERE, "frost-node")
DEFAULT_BINARY = os.getenv("FROST_NODE_BIN", os.path.join(NODE_DIR, "target", "release", "frost-node"))


def build_binary(binary=DEFAULT_BINARY):
    if not os.path.exists(binary):
        print("Building frost-node (cargo build --release)...")
        subprocess.run(["cargo", "build", "--release"], cwd=NODE_DIR, check=True)
    return binary


def node_cmd(binary, i, n, t, base_port, peers="", subscribers=None, revocations=None,
             mode="threshold", extra=()):
    cmd = [binary, "--id", str(i), "--n", str(n), "--min-signers", str(t),
           "--base-port", str(base_port), "--mode", mode]
    if peers:
        cmd += ["--peers", peers]
    if subscribers:
        cmd += ["--subscribers", subscribers]
    if revocations:
        cmd += ["--revocations", revocations]
    return cmd + list(extra)


def launch_local(n, t, base_port, subscribers, revocations, mode="threshold", log_dir="./logs",
                 binary=DEFAULT_BINARY, extra_by_id=None):
    os.makedirs(log_dir, exist_ok=True)
    procs = {}
    for i in range(1, n + 1):
        extra = (extra_by_id or {}).get(i, ())
        log = open(os.path.join(log_dir, f"frost_node_{i}.log"), "w")
        procs[i] = subprocess.Popen(node_cmd(binary, i, n, t, base_port, subscribers=subscribers,
                                             revocations=revocations, mode=mode, extra=extra),
                                    stdout=log, stderr=subprocess.STDOUT)
    addrs = {i: f"127.0.0.1:{base_port + i - 1}" for i in range(1, n + 1)}
    return procs, addrs


def stop(procs):
    for p in procs.values():
        p.terminate()
    for p in procs.values():
        try:
            p.wait(timeout=5)
        except subprocess.TimeoutExpired:
            p.kill()


class Consortium:
    def __init__(self, addrs, timeout=30.0):
        self.addrs = dict(addrs)
        self.timeout = timeout
        self.session = requests.Session()
        self.pool = cf.ThreadPoolExecutor(max_workers=max(4, len(self.addrs)))

    def url(self, i, path):
        return f"http://{self.addrs[i]}{path}"

    def _fanout(self, fn, ids):
        futs = {self.pool.submit(fn, i): i for i in ids}
        return {futs[f]: f.result() for f in cf.as_completed(futs)}

    def status(self, i):
        try:
            return requests.get(self.url(i, "/status"), timeout=2).json()
        except Exception:
            return None

    def status_all(self, ids=None):
        return self._fanout(self.status, ids or list(self.addrs))

    def wait(self, predicate, ids=None, timeout=120.0, poll=0.05):
        deadline = time.time() + timeout
        while time.time() < deadline:
            st = self.status_all(ids)
            if all(s is not None and predicate(s) for s in st.values()):
                return st
            time.sleep(poll)
        raise TimeoutError(f"consortium not ready: {st}")

    def wait_up(self, ids=None, timeout=60.0):
        return self.wait(lambda s: True, ids, timeout)

    def run_dkg(self, ids=None, timeout=300.0):
        """Starts DKG on every node concurrently; returns per-node status
        (including the node-internal dkg_ms) once all nodes completed."""
        ids = ids or list(self.addrs)
        self._fanout(lambda i: requests.post(self.url(i, "/admin/dkg"), timeout=10).status_code, ids)
        return self.wait(lambda s: s.get("dkg_done") or s.get("error"), ids, timeout)

    def reset_counters(self, ids=None):
        self._fanout(lambda i: requests.post(self.url(i, "/admin/reset-counters"), timeout=5), ids or list(self.addrs))

    def issue(self, coordinator, body):
        """One threshold issuance through `coordinator`. Returns
        (http_status, response_json, end_to_end_ms)."""
        data = json.dumps(body)
        t0 = time.perf_counter()
        r = self.session.post(self.url(coordinator, "/issue"), data=data,
                              headers={"content-type": "application/json"}, timeout=self.timeout)
        e2e_ms = (time.perf_counter() - t0) * 1000.0
        try:
            resp = r.json()
        except ValueError:
            resp = {"error": r.text}
        return r.status_code, resp, e2e_ms


def enroll(cons, coordinator, holder_sk, sub_id, subscribers, validity_days=180, signers=None, attr_override=None):
    """UE enrollment: PoP-signed request + proposed ATTR -> threshold-signed VC."""
    from vc_message import build_enrollment_request, build_attr
    req = build_enrollment_request(holder_sk, sub_id)
    attr = build_attr(sub_id, subscribers[sub_id], req["holderKey"], validity_days)
    if attr_override:
        attr.update(attr_override)
    body = {"kind": "vc", "request": req, "attr": attr}
    if signers:
        body["signers"] = signers
    code, resp, e2e_ms = cons.issue(coordinator, body)
    vc = {"attr": attr, "issuer_sig": resp.get("signature")} if code == 200 else None
    return vc, code, resp, e2e_ms


def publish_status_list(cons, coordinator, revoked, size, validity_s=3600):
    from vc_message import build_status_list
    lst = build_status_list(revoked, size, validity_s)
    code, resp, e2e_ms = cons.issue(coordinator, {"kind": "status_list", "list": lst})
    if code != 200:
        raise RuntimeError(f"status list issuance failed: {resp}")
    return {"list": lst, "signature": resp["signature"]}, resp, e2e_ms


def write_policy_files(directory, subscribers, revoked):
    os.makedirs(directory, exist_ok=True)
    sub_path = os.path.join(directory, "subscribers.json")
    rev_path = os.path.join(directory, "revocations.json")
    with open(sub_path, "w") as f:
        json.dump(subscribers, f, indent=2)
    with open(rev_path, "w") as f:
        json.dump(sorted(revoked), f)
    return sub_path, rev_path


def append_csv(path, row):
    import csv
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    new = not os.path.isfile(path)
    with open(path, "a", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(row))
        if new:
            w.writeheader()
        w.writerow(row)


def record_nodes(cons, nodes_csv, phase, fields, statuses=None):
    st = statuses or cons.status_all()
    for i, s in sorted(st.items()):
        if s is None:
            continue
        b = s.get("bytes", {})
        append_csv(nodes_csv, dict(fields, node=i, phase=phase, dkg_ms=s.get("dkg_ms"),
                                   tx_bytes=b.get(f"{phase}_tx"), rx_bytes=b.get(f"{phase}_rx"),
                                   rss_kb=s.get("rss_kb"), error=s.get("error")))


def measure_dkg(cons, nodes_csv, fields, timeout=600.0):
    """Runs the DKG and records per-node DKG time (node-internal) and bytes."""
    t0 = time.perf_counter()
    st = cons.run_dkg(timeout=timeout)
    wall_ms = (time.perf_counter() - t0) * 1000.0
    record_nodes(cons, nodes_csv, "dkg", dict(fields, dkg_wall_ms=round(wall_ms, 3)), st)
    cons.reset_counters()
    errors = {i: s.get("error") for i, s in st.items() if s.get("error")}
    if errors:
        raise RuntimeError(f"DKG failed: {errors}")
    return st


def measure_issuance(cons, subscribers, results_csv, nodes_csv, fields, reps=10, coordinator=1, signers=None):
    """Steady-state signing: `reps` independent issuances (fresh holder key and
    enrollment request each), recording protocol (node-internal) and
    end-to-end timings; then per-node signing bytes averaged over reps."""
    from vc_message import new_holder_key, subscriber_id
    ok = 0
    for rep in range(1, reps + 1):
        _, code, resp, e2e = enroll(cons, coordinator, new_holder_key(), subscriber_id(0), subscribers,
                                    signers=signers)
        t = resp.get("timings_ms", {})
        ok += code == 200
        append_csv(results_csv, dict(fields, rep=rep, http=code, attempts=resp.get("attempts"),
                                     signers=" ".join(map(str, resp.get("signers") or [])),
                                     e2e_ms=round(e2e, 4), node_total_ms=t.get("total"),
                                     commit_ms=t.get("commit"), share_ms=t.get("share"),
                                     aggregate_ms=t.get("aggregate"), sign_ms=t.get("sign"),
                                     error=resp.get("error", "")))
    record_nodes(cons, nodes_csv, "sign", dict(fields, reps=reps))
    return ok
