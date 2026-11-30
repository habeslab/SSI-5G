#!/usr/bin/env python3
"""E1 - slice-admission enforcement on an unmodified Open5GS core + UERANSIM.

Prerequisites: a docker_open5gs clone prepared with e1/setup.py, core up
(sa-deploy-trimmed.yaml), gNB and UE up (nr-gnb.yaml, nr-ue.yaml), and the
ssi-5g image (--image). Run with the repository venv:
    venv/bin/python docker/5gc_testbed/e1/run_e1.py --clone runs/docker_open5gs

Flow of one authorized attempt (P1):
  1. the subscriber record holds only the bootstrap slice; the UE registers
     (power-on) and gets a bootstrap PDU session, while its request for the
     target slice is rejected by the AMF (not subscribed);
  2. over the bootstrap session (the only reachable destination is the
     Network SSI Verifier) the UE runs the SSI exchange; the verifier
     forwards the JWT to the AS, which decides and, on grant, invokes the
     enforcement point (src/ssi/enforcement/open5gs_udr.py: UDR update);
  3. the UE registers again and requests both slices: the target slice is
     now admitted, a PDU session is established and user-plane traffic
     flows on it.
Negative scenarios must end with the target slice still rejected.

Reported durations (all from component logs, so harness polling gaps and
container start-up are excluded): ssi_ms (UE handshake), authz_rtt_ms
(verifier -> AS round trip, includes AS decision and enforcement), as_ms,
enforcement_ms, reg_boot_ms / reg_target_ms (UERANSIM: initial registration
request -> bootstrap / target TUN interface up).
"""
import argparse
import csv
import json
import os
import re
import shutil
import subprocess
import sys
import time

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
sys.path[:0] = [os.path.join(ROOT, "src", "tss")]
import consortium as C  # noqa: E402
from vc_message import b64, new_holder_key, raw_private  # noqa: E402

p = argparse.ArgumentParser()
p.add_argument("--clone", required=True)
p.add_argument("--image", default="ssi-5g:revision")
p.add_argument("--workdir", default=os.path.join(ROOT, "runs", "e1"))
p.add_argument("--reps", type=int, default=30, help="authorized attempts (P1)")
p.add_argument("--neg_reps", type=int, default=5, help="repetitions of each negative scenario")
p.add_argument("--issuers", type=int, default=3)
p.add_argument("--threshold", type=int, default=2)
args = p.parse_args()

CLONE = os.path.abspath(args.clone)
W = args.workdir
ENV = dict(l.strip().split("=", 1) for l in open(os.path.join(CLONE, ".env")) if "=" in l and not l.startswith("#"))
SUPI = "imsi-" + ENV["UE1_IMSI"]
SUPI_OTHER = "imsi-" + str(int(ENV["UE1_IMSI"]) + 1).zfill(len(ENV["UE1_IMSI"]))
VERIFIER_IP, AUTHZ_IP, MONGO_IP = ENV["E1_VERIFIER_IP"], ENV["E1_AUTHZ_IP"], ENV["MONGO_IP"]
NET = "docker_open5gs_default"
PY = "/opt/ssi-5g/venv/bin/python3.8"
U = f"{os.getuid()}:{os.getgid()}"
BOOT_NET, TARGET_NET = "192.168.101.", "192.168.100."
ANSI = re.compile(r"\x1b\[[0-9;]*m")
TS = re.compile(r"^\[(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\.\d{3})\]")
ROWS = []


def sh(cmd, check=False, timeout=60):
    r = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=timeout)
    if check and r.returncode:
        raise RuntimeError(f"{cmd}\n{r.stdout}\n{r.stderr}")
    return r


def mongo(js):
    return sh(f"docker exec mongo mongosh --quiet open5gs --eval '{js}'", check=True).stdout.strip()


def reset_subscription():
    """Back to bootstrap-only (fail-closed starting point)."""
    mongo(f'db.subscribers.updateOne({{imsi:"{ENV["UE1_IMSI"]}"}},{{$pull:{{slice:{{sd:{{$ne:"000001"}}}}}}}})')


def subscribed_sds():
    out = mongo(f'JSON.stringify(db.subscribers.findOne({{imsi:"{ENV["UE1_IMSI"]}"}}).slice.map(s=>s.sd))')
    return json.loads(out)


# ------------------------------------------------------------------ UE (UERANSIM)
def ue_power_cycle(timeout=20):
    """Restart the nr-ue process (new initial registration requesting both slices)
    and wait until the bootstrap session is up and the target slice is either
    established or rejected. Returns a dict of outcomes and durations."""
    sh("docker exec nr_ue pkill -f 'nr-ue -c'")
    time.sleep(1.0)
    sh("docker exec nr_ue bash -c 'rm -f /tmp/nrue.log'")
    sh("docker exec -d nr_ue bash -c 'cd /UERANSIM/build && exec ./nr-ue -c ../config/ueransim-ue.yaml "
       "> /tmp/nrue.log 2>&1'", check=True)
    deadline = time.time() + timeout
    res = {}
    while time.time() < deadline:
        log = ANSI.sub("", sh("docker exec nr_ue cat /tmp/nrue.log").stdout)
        res = parse_nrue(log)
        if res.get("boot_tun") and res.get("target") in ("established", "rejected"):
            time.sleep(0.3)
            return parse_nrue(ANSI.sub("", sh("docker exec nr_ue cat /tmp/nrue.log").stdout))
        time.sleep(0.2)
    res.setdefault("target", "timeout")
    return res


def ts_ms(line):
    m = TS.match(line)
    if not m:
        return None
    h, mi, s = m.group(1)[11:].split(":")
    return (int(h) * 3600 + int(mi) * 60 + float(s)) * 1000.0


def parse_nrue(log):
    res = {"target": None}
    t_reg = None
    for line in log.splitlines():
        if "Sending Initial Registration" in line and t_reg is None:
            t_reg = ts_ms(line)
        m = re.search(r"TUN interface\[(uesimtun\d+), (\d+\.\d+\.\d+\.\d+)\] is up", line)
        if m and t_reg is not None:
            dt = ts_ms(line) - t_reg
            if m.group(2).startswith(BOOT_NET):
                res.update(boot_tun=m.group(1), boot_ip=m.group(2), reg_boot_ms=round(dt, 2))
            elif m.group(2).startswith(TARGET_NET):
                res.update(target="established", target_tun=m.group(1), target_ip=m.group(2),
                           reg_target_ms=round(dt, 2))
        if "DNN_NOT_SUPPORTED_OR_NOT_SUBSCRIBED" in line and res["target"] is None:
            res["target"] = "rejected"
        if "SQN out of range" in line:
            res["sqn_resync"] = True
    return res


def route_via_bootstrap(ip, tun):
    sh(f"docker exec nr_ue ip route replace {ip}/32 dev {tun}", check=True)


def tcp_probe(ip, port):
    r = sh(f"docker exec nr_ue timeout 2 bash -c 'exec 3<>/dev/tcp/{ip}/{port}'")
    return "reachable" if r.returncode == 0 else "blocked"


def ping(tun, dst, n=3):
    r = sh(f"docker exec nr_ue ping -c {n} -W 1 -I {tun} {dst}")
    m = re.search(r"(\d+) received", r.stdout)
    return int(m.group(1)) if m else 0


# ------------------------------------------------------------------ SSI side
def as_log():
    try:
        return open(os.path.join(W, "as", "logs", "authz_server.log")).read()
    except OSError:
        return ""


def verifier_log():
    try:
        return open(os.path.join(W, "verifier", "logs", "verifier.log")).read()
    except OSError:
        return ""


def run_ssi(wallet_file, slice_id):
    n_dec = as_log().count("DECISION")
    n_auth = verifier_log().count("Elapsed time for authorization")
    log = os.path.join(W, "ue", "logs", "user_e1.log")
    if os.path.exists(log):
        os.remove(log)
    sh(f"docker run --rm --network container:nr_ue --user {U} -v {W}:/run_dir -w /run_dir/ue "
       f"-e REQ_SITE_ID=1 -e REQ_SLICE_ID={slice_id} {args.image} {PY} /opt/ssi-5g/src/ssi/user.py "
       f"--verifier_ip {VERIFIER_IP} --verifier_port 7000 --input_folder /run_dir/inputs --ue_id e1 "
       f"--credential /run_dir/inputs/ues/{wallet_file} --no_ram_monitor", timeout=60)
    text = open(log).read() if os.path.exists(log) else ""
    out = {"ssi": "authenticated" if "RESULT: AUTHENTICATED" in text else "rejected"}
    m = re.search(r"Elapsed time: ([0-9.eE+-]+)\. Communication", text)
    if m:
        out["ssi_ms"] = round(float(m.group(1)) * 1000, 3)
    deadline = time.time() + 8
    while time.time() < deadline and out["ssi"] == "authenticated":
        if verifier_log().count("Elapsed time for authorization") > n_auth:
            break
        time.sleep(0.05)
    vlog = verifier_log()
    vm = re.findall(r"Elapsed time for authorization: ([0-9.eE+-]+)", vlog)
    if out["ssi"] == "authenticated" and len(vm) > n_auth:
        out["authz_rtt_ms"] = round(float(vm[-1]) * 1000, 3)
    reasons = re.findall(r"\] ([^\]]*?)\. Protocol aborted", vlog)
    if out["ssi"] == "rejected" and reasons:
        out["reason"] = reasons[-1]
    alog = as_log()
    if alog.count("DECISION") > n_dec:
        dec = re.findall(r"DECISION (granted|denied)(?: \(error\))?: ([^\n]*)", alog)[-1]
        out["as_decision"], out["reason"] = dec[0], dec[1][:120]
        out["as_ms"] = round(float(re.findall(r"\] Elapsed time: ([0-9.eE+-]+)", alog)[-1]) * 1000, 3)
        out["enforcement_ms"] = round(float(re.findall(r"Enforcement time: ([0-9.eE+-]+)", alog)[-1]) * 1000, 3)
    elif out["ssi"] == "authenticated":
        out["as_decision"] = "no decision"
    return out


def start_as(mongo_uri):
    sh("docker rm -f e1-authz", timeout=30)
    os.makedirs(os.path.join(W, "as"), exist_ok=True)
    sh(f"docker run -d --name e1-authz --network {NET} --ip {AUTHZ_IP} --network-alias authz-server "
       f"--user {U} -v {W}:/run_dir "
       f"-w /run_dir/as -e MONGO_URI={mongo_uri} -e SLICE_MAP=/run_dir/slice_map.json {args.image} "
       f"{PY} /opt/ssi-5g/src/ssi/authz_server.py --authz_server_ip 0.0.0.0 --authz_server_port 9090 "
       f"--input_folder /run_dir/inputs "
       f"--enforce_module /opt/ssi-5g/src/ssi/enforcement/open5gs_udr.py", check=True)
    time.sleep(1.5)


def start_verifier():
    sh("docker rm -f e1-verifier", timeout=30)
    os.makedirs(os.path.join(W, "verifier"), exist_ok=True)
    sh(f"docker run -d --name e1-verifier --network {NET} --ip {VERIFIER_IP} --user {U} -v {W}:/run_dir "
       f"-w /run_dir/verifier {args.image} {PY} /opt/ssi-5g/src/ssi/verifier.py --verifier_port 7000 "
       f"--input_folder /run_dir/inputs --authz_server_ip authz-server --authz_server_port 9090", check=True)
    time.sleep(1.5)


# ------------------------------------------------------------------ scenarios
def path_of(ssi):
    if ssi.get("ssi") != "authenticated":
        return "verifier rejects"
    return {"granted": "AS grants", "denied": "AS denies"}.get(ssi.get("as_decision"), "no AS decision")


def record(scenario, rep, expected, pre, ssi, post, ping_rx=None, expected_path=None):
    observed = "admitted" if post.get("target") == "established" else (
        "not admitted" if post.get("target") == "rejected" else post.get("target"))
    path = path_of(ssi)
    ok = expected == observed and (expected_path is None or path == expected_path) and \
        (observed != "admitted" or (ping_rx or 0) > 0)
    row = {"scenario": scenario, "rep": rep, "expected": expected, "observed": observed,
           "expected_path": expected_path, "path": path, "pass": "PASS" if ok else "FAIL",
           "pre_target": pre.get("target"), "ssi": ssi.get("ssi"), "as_decision": ssi.get("as_decision", ""),
           "reason": ssi.get("reason", ""), "ssi_ms": ssi.get("ssi_ms"), "authz_rtt_ms": ssi.get("authz_rtt_ms"),
           "as_ms": ssi.get("as_ms"), "enforcement_ms": ssi.get("enforcement_ms"),
           "reg_boot_ms": pre.get("reg_boot_ms"), "reg_target_ms": post.get("reg_target_ms"),
           "ping_rx_of_3": ping_rx, "subscribed_sd_after": " ".join(subscribed_sds())}
    ROWS.append(row)
    print(f"[{row['pass']}] {scenario:22s} rep={rep:<3} path={path:16s} "
          f"target={observed:12s} ssi={row['ssi_ms']} authz={row['authz_rtt_ms']} reg_target={row['reg_target_ms']} "
          f"{row['reason'][:60]}")


def attempt(scenario, rep, wallet, slice_id, expected, expected_path):
    reset_subscription()
    pre = ue_power_cycle()
    if pre.get("target") != "rejected" or not pre.get("boot_tun"):
        raise RuntimeError(f"precondition violated (target must be rejected at first): {pre}")
    route_via_bootstrap(VERIFIER_IP, pre["boot_tun"])
    ssi = run_ssi(wallet, slice_id)
    post = ue_power_cycle()
    rx = ping(post["target_tun"], TARGET_NET + "1") if post.get("target") == "established" else None
    record(scenario, rep, expected, pre, ssi, post, rx, expected_path)


def isolation_probes():
    reset_subscription()
    pre = ue_power_cycle()
    tun = pre["boot_tun"]
    for ip in (VERIFIER_IP, AUTHZ_IP, MONGO_IP, "8.8.8.8"):
        route_via_bootstrap(ip, tun)
    results = [("verifier tcp/7000", tcp_probe(VERIFIER_IP, 7000), "reachable"),
               ("AS tcp/9090", tcp_probe(AUTHZ_IP, 9090), "blocked"),
               ("UDR/MongoDB tcp/27017", tcp_probe(MONGO_IP, 27017), "blocked"),
               ("internet icmp 8.8.8.8", "reachable" if ping(tun, "8.8.8.8", 2) else "blocked", "blocked")]
    for ip in (AUTHZ_IP, MONGO_IP, "8.8.8.8"):
        sh(f"docker exec nr_ue ip route del {ip}/32")
    for what, obs, exp in results:
        ROWS.append({"scenario": f"B0 isolation: {what}", "rep": 1, "expected": exp, "observed": obs,
                     "pass": "PASS" if obs == exp else "FAIL"})
        print(f"[{'PASS' if obs == exp else 'FAIL'}] bootstrap isolation  {what:24s} {obs}")


def main():
    if os.path.exists(W):
        shutil.rmtree(W)
    for d in ("policy", "issued/ues", "inputs", "ue/logs", "as/logs", "verifier/logs", "logs"):
        os.makedirs(os.path.join(W, d))
    # subscription records: plmnId of the core (MCC+MNC), QoS profile of the subscriber
    plmn = ENV["MCC"] + ENV["MNC"]
    qos = {"plmnId": plmn, "maxPing": "70", "minThroughputMbps": "60", "uptimePercentage": "90", "isolationLevel": "1"}
    subscribers = {SUPI: dict(qos, statusIndex="0", active=True), SUPI_OTHER: dict(qos, statusIndex="1", active=True)}
    sub_path, rev_path = C.write_policy_files(os.path.join(W, "policy"), subscribers, [])
    resources = {"1": {"2": {"plmnId": plmn, "maxPing": 200, "minThroughputMbps": 50, "uptimePercentage": 90,
                             "isolationLevel": 1},
                       "3": {"plmnId": plmn, "maxPing": 10, "minThroughputMbps": 500, "uptimePercentage": 99,
                             "isolationLevel": 3}}}
    json.dump(resources, open(os.path.join(W, "resources.json"), "w"))
    json.dump({"1/2": {"sst": 1, "sd": "000002", "dnn": "internet"},
               "1/3": {"sst": 1, "sd": "000003", "dnn": "internet"}}, open(os.path.join(W, "slice_map.json"), "w"))

    C.build_binary()
    procs, addrs = C.launch_local(args.issuers, args.threshold, 28000, sub_path, rev_path,
                                  log_dir=os.path.join(W, "logs"))
    try:
        cons = C.Consortium(addrs)
        cons.wait_up()
        cons.run_dkg()
        wallets = {}
        for name, supi in (("main", SUPI), ("other", SUPI_OTHER)):
            sk = new_holder_key()
            vc, code, resp, _ = C.enroll(cons, 1, sk, supi, subscribers)
            assert code == 200, resp
            wallets[name] = {"holder_sk": b64(raw_private(sk)), "subscriberId": supi, "vc": vc}
            gk = resp["group_key"]
        for i, name in enumerate(("main", "other")):
            json.dump(wallets[name], open(os.path.join(W, "issued", "ues", f"ue_{i}.json"), "w"))
        status, _, _ = C.publish_status_list(cons, 1, [], 64)
        json.dump({"group_key": gk, "status_list": status}, open(os.path.join(W, "issued", "issuer_output.json"), "w"))
        shutil.copytree(os.path.join(ROOT, "src", "ssi", "inputs", "certs"), os.path.join(W, "inputs", "certs"))
        sh(f"docker run --rm --user {U} -v {W}:/run_dir {args.image} {PY} /opt/ssi-5g/src/ssi/init_json.py "
           f"--issued_dir /run_dir/issued --out_dir /run_dir/inputs --resources /run_dir/resources.json", check=True)
        swap = json.load(open(os.path.join(W, "inputs", "ues", "ue_0.json")))
        swap["vc"] = json.load(open(os.path.join(W, "inputs", "ues", "ue_1.json")))["vc"]
        json.dump(swap, open(os.path.join(W, "inputs", "ues", "swap.json"), "w"))

        mongo_uri = f"mongodb://{MONGO_IP}/open5gs"
        start_as(mongo_uri)
        start_verifier()

        print("== B0: bootstrap isolation ==")
        isolation_probes()
        print("== P1: authorized UE, entitled slice ==")
        for r in range(1, args.reps + 1):
            attempt("P1 authorized", r, "ue_0.json", "2", "admitted", "AS grants")
        print("== Negative scenarios ==")
        for r in range(1, args.neg_reps + 1):
            attempt("N1 policy denies", r, "ue_0.json", "3", "not admitted", "AS denies")
        for r in range(1, args.neg_reps + 1):
            attempt("N2 credential swap", r, "swap.json", "2", "not admitted", "verifier rejects")
        # N3 revoked: consortium re-signs the status list with index 0 revoked
        json.dump([0], open(rev_path, "w"))
        status, _, _ = C.publish_status_list(cons, 1, [0], 64)
        json.dump(status, open(os.path.join(W, "inputs", "status_list.json"), "w"))
        for r in range(1, args.neg_reps + 1):
            attempt("N3 credential revoked", r, "ue_0.json", "2", "not admitted", "verifier rejects")
        json.dump([], open(rev_path, "w"))
        status, _, _ = C.publish_status_list(cons, 1, [], 64)
        json.dump(status, open(os.path.join(W, "inputs", "status_list.json"), "w"))
        sh("docker stop e1-authz", timeout=30)
        for r in range(1, args.neg_reps + 1):
            attempt("N4 AS unreachable", r, "ue_0.json", "2", "not admitted", "no AS decision")
        start_as("mongodb://10.53.0.250/open5gs")  # enforcement point unreachable
        for r in range(1, args.neg_reps + 1):
            attempt("N5 enforcement fails", r, "ue_0.json", "2", "not admitted", "AS denies")
        start_as(mongo_uri)
        attempt("P1 authorized (after)", 1, "ue_0.json", "2", "admitted", "AS grants")
    finally:
        C.stop(procs)
        sh("docker rm -f e1-authz e1-verifier", timeout=30)
        reset_subscription()
        out = os.path.join(W, "e1_results.csv")
        if ROWS:
            keys = []
            for r in ROWS:
                keys += [k for k in r if k not in keys]
            with open(out, "w", newline="") as f:
                w = csv.DictWriter(f, fieldnames=keys)
                w.writeheader()
                w.writerows(ROWS)
            fails = sum(r["pass"] == "FAIL" for r in ROWS)
            print(f"\n{len(ROWS) - fails}/{len(ROWS)} as expected -> {out}")


if __name__ == "__main__":
    main()
