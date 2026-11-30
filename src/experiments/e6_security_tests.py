#!/usr/bin/env python3
"""E6 - functional security tests (negative and positive cases).

Runs everything locally (issuer consortium, verifier, AS) in --workdir and
checks that each scenario ends with the expected outcome. Layers:

  I*  issuance: issuer-side validation, compromised coordinator, colluding
      issuers below/at threshold, availability with crashed issuers
  S*  UE -> verifier: holder binding, tampering, forgery, revocation,
      replay, fail-closed status list, expiry, AS policy decision
  A*  compromised verifier -> AS: fabricated claims, missing VP, replay,
      wrong audience, and an ablation AS without re-verification

Output: a table on stdout and <workdir>/e6_results.csv.
"""
import argparse
import base64
import csv
import datetime
import json
import os
import shutil
import subprocess
import sys
import time

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
TSS, SSI = os.path.join(ROOT, "src", "tss"), os.path.join(ROOT, "src", "ssi")
sys.path[:0] = [TSS, SSI]

from dotenv import load_dotenv  # noqa: E402

load_dotenv(os.path.join(ROOT, ".env"))

import consortium as C  # noqa: E402
import requests  # noqa: E402
import jwt as pyjwt  # noqa: E402
from vc_message import build_subscribers, new_holder_key, raw_private, raw_public, b64, subscriber_id  # noqa: E402
from utils import (ProtocolError, check_credential, canonical_bytes, from_B64_to_ed25519_privkey,  # noqa: E402
                   from_B64_to_ed25519_pubkey, JWT_AUDIENCE, JWT_ISSUER)
from ue_client import run_session  # noqa: E402

p = argparse.ArgumentParser()
p.add_argument("--workdir", default=os.path.join(ROOT, "runs", "e6"))
p.add_argument("--python", default=sys.executable)
p.add_argument("--base_port", type=int, default=18000)
p.add_argument("--verifier_port", type=int, default=17000)
p.add_argument("--authz_port", type=int, default=19090)
args = p.parse_args()

W = args.workdir
RESULTS = []


def record(tid, layer, scenario, expected, observed, detail=""):
    ok = expected == observed
    RESULTS.append({"id": tid, "layer": layer, "scenario": scenario, "expected": expected,
                    "observed": observed, "pass": "PASS" if ok else "FAIL", "detail": str(detail)[:160]})
    print(f"[{'PASS' if ok else 'FAIL'}] {tid:4s} {scenario:62s} expected={expected:9s} observed={observed}")


def outcome_issue(code):
    return "issued" if code == 200 else "refused"


# ------------------------------------------------------------------ issuance
def issuance_tests(subscribers, sub_path, rev_path):
    wallets = {}
    procs, addrs = C.launch_local(5, 3, args.base_port, sub_path, rev_path, log_dir=os.path.join(W, "logs"))
    try:
        cons = C.Consortium(addrs)
        cons.wait_up()
        cons.run_dkg()
        group_key = None
        for i in range(4):
            sk = new_holder_key()
            vc, code, resp, _ = C.enroll(cons, 1, sk, subscriber_id(i), subscribers)
            if i == 0:
                record("I0", "issuance", "valid enrollment (N=5, t=3)", "issued", outcome_issue(code), resp.get("signers"))
            wallets[i] = {"holder_sk": b64(raw_private(sk)), "subscriberId": subscriber_id(i), "vc": vc}
            group_key = resp.get("group_key", group_key)

        # I1 PoP made with a key different from the one to be bound
        from vc_message import build_enrollment_request, build_attr
        req = build_enrollment_request(new_holder_key(), subscriber_id(0))
        req["holderKey"] = b64(raw_public(new_holder_key().public_key()))  # PoP no longer matches
        attr = build_attr(subscriber_id(0), subscribers[subscriber_id(0)], req["holderKey"])
        code, resp, _ = cons.issue(1, {"kind": "vc", "request": req, "attr": attr})
        record("I1", "issuance", "enrollment with invalid proof of possession", "refused", outcome_issue(code),
               resp.get("errors", [""])[0])

        # I2 unknown subscriber
        sk = new_holder_key()
        req = build_enrollment_request(sk, "imsi-999999999999999")
        attr = build_attr("imsi-999999999999999", subscribers[subscriber_id(0)] , req["holderKey"])
        code, resp, _ = cons.issue(1, {"kind": "vc", "request": req, "attr": attr})
        record("I2", "issuance", "enrollment for unknown subscriber", "refused", outcome_issue(code),
               resp.get("errors", [""])[0])

        # I3 honest coordinator relaying tampered attributes
        _, code, resp, _ = C.enroll(cons, 1, new_holder_key(), subscriber_id(0), subscribers,
                                    attr_override={"minThroughputMbps": "1000"})
        record("I3", "issuance", "ATTR not matching subscription (maxThroughput inflated)", "refused",
               outcome_issue(code), resp.get("errors", [""])[0])

        # I7/I8 availability with crashed issuers (t=3 of 5)
        procs[5].kill(); procs[5].wait()
        _, code, resp, _ = C.enroll(cons, 1, new_holder_key(), subscriber_id(0), subscribers)
        record("I7", "issuance", "1 of 5 issuers crashed, t=3", "issued", outcome_issue(code),
               f"signers={resp.get('signers')} attempts={resp.get('attempts')}")
        for k in (4, 3):
            procs[k].kill(); procs[k].wait()
        _, code, resp, _ = C.enroll(cons, 1, new_holder_key(), subscriber_id(0), subscribers)
        record("I8", "issuance", "3 of 5 issuers crashed, t=3", "refused", outcome_issue(code),
               resp.get("error"))
    finally:
        C.stop(procs)

    # I4/I5 compromised coordinator colluding with c issuers (skip validation)
    for tid, colluders, expected in [("I4", 2, "refused"), ("I5", 3, "issued")]:
        extra = {i: ["--no-validate"] for i in range(1, colluders + 1)}
        procs, addrs = C.launch_local(5, 3, args.base_port + 20, sub_path, rev_path,
                                      log_dir=os.path.join(W, "logs"), extra_by_id=extra)
        try:
            cons = C.Consortium(addrs)
            cons.wait_up()
            cons.run_dkg()
            _, code, resp, _ = C.enroll(cons, 1, new_holder_key(), subscriber_id(0), subscribers,
                                        attr_override={"isolationLevel": "3"})
            record(tid, "issuance", f"compromised coordinator + {colluders - 1} colluding issuers, t=3",
                   expected, outcome_issue(code), resp.get("error") or resp.get("signers"))
        finally:
            C.stop(procs)

    # I6 t = N: a single crashed issuer blocks issuance
    procs, addrs = C.launch_local(5, 5, args.base_port + 40, sub_path, rev_path, log_dir=os.path.join(W, "logs"))
    try:
        cons = C.Consortium(addrs)
        cons.wait_up()
        cons.run_dkg()
        procs[5].kill(); procs[5].wait()
        _, code, resp, _ = C.enroll(cons, 1, new_holder_key(), subscriber_id(0), subscribers)
        record("I6", "issuance", "1 of 5 issuers crashed, t=N=5", "refused", outcome_issue(code), resp.get("error"))
        # status list for the SSI tests (needs a live consortium: restart with t=3)
    finally:
        C.stop(procs)
    return wallets, group_key


def publish_status(subscribers, sub_path, rev_path, revoked):
    with open(rev_path, "w") as f:
        json.dump(revoked, f)
    procs, addrs = C.launch_local(5, 3, args.base_port + 60, sub_path, rev_path, log_dir=os.path.join(W, "logs"))
    try:
        cons = C.Consortium(addrs)
        cons.wait_up()
        cons.run_dkg()
        # a fresh consortium has a fresh group key: re-issue the wallets under it
        wallets, gk = {}, None
        with open(rev_path, "w") as f:
            json.dump([], f)
        for i in range(4):
            sk = new_holder_key()
            vc, code, resp, _ = C.enroll(cons, 1, sk, subscriber_id(i), subscribers)
            wallets[i] = {"holder_sk": b64(raw_private(sk)), "subscriberId": subscriber_id(i), "vc": vc}
            gk = resp["group_key"]
        with open(rev_path, "w") as f:
            json.dump(revoked, f)
        status, _, _ = C.publish_status_list(cons, 1, revoked, 64)
        return wallets, gk, status
    finally:
        C.stop(procs)


# ------------------------------------------------------------------ SSI
def last_decision(path):
    try:
        lines = [l for l in open(path) if "DECISION" in l]
        return lines[-1] if lines else ""
    except OSError:
        return ""


def session(wallet, uri, hooks=None):
    try:
        token, _, _ = run_session(wallet, "127.0.0.1", args.verifier_port, uri, hooks)
        time.sleep(0.3)  # let the verifier finish its call to the AS
        return "accepted", token
    except (ProtocolError, ConnectionError, OSError) as e:
        return "rejected", repr(e)


def ssi_tests(inputs, wallets_in):
    wallets = {}
    for i in range(4):
        with open(os.path.join(inputs, "ues", f"ue_{i}.json")) as f:
            wallets[i] = json.load(f)
    uri = {"siteId": os.getenv("REQ_SITE_ID"), "sliceId": os.getenv("REQ_SLICE_ID")}
    authz_log = os.path.join(W, "logs", "authz_server.log")

    obs, det = session(wallets[0], uri)
    dec = last_decision(authz_log)
    record("S1", "ssi", "valid holder, entitled slice", "granted",
           "granted" if obs == "accepted" and "granted" in dec else obs, dec.strip()[-90:])

    obs, det = session(wallets[1], uri, {"vc": wallets[0]["vc"]})
    record("S2", "ssi", "credential swap: UE1 key presents UE0's VC", "rejected", obs, det)

    vc = json.loads(json.dumps(wallets[0]["vc"]))
    vc["attr"]["maxPing"] = "1"
    obs, det = session(wallets[0], uri, {"vc": vc})
    record("S3", "ssi", "tampered ATTR (maxPing)", "rejected", obs, det)

    forged = json.loads(json.dumps(wallets[0]["vc"]))
    forged["issuer_sig"] = b64(new_holder_key().sign(canonical_bytes(forged["attr"])))
    obs, det = session(wallets[0], uri, {"vc": forged})
    record("S4", "ssi", "VC signed by a non-consortium key", "rejected", obs, det)

    obs, det = session(wallets[3], uri)
    record("S5", "ssi", "revoked credential", "rejected", obs, det)

    cap = {}
    session(wallets[0], uri, {"capture": cap})
    obs, det = session(wallets[0], uri, {"replace_m5": cap["m5"]})
    record("S6", "ssi", "replay of a previous session's presentation", "rejected", obs, det)

    obs, det = session(wallets[0], {"siteId": "1", "sliceId": "4"})
    dec = last_decision(authz_log)
    record("S7", "ssi", "valid holder, slice of another PLMN", "denied",
           "denied" if obs == "accepted" and "denied" in dec else obs, dec.strip()[-90:])

    sl = os.path.join(inputs, "status_list.json")
    shutil.copy(sl, sl + ".bak")
    doc = json.load(open(sl))
    doc["list"]["encodedList"] = __import__("vc_message").encode_bits([], int(doc["list"]["size"]))
    json.dump(doc, open(sl, "w"))
    time.sleep(0.05)
    obs, det = session(wallets[3], uri)
    record("S8", "ssi", "status list altered to un-revoke (signature breaks)", "rejected", obs, det)
    os.remove(sl)
    obs, det = session(wallets[0], uri)
    record("S9", "ssi", "status list unavailable (fail-closed)", "rejected", obs, det)
    shutil.move(sl + ".bak", sl)
    os.utime(sl)

    gk = from_B64_to_ed25519_pubkey(json.load(open(os.path.join(inputs, "verifier_input.json")))["sign_issuer_pubkey"])
    try:
        check_credential(wallets[0]["vc"], gk, now=datetime.datetime.utcnow() + datetime.timedelta(days=400))
        obs = "accepted"
    except ProtocolError as e:
        obs, det = "rejected", str(e)
    record("S10", "ssi", "credential past expirationDate (clock +400 d)", "rejected", obs, det)


# ------------------------------------------------------------------ AS
def as_tests(inputs, port, label_prefix, reverify=True):
    certs = os.path.join(inputs, "certs")
    vin = json.load(open(os.path.join(inputs, "verifier_input.json")))
    vkey = from_B64_to_ed25519_privkey(vin["sign_privkey"])
    wallet = json.load(open(os.path.join(inputs, "ues", "ue_0.json")))
    uri = {"siteId": os.getenv("REQ_SITE_ID"), "sliceId": os.getenv("REQ_SLICE_ID")}

    def fresh_vp():
        """A genuine presentation by UE0 that the honest verifier never forwarded
        (the session is aborted after capture), as a compromised verifier would hold."""
        cap = {}
        session(wallet, uri, {"capture": cap,
                              "replace_m5": {"verifiable_pres": {}, "verifiable_pres_signature": ""}})
        return cap["m5"]["verifiable_pres"], cap["m5"]["verifiable_pres_signature"]

    vp, vp_sig = fresh_vp()
    attr = vp["verifiable_cred"]["attr"]
    now = datetime.datetime.utcnow()

    def claims(**over):
        vp_, sig_ = over.pop("_vp", (vp, vp_sig))
        c = {"iss": JWT_ISSUER, "aud": JWT_AUDIENCE, "sub": attr["holderKey"], "jti": vp_["m4"]["nc"],
             "iat": now, "exp": now + datetime.timedelta(seconds=300), "subscriberId": attr["subscriberId"],
             "credentialId": attr["credentialId"], "siteId": uri["siteId"], "sliceId": uri["sliceId"],
             "vp": vp_, "vp_sig": sig_}
        c.update({k: attr[k] for k in ["plmnId", "maxPing", "minThroughputMbps", "uptimePercentage", "isolationLevel"]})
        c.update(over)
        return {k: v for k, v in c.items() if v is not None}

    def send(c):
        tok = pyjwt.encode(c, vkey, algorithm="EdDSA")
        r = requests.get(f"https://127.0.0.1:{port}", headers={"X-Auth-Code": tok}, timeout=5,
                         cert=(f"{certs}/client.crt", f"{certs}/client.key"), verify=f"{certs}/ca.crt")
        return ("granted" if r.status_code == 200 else "denied"), r.text[:100]

    exp = (lambda v: v) if reverify else (lambda v: "granted")
    rnd = lambda: base64.b64encode(os.urandom(12)).decode()
    obs, det = send(claims(_vp=fresh_vp(), sliceId="1", siteId="1", minThroughputMbps="10000", maxPing="1",
                           uptimePercentage="100", isolationLevel="3", plmnId="22250"))
    record(f"{label_prefix}1", "as", "verifier fabricates claims for another slice/QoS", exp("denied"), obs, det)
    obs, det = send(claims(_vp=fresh_vp(), vp=None, vp_sig=None))
    record(f"{label_prefix}2", "as", "verifier omits the presentation", exp("denied"), obs, det)
    obs, det = send(claims(_vp=fresh_vp(), jti=rnd()))
    record(f"{label_prefix}3", "as", "verifier re-uses a VP under a fresh jti", exp("denied"), obs, det)
    c = claims(_vp=fresh_vp())
    first, _ = send(c)
    obs, det = send(c)
    record(f"{label_prefix}4", "as", "same JWT presented twice (replay)", "denied", obs, f"first={first}; {det}")
    obs, det = send(claims(_vp=fresh_vp(), aud="someone-else"))
    record(f"{label_prefix}5", "as", "JWT with wrong audience", "denied", obs, det)
    obs, det = send(claims(_vp=fresh_vp()))
    record(f"{label_prefix}6", "as", "well-formed JWT with genuine, unused VP", "granted", obs, det)


def start(cmd, name, cwd=None):
    cwd = cwd or W
    os.makedirs(os.path.join(cwd, "logs"), exist_ok=True)
    log = open(os.path.join(cwd, "logs", f"{name}.stdout"), "w")
    return subprocess.Popen(cmd, cwd=cwd, stdout=log, stderr=subprocess.STDOUT)


def main():
    if os.path.exists(W):
        shutil.rmtree(W)
    os.makedirs(os.path.join(W, "logs"))
    shutil.copy(os.path.join(ROOT, ".env"), W)
    C.build_binary()
    subscribers = build_subscribers(4)
    sub_path, rev_path = C.write_policy_files(os.path.join(W, "policy"), subscribers, [])

    print("== Issuance layer ==")
    issuance_tests(subscribers, sub_path, rev_path)

    print("== Preparing credentials for the SSI/AS tests (UE3 revoked) ==")
    wallets, gk, status = publish_status(subscribers, sub_path, rev_path, [3])
    issued = os.path.join(W, "issued")
    os.makedirs(os.path.join(issued, "ues"))
    for i, w in wallets.items():
        json.dump(w, open(os.path.join(issued, "ues", f"ue_{i}.json"), "w"))
    json.dump({"group_key": gk, "status_list": status}, open(os.path.join(issued, "issuer_output.json"), "w"))
    inputs = os.path.join(W, "inputs")
    shutil.copytree(os.path.join(SSI, "inputs", "certs"), os.path.join(inputs, "certs"))
    subprocess.run([args.python, os.path.join(SSI, "init_json.py"), "--issued_dir", issued, "--out_dir", inputs],
                   cwd=W, check=True)

    procs = [
        start([args.python, os.path.join(SSI, "authz_server.py"), "--authz_server_ip", "127.0.0.1",
               "--authz_server_port", str(args.authz_port), "--input_folder", inputs], "authz"),
        start([args.python, os.path.join(SSI, "authz_server.py"), "--authz_server_ip", "127.0.0.1",
               "--authz_server_port", str(args.authz_port + 1), "--input_folder", inputs, "--no_reverify"],
              "authz_noreverify", cwd=os.path.join(W, "ablation")),
        start([args.python, os.path.join(SSI, "verifier.py"), "--verifier_port", str(args.verifier_port),
               "--input_folder", inputs, "--authz_server_ip", "127.0.0.1", "--authz_server_port",
               str(args.authz_port), "--workers", "2"], "verifier"),
    ]
    time.sleep(2)
    try:
        print("== UE -> verifier layer ==")
        ssi_tests(inputs, wallets)
        print("== Compromised verifier -> AS layer ==")
        as_tests(inputs, args.authz_port, "A", reverify=True)
        print("== Ablation: AS without re-verification ==")
        as_tests(inputs, args.authz_port + 1, "X", reverify=False)
    finally:
        for pr in procs:
            pr.terminate()

    out = os.path.join(W, "e6_results.csv")
    with open(out, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(RESULTS[0]))
        w.writeheader()
        w.writerows(RESULTS)
    n_fail = sum(r["pass"] == "FAIL" for r in RESULTS)
    print(f"\n{len(RESULTS) - n_fail}/{len(RESULTS)} scenarios behave as expected -> {out}")
    sys.exit(1 if n_fail else 0)


if __name__ == "__main__":
    main()
