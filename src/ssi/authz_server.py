"""Authorization Server (AS).

Decision procedure for a JWT received from a Network SSI Verifier:
  1. JWT signature (verifier key), audience, issuer, lifetime;
  2. replay: each jti (= the verifier's session nonce nc) is accepted once;
  3. independent re-verification of the embedded presentation, so that
     the AS does not trust the verifier for credential validity:
     consortium signature on the VC, VP signature by VC.holderKey,
     sub == VC.holderKey, VP nonce == jti, VP URI == requested slice,
     every claim copied in the JWT equal to the signed ATTR, revocation;
  4. policy: the slice exists, belongs to the subscriber's PLMN and its
     QoS profile is satisfied by the subscription (is_allowed);
  5. enforcement (optional, --enforce_module in-process or --enforce_cmd): the grant is pushed to the
     enforcement point (e.g. the 5G Core subscriber record, see
     docker/5gc_testbed/enforce_slice.sh). HTTP 200 is returned only if
     enforcement succeeded: any failure yields a denial (fail-closed).
"""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import argparse
import logging
import multiprocessing
import os
import ssl
import subprocess
import threading
import time

from utils import *

os.makedirs("./logs", exist_ok=True)
logging.basicConfig(filename='./logs/authz_server.log', level=logging.INFO,
                    format='%(asctime)s - %(levelname)s - %(message)s', filemode='w')


def is_allowed(claims):
    site_id, slice_id = str(claims["siteId"]), str(claims["sliceId"])
    if site_id not in network_resources:
        return False, f"Site ID {site_id} is not valid"
    if slice_id not in network_resources[site_id]:
        return False, f"Slice ID {slice_id} is not valid"
    s = network_resources[site_id][slice_id]
    if claims["plmnId"] != s["plmnId"]:
        return False, f"PLMN ID {claims['plmnId']} does not own slice {site_id}/{slice_id}"
    if int(claims["maxPing"]) > int(s["maxPing"]):
        return False, f"maxPing {claims['maxPing']} > slice {s['maxPing']}"
    if int(claims["minThroughputMbps"]) < int(s["minThroughputMbps"]):
        return False, f"minThroughputMbps {claims['minThroughputMbps']} < slice {s['minThroughputMbps']}"
    if int(claims["uptimePercentage"]) < int(s["uptimePercentage"]):
        return False, f"uptimePercentage {claims['uptimePercentage']} < slice {s['uptimePercentage']}"
    if int(claims["isolationLevel"]) < int(s["isolationLevel"]):
        return False, f"isolationLevel {claims['isolationLevel']} < slice {s['isolationLevel']}"
    return True, "policy satisfied"


class ReplayCache:
    def __init__(self):
        self._seen, self._lock = {}, threading.Lock()

    def first_use(self, jti, exp_ts):
        now = time.time()
        with self._lock:
            for k in [k for k, v in self._seen.items() if v < now]:
                del self._seen[k]
            if jti in self._seen:
                return False
            self._seen[jti] = exp_ts
            return True


def reverify(claims):
    vp, vp_sig = claims.get("vp"), claims.get("vp_sig", "")
    if not isinstance(vp, dict):
        raise ProtocolError("missing presentation")
    attr = check_credential(vp.get("verifiable_cred", {}), sign_issuer_pubkey)
    if claims["sub"] != attr["holderKey"]:
        raise ProtocolError("sub differs from VC holder key")
    if not signature_ok(vp_sig, canonical_bytes(vp), from_B64_to_ed25519_pubkey(attr["holderKey"])):
        raise ProtocolError("VP signature not valid")
    m4 = vp.get("m4", {})
    if m4.get("nc") != claims["jti"]:
        raise ProtocolError("VP nonce differs from jti")
    if m4.get("uri") != {"siteId": claims["siteId"], "sliceId": claims["sliceId"]}:
        raise ProtocolError("VP was not made for the requested slice")
    for k in QOS_FIELDS + ["subscriberId", "credentialId"]:
        if claims.get(k) != attr[k]:
            raise ProtocolError(f"claim {k} differs from the signed credential")
    status_list.check(int(attr["credentialId"]))
    return attr


def load_enforcer(path):
    import importlib.util
    spec = importlib.util.spec_from_file_location("enforcement_module", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.make_enforcer()


def enforce(claims):
    if enforcer is not None:
        try:
            return enforcer(claims["subscriberId"], str(claims["siteId"]), str(claims["sliceId"]))
        except Exception as e:  # fail-closed
            return False, f"enforcement error: {e!r}"
    if not args.enforce_cmd:
        return True, "no enforcement point configured"
    env = dict(os.environ, SUPI=claims["subscriberId"], SITE_ID=str(claims["siteId"]),
               SLICE_ID=str(claims["sliceId"]), PLMN_ID=claims["plmnId"])
    try:
        r = subprocess.run(args.enforce_cmd, shell=True, env=env, capture_output=True, text=True,
                           timeout=args.enforce_timeout)
        return r.returncode == 0, (r.stdout + r.stderr).strip()[-300:]
    except subprocess.TimeoutExpired:
        return False, "enforcement timed out"


class ConcurrentAuthzServer(ThreadingHTTPServer):
    request_queue_size = 256
    daemon_threads = True


_request_counter = 0
_request_counter_lock = threading.Lock()


class AuthzHandler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _reply(self, code, body):
        self.send_response(code)
        self.end_headers()
        self.wfile.write(body.encode("utf-8"))

    def do_GET(self):
        global _request_counter
        with _request_counter_lock:
            _request_counter += 1
            rid = _request_counter
        start = time.perf_counter()
        enforcement_s = 0.0
        try:
            claims = decode_jwt_token(self.headers.get('X-Auth-Code', ''), sign_verifier_pubkey)
            if claims is None:
                raise ProtocolError("JWT not valid")
            if not replay_cache.first_use(claims["jti"], claims["exp"]):
                raise ProtocolError("JWT replayed")
            if not args.no_reverify:
                reverify(claims)
            ok, reason = is_allowed(claims)
            if ok:
                t_enf = time.perf_counter()
                ok, reason = enforce(claims)
                enforcement_s = time.perf_counter() - t_enf
            logging.info(f"[request {rid}] DECISION {'granted' if ok else 'denied'}: {reason} "
                         f"(subscriber {claims['subscriberId']}, slice {claims['siteId']}/{claims['sliceId']})")
            self._reply(200 if ok else 403, "ACCESS GRANTED" if ok else f"UNAUTHORIZED: {reason}")
        except ProtocolError as e:
            logging.info(f"[request {rid}] DECISION denied: {e}")
            self._reply(403, f"UNAUTHORIZED: {e}")
        except Exception as e:
            logging.info(f"[request {rid}] DECISION denied (error): {e!r}")
            self._reply(500, "ERROR")
        finally:
            logging.info(f"[request {rid}] Enforcement time: {enforcement_s}")
            logging.info(f"[request {rid}] Elapsed time: {time.perf_counter() - start}")


def run_server():
    httpd = ConcurrentAuthzServer((args.authz_server_ip, args.authz_server_port), AuthzHandler)
    context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    context.verify_mode = ssl.CERT_REQUIRED
    context.load_cert_chain(certfile=f"{args.input_folder}/certs/server.crt",
                            keyfile=f"{args.input_folder}/certs/server.key")
    context.load_verify_locations(f"{args.input_folder}/certs/ca.crt")
    httpd.socket = context.wrap_socket(httpd.socket, server_side=True)
    multiprocessing.Process(target=monitor_ram, args=(os.getpid(), "authz"), daemon=True).start()
    httpd.serve_forever()


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description="Authorization server for slice access")
    parser.add_argument("--authz_server_ip", type=str, required=True)
    parser.add_argument("--authz_server_port", type=int, required=True)
    parser.add_argument("--input_folder", type=str, required=True)
    parser.add_argument("--enforce_cmd", type=str, default=os.getenv("AUTHZ_ENFORCE_CMD", ""),
                        help="command run on grant (env: SUPI, SITE_ID, SLICE_ID, PLMN_ID); non-zero exit => deny")
    parser.add_argument("--enforce_timeout", type=float, default=10.0)
    parser.add_argument("--enforce_module", type=str, default=os.getenv("AUTHZ_ENFORCE_MODULE", ""),
                        help="Python file exposing make_enforcer() -> callable(supi, site_id, slice_id) -> "
                             "(ok, msg); in-process alternative to --enforce_cmd")
    parser.add_argument("--no_reverify", action="store_true",
                        help="ablation: trust the verifier's JWT without re-verifying the presentation")
    args = parser.parse_args()

    with open(f"{args.input_folder}/authz_server_input.json", "r", encoding="utf-8") as file:
        authz_server_input = json.load(file)
    sign_verifier_pubkey = from_B64_to_ed25519_pubkey(authz_server_input["sign_verifier_pubkey"])
    sign_issuer_pubkey = from_B64_to_ed25519_pubkey(authz_server_input["sign_issuer_pubkey"])
    network_resources = {str(s): {str(k): v for k, v in sl.items()}
                         for s, sl in authz_server_input["network_resources"].items()}
    status_list = StatusList(f"{args.input_folder}/status_list.json", sign_issuer_pubkey)
    replay_cache = ReplayCache()
    enforcer = load_enforcer(args.enforce_module) if args.enforce_module else None
    logging.info(f"Starting authorization server on https://{args.authz_server_ip}:{args.authz_server_port}")
    run_server()
