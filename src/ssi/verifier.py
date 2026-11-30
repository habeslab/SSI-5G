"""Network SSI Verifier (Fig. 4, verifier side).

Acceptance conditions for a presentation (all must hold):
  1. m1 nonce th0 is the one sent; the UE's ephemeral key (DIDDoc) is
     signed by the holder key it announces (holderKey);
  2. all later UE messages use that same ephemeral key;
  3. the VC carries a valid consortium threshold signature over ATTR, has
     the expected schema and is within its validity window;
  4. ATTR.holderKey equals the key that signed DIDDoc and the VP
     (credential-to-holder binding);
  5. the VP is signed by that key over (m4, VC), with m4 carrying this
     session's nonce nc and the requested slice URI;
  6. the credential index is not revoked in the current, consortium-signed
     status list (fail-closed if the list is missing/invalid/expired).
The JWT handed to the Authorization Server is bound to the holder key
(sub), the session nonce (jti), the AS (aud) and a short lifetime, and
carries the VP so that the AS can re-verify it without trusting the
verifier for credential validity.
"""
import argparse
import datetime
import json
import logging
import multiprocessing
import os
import time

import requests

from communication import PreforkServer
from utils import *

os.makedirs("./logs", exist_ok=True)
LOG_PATH = "./logs/verifier.log"


def setup_logging(truncate=False):
    if truncate:
        open(LOG_PATH, "w").close()
    root = logging.getLogger()
    for h in list(root.handlers):
        root.removeHandler(h)
    # append mode: worker processes share the file (O_APPEND writes)
    h = logging.FileHandler(LOG_PATH, mode="a")
    h.setFormatter(logging.Formatter('%(asctime)s - %(levelname)s - %(message)s'))
    root.addHandler(h)
    root.setLevel(logging.INFO)


def contact_authz_server(jwt_token, info):
    url = f"https://{args.authz_server_ip}:{args.authz_server_port}"
    start = time.perf_counter()
    try:
        r = requests.get(url, headers={'X-Auth-Code': jwt_token}, timeout=5,
                         cert=(f"{args.input_folder}/certs/client.crt", f"{args.input_folder}/certs/client.key"),
                         verify=f"{args.input_folder}/certs/ca.crt")
        if r.status_code == 200:
            info("Access granted (HTTP 200)")
        else:
            info(f"Access denied (HTTP {r.status_code}): {r.text}")
    except Exception as e:
        info(f"Authorization server unreachable (HTTP 500): {e!r}")
    finally:
        info(f"Elapsed time for authorization: {time.perf_counter() - start}")


def handle_ue(sock, session_id):
    def info(msg, *a):
        logging.info(f"[UE session {session_id}] " + msg, *a)

    start = time.perf_counter()
    try:
        params = generate_params(n_x25519_keys=1, n_symm_keys=3, n_nonces=5)
        eph_priv, eph_pub = params["x25519_privkeys"][0], params["x25519_pubkeys"][0]
        k1, k3, k5 = params["symm_keys"]
        th0, iv1, iv3, iv5, nc = params["nonces"]

        sock.send({"th0": from_bytes_to_B64(th0)})

        # m1: UE ephemeral key, signed by the announced holder key
        m1, ue_eph_b64 = extract_msg(sock.recv(), ECDH_privkey)
        if m1.get("th0") != from_bytes_to_B64(th0):
            raise ProtocolError("Nonce not valid")
        holder_key_b64 = m1.get("holderKey", "")
        try:
            holder_pub = from_B64_to_ed25519_pubkey(holder_key_b64)
        except Exception:
            raise ProtocolError("holderKey not valid")
        if m1.get("DIDDoc") != ue_eph_b64:
            raise ProtocolError("DIDDoc does not match the key used for the exchange")
        if not signature_ok(m1.get("DIDDoc_signature", ""), from_B64_to_bytes(ue_eph_b64), holder_pub):
            raise ProtocolError("Signature not valid")
        ue_eph = from_B64_to_x25519_pubkey(ue_eph_b64)
        info("m1 verified (holder key %s)", holder_key_b64)

        m2 = {"th1": m1["th1"], "DIDDoc": from_pubkey_to_B64(eph_pub),
              "DIDDoc_signature": from_bytes_to_B64(sign(from_pubkey_to_bytes(eph_pub), sign_privkey))}
        sock.send(prepare_msg(k1, eph_priv, ue_eph, eph_pub, m2, iv1))

        m3, e3 = extract_msg(sock.recv(), eph_priv)
        if e3 != ue_eph_b64:
            raise ProtocolError("ephemeral key changed (m3)")
        uri = m3.get("uri")

        m4 = {"attr": ATTR_FIELDS, "uri": uri, "nc": from_bytes_to_B64(nc)}
        sock.send(prepare_msg(k3, eph_priv, ue_eph, eph_pub, m4, iv3))

        m5, e5 = extract_msg(sock.recv(), eph_priv)
        if e5 != ue_eph_b64:
            raise ProtocolError("ephemeral key changed (m5)")
        vp, vp_sig = m5.get("verifiable_pres"), m5.get("verifiable_pres_signature", "")
        if not isinstance(vp, dict) or not signature_ok(vp_sig, canonical_bytes(vp), holder_pub):
            raise ProtocolError("VP signature not valid")
        if vp.get("m4", {}).get("nc") != from_bytes_to_B64(nc) or vp["m4"].get("uri") != uri:
            raise ProtocolError("Nonce not valid")
        attr = check_credential(vp.get("verifiable_cred", {}), sign_issuer_pubkey)
        if attr["holderKey"] != holder_key_b64:
            raise ProtocolError("VC not bound to the presenting key")
        status_list.check(int(attr["credentialId"]))
        info("VC accepted: subscriber %s, credential %s", attr["subscriberId"], attr["credentialId"])

        now = datetime.datetime.utcnow()
        jwt_payload = {
            "iss": JWT_ISSUER, "aud": JWT_AUDIENCE, "sub": holder_key_b64,
            "jti": from_bytes_to_B64(nc), "iat": now, "exp": now + datetime.timedelta(seconds=JWT_LIFETIME_S),
            "subscriberId": attr["subscriberId"], "credentialId": attr["credentialId"],
            "siteId": uri["siteId"], "sliceId": uri["sliceId"],
            "vp": vp, "vp_sig": vp_sig,
        }
        jwt_payload.update({k: attr[k] for k in QOS_FIELDS})
        jwt_token = emit_jwt_token(jwt_payload, sign_privkey)
        sock.send(prepare_msg(k5, eph_priv, ue_eph, eph_pub, {"jwt_token": jwt_token}, iv5))

        elapsed = time.perf_counter() - start
        info(f"Elapsed time for SSI: {elapsed}. . Communication volume: {sock.get_volume_kb()} KBs")
        contact_authz_server(jwt_token, info)
    except ProtocolError as e:
        info(f"{e}. Protocol aborted")
    except (ConnectionError, OSError, ValueError, KeyError, TypeError) as e:
        info(f"Session failed: {e!r}. Protocol aborted")
    finally:
        sock.close()


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description="Network SSI Verifier")
    parser.add_argument("--verifier_port", type=int, required=True)
    parser.add_argument("--input_folder", type=str, required=True)
    parser.add_argument("--authz_server_ip", type=str, required=True)
    parser.add_argument("--authz_server_port", type=str, required=True)
    parser.add_argument("--workers", type=int, default=int(os.getenv("VERIFIER_WORKERS", "1")),
                        help="number of pre-forked worker processes")
    args = parser.parse_args()

    setup_logging(truncate=True)
    with open(f"{args.input_folder}/verifier_input.json", "r", encoding="utf-8") as file:
        verifier_input = json.load(file)
    ECDH_privkey = from_B64_to_x25519_privkey(verifier_input["ECDH_privkey"])
    sign_privkey = from_B64_to_ed25519_privkey(verifier_input["sign_privkey"])
    sign_issuer_pubkey = from_B64_to_ed25519_pubkey(verifier_input["sign_issuer_pubkey"])
    status_list = StatusList(f"{args.input_folder}/status_list.json", sign_issuer_pubkey)

    logging.info(f"Verifier listening on port {args.verifier_port} with {args.workers} worker process(es)")
    server = PreforkServer(args.verifier_port, args.workers)
    # one RAM monitor for the whole process tree (parent + forked workers)
    multiprocessing.Process(target=monitor_ram, args=(os.getpid(), "verifier"), daemon=True).start()
    server.serve(handle_ue, on_worker_start=lambda k: setup_logging())
