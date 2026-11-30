"""UE side of the SSI exchange (Fig. 4) as a reusable function.

`hooks` lets the security test-suite (src/experiments/e6_security_tests.py)
model an adversarial holder without duplicating the protocol: e.g. present
another UE's credential, tamper with the VP, or replay an old one.
"""
import time

from utils import *


def run_session(wallet, verifier_ip, verifier_port, uri, hooks=None):
    """Returns (jwt_token, elapsed_s, volume_kb). Raises ProtocolError/ConnectionError on rejection."""
    hooks = hooks or {}
    holder_sk = hooks.get("holder_sk") or from_B64_to_ed25519_privkey(wallet["holder_sk"])
    holder_key_b64 = from_pubkey_to_B64(holder_sk.public_key())
    verifier_static_x = from_B64_to_x25519_pubkey(wallet["ECDH_verifier_pubkey"])
    verifier_sign_pub = from_B64_to_ed25519_pubkey(wallet["sign_verifier_pubkey"])
    vc = hooks.get("vc") or wallet["vc"]

    start = time.perf_counter()
    socket = open_user_socket(verifier_ip, verifier_port)
    try:
        params = generate_params(n_x25519_keys=1, n_symm_keys=3, n_nonces=4)
        eph_priv, eph_pub = params["x25519_privkeys"][0], params["x25519_pubkeys"][0]
        eph_b64 = from_pubkey_to_B64(eph_pub)
        k0, k2, k4 = params["symm_keys"]
        th1, iv0, iv2, iv4 = params["nonces"]

        th0 = socket.recv()["th0"]
        m1 = {"th0": th0, "th1": from_bytes_to_B64(th1), "holderKey": holder_key_b64, "DIDDoc": eph_b64,
              "DIDDoc_signature": from_bytes_to_B64(sign(from_pubkey_to_bytes(eph_pub), holder_sk))}
        socket.send(prepare_msg(k0, eph_priv, verifier_static_x, eph_pub, m1, iv0))

        m2, v_eph_b64 = extract_msg(socket.recv(), eph_priv)
        if m2.get("th1") != from_bytes_to_B64(th1):
            raise ProtocolError("Nonce not valid")
        if m2.get("DIDDoc") != v_eph_b64 or not signature_ok(m2.get("DIDDoc_signature", ""),
                                                             from_B64_to_bytes(v_eph_b64), verifier_sign_pub):
            raise ProtocolError("Verifier signature not valid")
        v_eph = from_B64_to_x25519_pubkey(v_eph_b64)

        m3 = {"uri": uri}
        socket.send(prepare_msg(k2, eph_priv, v_eph, eph_pub, m3, iv2))

        m4, e4 = extract_msg(socket.recv(), eph_priv)
        if e4 != v_eph_b64:
            raise ProtocolError("verifier ephemeral key changed (m4)")
        if m4.get("uri") != m3["uri"]:
            raise ProtocolError("URI not valid")

        vp = {"m4": m4, "verifiable_cred": vc}
        if "tamper_vp" in hooks:
            vp = hooks["tamper_vp"](vp)
        m5 = {"verifiable_pres": vp,
              "verifiable_pres_signature": from_bytes_to_B64(sign(canonical_bytes(vp), holder_sk))}
        if "capture" in hooks:
            hooks["capture"]["m5"] = m5
        if "replace_m5" in hooks:
            m5 = hooks["replace_m5"]
        socket.send(prepare_msg(k4, eph_priv, v_eph, eph_pub, m5, iv4))

        m6, e6 = extract_msg(socket.recv(), eph_priv)
        if e6 != v_eph_b64:
            raise ProtocolError("verifier ephemeral key changed (m6)")
        return m6.get("jwt_token"), time.perf_counter() - start, socket.get_volume_kb()
    finally:
        socket.close()
