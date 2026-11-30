"""Credential payloads exchanged with the issuer consortium.

ATTR (the payload the consortium threshold-signs) binds the subscription
attributes to the holder's key and to the subscriber identity:

    credentialId       index of this credential in the status list
    holderKey          base64 raw Ed25519 public key of the UE wallet
    subscriberId       SUPI of the subscriber (e.g. imsi-001010000000001)
    plmnId, maxPing, minThroughputMbps, uptimePercentage, isolationLevel
    issuanceDate, expirationDate  (UTC, "%Y-%m-%d %H:%M:%S")

All values are strings and the signed bytes are the RFC 8785 (JCS)
canonical form of ATTR, computed identically by every issuer (Rust side,
frost-node/src/lib.rs) and by every verifier (Python side, here).

The enrollment request carries a proof of possession: the UE signs
(holderKey, nonce, subscriberId, timestamp) with the key it asks to be
bound into the credential. Each issuer checks it independently.
"""
import base64
import datetime
import gzip
import os
import time

import jcs
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

DATE_FMT = "%Y-%m-%d %H:%M:%S"
SUBSCRIPTION_FIELDS = ["plmnId", "maxPing", "minThroughputMbps", "uptimePercentage", "isolationLevel"]


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode("utf-8")


def canonical(obj) -> bytes:
    return jcs.canonicalize(obj)


def raw_public(key) -> bytes:
    return key.public_bytes(encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw)


def raw_private(key) -> bytes:
    return key.private_bytes(encoding=serialization.Encoding.Raw,
                             format=serialization.PrivateFormat.Raw,
                             encryption_algorithm=serialization.NoEncryption())


def subscriber_id(i: int) -> str:
    """SUPI of synthetic subscriber i (i=0 is UERANSIM's default 001010000000001)."""
    return f"imsi-00101{i + 1:010d}"


def subscription_from_env() -> dict:
    return {
        "plmnId": os.getenv("SUB_PLMN_ID"),
        "maxPing": os.getenv("SUB_MAX_PING"),
        "minThroughputMbps": os.getenv("SUB_MIN_THROUGHPUT_MBPS"),
        "uptimePercentage": os.getenv("SUB_UPTIME_PERCENTAGE"),
        "isolationLevel": os.getenv("SUB_ISOLATION_LEVEL"),
    }


def build_subscribers(n_ues: int) -> dict:
    """Subscriber records held by every issuer (same view in this prototype)."""
    sub = subscription_from_env()
    return {subscriber_id(i): dict(sub, statusIndex=str(i), active=True) for i in range(n_ues)}


def new_holder_key():
    return ed25519.Ed25519PrivateKey.generate()


def build_enrollment_request(holder_sk, sub_id: str) -> dict:
    body = {
        "holderKey": b64(raw_public(holder_sk.public_key())),
        "nonce": b64(os.urandom(16)),
        "subscriberId": sub_id,
        "timestamp": str(int(time.time())),
    }
    return dict(body, popSig=b64(holder_sk.sign(canonical(body))))


def build_attr(sub_id: str, record: dict, holder_key_b64: str, validity_days: int = 180) -> dict:
    now = datetime.datetime.utcnow().replace(microsecond=0)
    attr = {k: str(record[k]) for k in SUBSCRIPTION_FIELDS}
    attr.update({
        "credentialId": str(record["statusIndex"]),
        "holderKey": holder_key_b64,
        "subscriberId": sub_id,
        "issuanceDate": now.strftime(DATE_FMT),
        "expirationDate": (now + datetime.timedelta(days=validity_days)).strftime(DATE_FMT),
    })
    return attr


def encode_bits(revoked, size: int) -> str:
    bits = bytearray((size + 7) // 8)
    for i in revoked:
        if 0 <= i < size:
            bits[i // 8] |= 0x80 >> (i % 8)
    return b64(gzip.compress(bytes(bits), mtime=0))


def decode_bits(encoded: str, size: int) -> set:
    raw = gzip.decompress(base64.b64decode(encoded))
    return {i for i in range(size) if raw[i // 8] & (0x80 >> (i % 8))}


def build_status_list(revoked, size: int, validity_s: int = 3600, list_id: str = "sl-1") -> dict:
    now = datetime.datetime.utcnow().replace(microsecond=0)
    return {
        "type": "StatusList",
        "listId": list_id,
        "size": str(size),
        "encodedList": encode_bits(revoked, size),
        "issued": now.strftime(DATE_FMT),
        "validUntil": (now + datetime.timedelta(seconds=validity_s)).strftime(DATE_FMT),
    }


def build_message_b64(validity_days=180):
    """Legacy payload (pre-revision schema), kept only for the n-of-n
    multisignature comparison scripts (multisig_mininet.py,
    plot_multisig_comparison.py), which compare against the old Go node."""
    expiration_date = datetime.datetime.utcnow() + datetime.timedelta(days=validity_days)
    message_dict = dict(subscription_from_env(), expirationDate=expiration_date.strftime(DATE_FMT))
    return base64.b64encode(jcs.canonicalize(message_dict)).decode("utf-8")
