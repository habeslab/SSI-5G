from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend
from cryptography.exceptions import InvalidSignature
import base64
import datetime
import gzip
import json
import os
import time

import jcs
import jwt
import psutil

import communication

DATE_FMT = "%Y-%m-%d %H:%M:%S"
# Fields of the consortium-signed credential payload (ATTR); see src/tss/vc_message.py
ATTR_FIELDS = ["credentialId", "expirationDate", "holderKey", "isolationLevel", "issuanceDate", "maxPing",
               "minThroughputMbps", "plmnId", "subscriberId", "uptimePercentage"]
QOS_FIELDS = ["plmnId", "maxPing", "minThroughputMbps", "uptimePercentage", "isolationLevel"]
JWT_AUDIENCE = "authz-server"
JWT_ISSUER = "network-ssi-verifier"
JWT_LIFETIME_S = 300
CLOCK_SKEW_S = 300


class ProtocolError(Exception):
    pass


def generate_params(n_x25519_keys=0, n_ed25519_keys=0, n_symm_keys=0, n_nonces=0):
    x25519_privkeys, x25519_pubkeys = [], []
    ed25519_privkeys, ed25519_pubkeys = [], []
    for _ in range(n_x25519_keys):
        x25519_priv = x25519.X25519PrivateKey.generate()
        x25519_privkeys.append(x25519_priv)
        x25519_pubkeys.append(x25519_priv.public_key())
    for _ in range(n_ed25519_keys):
        ed25519_priv = ed25519.Ed25519PrivateKey.generate()
        ed25519_privkeys.append(ed25519_priv)
        ed25519_pubkeys.append(ed25519_priv.public_key())
    symm_keys = [AESGCM.generate_key(bit_length=256) for _ in range(n_symm_keys)]
    nonces = [os.urandom(12) for _ in range(n_nonces)]
    return {
        "x25519_privkeys": x25519_privkeys,
        "x25519_pubkeys": x25519_pubkeys,
        "ed25519_privkeys": ed25519_privkeys,
        "ed25519_pubkeys": ed25519_pubkeys,
        "symm_keys": symm_keys,
        "nonces": nonces
    }


def open_user_socket(verifier_ip, verifier_port):
    return communication.UserSocket(verifier_ip, verifier_port)


# ------------------------------------------------------------------
# Message protection (Fig. 4): each message carries the sender's
# ephemeral X25519 public key in clear, a fresh symmetric key k wrapped
# under HKDF(DH(sender_ephemeral, recipient_key)), and the payload
# encrypted under k with AES-256-GCM and a fresh IV. The recipient key is
# the verifier's static X25519 key for m1 and the peer's ephemeral key
# afterwards. Ephemeral public keys are public values: their binding to a
# party comes from the Ed25519 signatures over them (DIDDoc signatures in
# m1/m2), not from hiding them.
# ------------------------------------------------------------------

def prepare_msg(k, ephemeral_priv, counterpart_x25519_pub, ephemeral_pub, payload, iv):
    return {
        "ephemeral_pub": from_pubkey_to_B64(ephemeral_pub),
        "k_wrapped": wrap_key(k, ephemeral_priv.exchange(counterpart_x25519_pub)),
        "m_encrypted": encrypt(canonical_bytes(payload), iv, k),
        "iv": from_bytes_to_B64(iv)
    }


def extract_msg(msg, own_x25519_priv):
    """Returns (payload, sender_ephemeral_pub_b64)."""
    try:
        sender_pub_b64 = msg["ephemeral_pub"]
        sender_pub = from_B64_to_x25519_pubkey(sender_pub_b64)
        kw = msg["k_wrapped"]
        k = unwrap_key(from_B64_to_bytes(kw["nonce"]), from_B64_to_bytes(kw["ciphertext"]),
                       from_B64_to_bytes(kw["tag"]), own_x25519_priv.exchange(sender_pub))
        me = msg["m_encrypted"]
        plain = decrypt(from_B64_to_bytes(me["ciphertext"]), k, from_B64_to_bytes(msg["iv"]),
                        from_B64_to_bytes(me["tag"]))
        return from_bytes_to_json(plain), sender_pub_b64
    except ProtocolError:
        raise
    except Exception as e:
        raise ProtocolError(f"cannot decrypt message: {e!r}")


def _hkdf(k_wrap):
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"key-wrapping",
                backend=default_backend()).derive(k_wrap)


def wrap_key(k, k_wrap):
    nonce = os.urandom(12)
    encryptor = Cipher(algorithms.AES(_hkdf(k_wrap)), modes.GCM(nonce), backend=default_backend()).encryptor()
    ciphertext = encryptor.update(k) + encryptor.finalize()
    return {"nonce": from_bytes_to_B64(nonce), "ciphertext": from_bytes_to_B64(ciphertext),
            "tag": from_bytes_to_B64(encryptor.tag)}


def unwrap_key(nonce, ciphertext, tag, k_wrap: bytes):
    decryptor = Cipher(algorithms.AES(_hkdf(k_wrap)), modes.GCM(nonce, tag), backend=default_backend()).decryptor()
    return decryptor.update(ciphertext) + decryptor.finalize()


def sign(msg, privkey):
    return privkey.sign(msg)


def verify_signature(sig, msg, pubkey):
    """Raises cryptography.exceptions.InvalidSignature on failure."""
    return pubkey.verify(sig, msg)


def signature_ok(sig_b64, msg: bytes, pubkey) -> bool:
    try:
        pubkey.verify(from_B64_to_bytes(sig_b64), msg)
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False


def encrypt(plaintext, iv, key):
    encryptor = Cipher(algorithms.AES(key), modes.GCM(iv), backend=default_backend()).encryptor()
    ciphertext = encryptor.update(plaintext) + encryptor.finalize()
    return {"ciphertext": from_bytes_to_B64(ciphertext), "tag": from_bytes_to_B64(encryptor.tag)}


def decrypt(ciphertext, key, iv, tag):
    decryptor = Cipher(algorithms.AES(key), modes.GCM(iv, tag), backend=default_backend()).decryptor()
    return decryptor.update(ciphertext) + decryptor.finalize()


# ------------------------------------------------------------------ encodings

def canonical_bytes(obj) -> bytes:
    """RFC 8785 canonical JSON: what every signature in this module covers."""
    return jcs.canonicalize(obj)


def from_bytes_to_B64(data: bytes) -> str:
    if not isinstance(data, bytes):
        raise TypeError("Data must be of type bytes")
    return base64.b64encode(data).decode("utf-8")


def from_B64_to_bytes(data: str) -> bytes:
    if not isinstance(data, str):
        raise TypeError("Data must be of type str")
    return base64.b64decode(data)


def from_privkey_to_bytes(key):
    return key.private_bytes(encoding=serialization.Encoding.Raw, format=serialization.PrivateFormat.Raw,
                             encryption_algorithm=serialization.NoEncryption())


def from_pubkey_to_bytes(key):
    return key.public_bytes(encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw)


def from_B64_to_x25519_privkey(data):
    return x25519.X25519PrivateKey.from_private_bytes(from_B64_to_bytes(data))


def from_B64_to_ed25519_privkey(data):
    return ed25519.Ed25519PrivateKey.from_private_bytes(from_B64_to_bytes(data))


def from_B64_to_x25519_pubkey(data):
    return x25519.X25519PublicKey.from_public_bytes(from_B64_to_bytes(data))


def from_B64_to_ed25519_pubkey(data):
    return ed25519.Ed25519PublicKey.from_public_bytes(from_B64_to_bytes(data))


def from_pubkey_to_B64(key):
    return from_bytes_to_B64(from_pubkey_to_bytes(key))


def from_json_to_bytes(data):
    return json.dumps(data).encode("utf-8")


def from_bytes_to_json(data):
    return json.loads(data.decode("utf-8"))


def get_hash(data: bytes):
    digest = hashes.Hash(hashes.SHA256())
    digest.update(data)
    return digest.finalize()


def parse_date(s):
    return datetime.datetime.strptime(s, DATE_FMT)


# ------------------------------------------------------------------ credentials

def check_credential(vc, issuer_pub, now=None):
    """Checks a VC's consortium signature, schema and validity window.
    Returns ATTR or raises ProtocolError."""
    now = now or datetime.datetime.utcnow()
    attr = vc.get("attr")
    if not isinstance(attr, dict) or sorted(attr) != sorted(ATTR_FIELDS):
        raise ProtocolError("VC attributes not valid")
    if not all(isinstance(v, str) for v in attr.values()):
        raise ProtocolError("VC attribute values must be strings")
    if not signature_ok(vc.get("issuer_sig") or "", canonical_bytes(attr), issuer_pub):
        raise ProtocolError("VC signature not valid")
    if parse_date(attr["expirationDate"]) < now:
        raise ProtocolError("VC expired")
    if parse_date(attr["issuanceDate"]) > now + datetime.timedelta(seconds=CLOCK_SKEW_S):
        raise ProtocolError("VC not yet valid")
    return attr


class StatusList:
    """Consortium-signed revocation list, reloaded whenever the file changes.
    Fail-closed: a missing, invalid or expired list rejects every credential."""

    def __init__(self, path, issuer_pub):
        self.path, self.issuer_pub = path, issuer_pub
        self._mtime, self._revoked, self._size, self._until, self._error = None, set(), 0, None, None

    def _reload(self):
        try:
            mtime = os.path.getmtime(self.path)
        except OSError:
            self._error = "status list missing"
            return
        if mtime == self._mtime:
            return
        self._mtime = mtime
        try:
            with open(self.path) as f:
                doc = json.load(f)
            lst = doc["list"]
            if lst.get("type") != "StatusList" or not signature_ok(doc["signature"], canonical_bytes(lst),
                                                                    self.issuer_pub):
                raise ProtocolError("status list signature not valid")
            size = int(lst["size"])
            raw = gzip.decompress(from_B64_to_bytes(lst["encodedList"]))
            self._revoked = {i for i in range(size) if raw[i // 8] & (0x80 >> (i % 8))}
            self._size, self._until, self._error = size, parse_date(lst["validUntil"]), None
        except Exception as e:
            self._error = f"status list not valid: {e}"

    def check(self, index: int):
        self._reload()
        if self._error:
            raise ProtocolError(self._error)
        if datetime.datetime.utcnow() > self._until:
            raise ProtocolError("status list expired")
        if not 0 <= index < self._size:
            raise ProtocolError("credential index outside status list")
        if index in self._revoked:
            raise ProtocolError("VC revoked")


# ------------------------------------------------------------------ JWT

def emit_jwt_token(payload, key):
    return jwt.encode(payload, key, algorithm="EdDSA")


def decode_jwt_token(token, key):
    try:
        return jwt.decode(token, key, algorithms=["EdDSA"], audience=JWT_AUDIENCE, issuer=JWT_ISSUER,
                          options={"require": ["exp", "iat", "jti", "aud", "iss", "sub"]})
    except jwt.ExpiredSignatureError:
        print("Token expired")
        return None
    except jwt.InvalidTokenError as e:
        print(f"Token not valid: {e}")
        return None


def create_network_slice(plmn_id, max_ping, min_throughput_mbps, uptime_percentage, isolation_level):
    return {
        "plmnId": plmn_id,
        "maxPing": max_ping,
        "minThroughputMbps": min_throughput_mbps,
        "uptimePercentage": uptime_percentage,
        "isolationLevel": isolation_level
    }


def process_tree_rss_mb(p):
    procs = [p] + p.children(recursive=True)
    total = 0
    for q in procs:
        try:
            total += q.memory_info().rss
        except psutil.NoSuchProcess:
            pass
    return total / 1024 ** 2


def monitor_ram(pid, role: str, interval=1.0):
    """Samples the RSS of `pid` and all its descendants (verifier workers
    are forked processes) once per `interval` seconds."""
    p = psutil.Process(pid)
    with open(f"./logs/ram_log_{role}.csv", "w") as f:
        f.write("time_sec,ram_MB\n")
        start = time.time()
        while p.is_running():
            try:
                f.write(f"{time.time() - start:.1f},{process_tree_rss_mb(p):.3f}\n")
                f.flush()
                time.sleep(interval)
            except psutil.NoSuchProcess:
                break
