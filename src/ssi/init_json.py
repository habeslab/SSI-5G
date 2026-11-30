from utils import *
import json
import os


def create_network_resources():
    slice1 = create_network_slice(
        plmn_id="22250",
        max_ping=100,
        min_throughput_mbps=30,
        uptime_percentage=80,
        isolation_level=2
    )

    slice2 = create_network_slice(
        plmn_id="22210",
        max_ping=200,
        min_throughput_mbps=50,
        uptime_percentage=90,
        isolation_level=1
    )

    slice3 = create_network_slice(
        plmn_id="22208",
        max_ping=20,
        min_throughput_mbps=400,
        uptime_percentage=95,
        isolation_level=1
    )

    slice4 = create_network_slice(
        plmn_id="22248",
        max_ping=50,
        min_throughput_mbps=50,
        uptime_percentage=50,
        isolation_level=3
    )

    slice5 = create_network_slice(
        plmn_id="22250",
        max_ping=10,
        min_throughput_mbps=1000,
        uptime_percentage=98,
        isolation_level=3
    )

    slice6 = create_network_slice(
        plmn_id="22208",
        max_ping=70,
        min_throughput_mbps=30,
        uptime_percentage=60,
        isolation_level=3
    )

    slice7 = create_network_slice(
        plmn_id="22250",
        max_ping=120,
        min_throughput_mbps=50,
        uptime_percentage=50,
        isolation_level=2
    )

    slice8 = create_network_slice(
        plmn_id="22210",
        max_ping=30,
        min_throughput_mbps=500,
        uptime_percentage=80,
        isolation_level=2
    )

    slice9 = create_network_slice(
        plmn_id="22248",
        max_ping=100,
        min_throughput_mbps=100,
        uptime_percentage=70,
        isolation_level=3
    )

    return {
        1: {
            1: slice1,
            2: slice2,
            3: slice3,
            4: slice4
        },
        2: {
            1: slice5,
            2: slice6
        },
        3: {
            1: slice7,
            2: slice8,
            3: slice9
        }
    }


def main():
    """Builds the SSI/authz inputs from the consortium output (../tss/issued):
    inputs/verifier_input.json, inputs/authz_server_input.json,
    inputs/status_list.json (consortium-signed), inputs/ues/ue_<i>.json
    (one wallet per enrolled UE) and inputs/user_input.json (= UE 0)."""
    import argparse
    import glob
    import re
    parser = argparse.ArgumentParser()
    parser.add_argument("--issued_dir", default="../tss/issued")
    parser.add_argument("--out_dir", default="./inputs")
    parser.add_argument("--resources", default=None,
                        help="JSON file with the AS slice table {siteId: {sliceId: {plmnId, maxPing, ...}}} "
                             "(default: the built-in example table)")
    a = parser.parse_args()

    with open(os.path.join(a.issued_dir, "issuer_output.json"), "r", encoding="utf-8") as f:
        issuer_output = json.load(f)

    keys = generate_params(n_x25519_keys=1, n_ed25519_keys=1)
    verifier_x_priv, verifier_x_pub = keys["x25519_privkeys"][0], keys["x25519_pubkeys"][0]
    verifier_sign_priv, verifier_sign_pub = keys["ed25519_privkeys"][0], keys["ed25519_pubkeys"][0]

    verifier_input = {
        "ECDH_privkey": from_bytes_to_B64(from_privkey_to_bytes(verifier_x_priv)),
        "sign_privkey": from_bytes_to_B64(from_privkey_to_bytes(verifier_sign_priv)),
        "sign_pubkey": from_pubkey_to_B64(verifier_sign_pub),
        "sign_issuer_pubkey": issuer_output["group_key"],
    }
    authz_server_input = {
        "sign_verifier_pubkey": from_pubkey_to_B64(verifier_sign_pub),
        "sign_issuer_pubkey": issuer_output["group_key"],
        "network_resources": (json.load(open(a.resources)) if a.resources else create_network_resources()),
    }
    os.makedirs(os.path.join(a.out_dir, "ues"), exist_ok=True)
    for old in glob.glob(os.path.join(a.out_dir, "ues", "ue_*.json")):
        os.remove(old)
    for path, obj in [("verifier_input.json", verifier_input), ("authz_server_input.json", authz_server_input),
                      ("status_list.json", issuer_output["status_list"])]:
        with open(os.path.join(a.out_dir, path), "w", encoding="utf-8") as f:
            json.dump(obj, f, ensure_ascii=False, indent=4)

    wallets = sorted(glob.glob(os.path.join(a.issued_dir, "ues", "ue_*.json")),
                     key=lambda p: int(re.findall(r"ue_(\d+)", p)[0]))
    for path in wallets:
        with open(path, "r", encoding="utf-8") as f:
            wallet = json.load(f)
        wallet["ECDH_verifier_pubkey"] = from_pubkey_to_B64(verifier_x_pub)
        wallet["sign_verifier_pubkey"] = from_pubkey_to_B64(verifier_sign_pub)
        name = os.path.basename(path)
        with open(os.path.join(a.out_dir, "ues", name), "w", encoding="utf-8") as f:
            json.dump(wallet, f, ensure_ascii=False, indent=4)
        if name == "ue_0.json":
            with open(os.path.join(a.out_dir, "user_input.json"), "w", encoding="utf-8") as f:
                json.dump(wallet, f, ensure_ascii=False, indent=4)
    print(f"Inputs for {len(wallets)} UE(s), verifier and AS written to {a.out_dir}")


if __name__ == '__main__':
    main()
