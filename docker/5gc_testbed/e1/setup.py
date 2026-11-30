#!/usr/bin/env python3
"""E1 - prepares a docker_open5gs clone for the slice-admission enforcement
experiment. Only configuration files are changed; no Open5GS/UERANSIM code.

Network slices
  bootstrap  S-NSSAI SST=1/SD=000001, DNN "bootstrap": subscribed for every
             UE; its user plane (UPF tun ogstun2) can reach only the Network
             SSI Verifier (TCP 7000): no access to the protected slice.
  target     S-NSSAI SST=1/SD=000002, DNN "internet": the protected slice
             (siteId/sliceId 1/2 in the AS). Not subscribed initially, so the
             AMF rejects it at registration; it becomes subscribed only when
             the AS grants access and its enforcement hook updates the
             subscriber record in the UDR (MongoDB).

Usage: setup.py <docker_open5gs clone> [--subnet_prefix 10.53.0]
"""
import argparse
import os
import re
import shutil

HERE = os.path.dirname(os.path.abspath(__file__))
TESTBED = os.path.dirname(HERE)

p = argparse.ArgumentParser()
p.add_argument("clone")
p.add_argument("--subnet_prefix", default="10.53.0", help="first three octets of the core network /24")
a = p.parse_args()
C = os.path.abspath(a.clone)


def edit(rel, fn):
    path = os.path.join(C, rel)
    orig = path + ".orig"
    if not os.path.exists(orig):
        shutil.copy(path, orig)
    with open(orig) as f:
        s = f.read()
    s2 = fn(s)
    with open(path, "w") as f:
        f.write(s2)
    print(f"  patched {rel}")


def must_sub(pattern, repl, s, count=1, flags=re.M):
    s2, n = re.subn(pattern, repl, s, count=count, flags=flags)
    if n == 0:
        raise SystemExit(f"pattern not found: {pattern!r}")
    return s2


# --- .env: same as the overhead testbed, on a non-conflicting /24 ---------
with open(os.path.join(TESTBED, "open5gs.env")) as f:
    env = f.read().replace("172.30.0.", a.subnet_prefix + ".")
env += (f"\n# E1 (SSI-5G)\nE1_VERIFIER_IP={a.subnet_prefix}.40\nE1_AUTHZ_IP={a.subnet_prefix}.41\n"
        f"E1_VERIFIER_PORT=7000\n")
with open(os.path.join(C, ".env"), "w") as f:
    f.write(env)
shutil.copy(os.path.join(TESTBED, "sa-deploy-trimmed.yaml"), C)
print("  wrote .env and sa-deploy-trimmed.yaml")

SLICES_AMF = ("        s_nssai:\n          - sst: 1\n            sd: 000001\n"
              "          - sst: 1\n            sd: 000002\n")
edit("amf/amf.yaml", lambda s: must_sub(r"^        s_nssai:\n          - sst: 1\n", SLICES_AMF, s))
edit("nssf/nssf.yaml", lambda s: must_sub(
    r"^        nsi:\n          - uri: (\S+)\n            s_nssai:\n              sst: 1\n",
    r"        nsi:\n          - uri: \1\n            s_nssai:\n              sst: 1\n              sd: 000001\n"
    r"          - uri: \1\n            s_nssai:\n              sst: 1\n              sd: 000002\n", s))
edit("smf/smf.yaml", lambda s: s.replace("dnn: ims", "dnn: bootstrap"))
edit("upf/upf.yaml", lambda s: s.replace("dnn: ims", "dnn: bootstrap"))


def upf_init(s):
    # NAT the bootstrap subnet too (the verifier sits on the core network)...
    s = must_sub(r"(--ipv4_range \$UE_IPV4_IMS .*?) --nat_rule 'no'", r"\1", s)
    # ...and allow it to reach only the Network SSI Verifier.
    rules = ('# E1 bootstrap isolation: the bootstrap slice reaches only the SSI verifier\n'
             'iptables -I FORWARD 1 -i $UPF_IMS_APN_IF_NAME -j DROP\n'
             'iptables -I FORWARD 1 -i $UPF_IMS_APN_IF_NAME -p tcp -d $E1_VERIFIER_IP --dport $E1_VERIFIER_PORT -j ACCEPT\n'
             'iptables -I FORWARD 1 -o $UPF_IMS_APN_IF_NAME -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT\n'
             'iptables -I INPUT 1 -i $UPF_IMS_APN_IF_NAME -j DROP\n\n')
    return must_sub(r"^cd install/bin\n", rules + "cd install/bin\n", s)


edit("upf/upf_init.sh", upf_init)


def ue(s):
    s = s.replace("opType: 'OP'", "opType: 'OPC'")
    s = must_sub(r"^sessions:\n(?:[ ].*\n)+",
                 "sessions:\n  - type: 'IPv4'\n    apn: 'bootstrap'\n    slice:\n      sst: 1\n      sd: 0x000001\n"
                 "  - type: 'IPv4'\n    apn: 'internet'\n    slice:\n      sst: 1\n      sd: 0x000002\n", s)
    s = must_sub(r"^configured-nssai:\n(?:[ ].*\n)+",
                 "configured-nssai:\n  - sst: 1\n    sd: 0x000001\n  - sst: 1\n    sd: 0x000002\n", s)
    s = must_sub(r"^default-nssai:\n(?:[ ].*\n)+", "default-nssai:\n  - sst: 1\n    sd: 0x000001\n", s)
    return s


edit("ueransim/ueransim-ue.yaml", ue)
edit("ueransim/ueransim-gnb.yaml", lambda s: must_sub(r"^slices:\n(?:[ ].*\n)+",
                                                     "slices:\n  - sst: 1\n    sd: 0x000001\n  - sst: 1\n    sd: 0x000002\n", s))
print("E1 configuration applied to", C)
