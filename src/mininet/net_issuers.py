"""
Mininet experiment driver for the issuer consortium (E3 layer b, E4, E5).

Each issuer runs frost-node on its own Mininet host, attached to a single
switch through a TCLink with one-way delay L (the RTT between two issuers
is therefore ~4L: netem applies L on both interfaces of each host-switch
link). A near-zero-latency `ctrl` host runs the orchestrator.

For each latency L, number of issuers N, threshold t and number of
crashed issuers f:
  1. start N nodes; run the DKG (node-internal DKG time, per-phase bytes);
  2. kill f issuers (the highest-numbered ones; the coordinator is node 1);
  3. run ISSUER_REPS steady-state issuances, each a full FROST signing
     with issuer-side validation, through coordinator node 1, which tries
     all N issuers and keeps the first t that commit.
Configuration (.env):
  ISSUER_N_LIST        e.g. 5,10,15,20,25,30
  ISSUER_T_LIST        thresholds: integers or n | maj | 2/3   (default n)
  ISSUER_FAIL_LIST     crashed issuers: integers or "max" (= N-t) or "max+1"   (default 0)
  ISSUER_LATENCIES_MS  e.g. 0,5,20,50,100
  ISSUER_REPS          issuances per configuration (default 10)
"""
import json
import os
import sys
import time

from dotenv import load_dotenv
from mininet.link import TCLink
from mininet.net import Mininet
from mininet.node import OVSSwitch

load_dotenv()
HERE = os.path.dirname(os.path.abspath(__file__))
TSS = os.path.abspath(os.path.join(HERE, "..", "tss"))
sys.path.insert(0, TSS)
import consortium as C  # noqa: E402
from vc_message import build_subscribers  # noqa: E402

ORCH = os.path.join(TSS, "issuer_mininet.py")
HOST_PREFIX = "10.0.2."
CTRL_IP = f"{HOST_PREFIX}200"
BASE = int(os.getenv("ISSUER_BASE_PORT", "8000"))
PY = os.getenv("SSI_INTERPRETER_PATH", sys.executable)
N_LIST = [int(x) for x in os.getenv("ISSUER_N_LIST", "5,10,20").split(",")]
T_LIST = [x.strip() for x in os.getenv("ISSUER_T_LIST", "n").split(",")]
FAIL_LIST = [x.strip() for x in os.getenv("ISSUER_FAIL_LIST", "0").split(",")]
LATENCIES_MS = [float(x) for x in os.getenv("ISSUER_LATENCIES_MS", "0,5,20,50,100").split(",")]
REPS = int(os.getenv("ISSUER_REPS", "10"))
OUT = os.path.abspath(os.getenv("ISSUER_LATENCY_RESULTS_CSV", os.path.join(TSS, "logs", "issuer_latency_results.csv")))
NODES_OUT = OUT.replace(".csv", "_nodes.csv")
LINK_BW_MBPS = 100


def resolve_t(spec, n):
    return {"n": n, "maj": n // 2 + 1, "2/3": -(-2 * n // 3)}.get(spec) or int(spec)


def resolve_f(spec, n, t):
    if spec == "max":
        return n - t
    if spec == "max+1":
        return n - t + 1
    return int(spec)


def create_net(max_n, latency_ms):
    net = Mininet(switch=OVSSwitch, link=TCLink)
    sw = net.addSwitch("s0", failMode="standalone")
    hosts = {}
    for i in range(1, max_n + 1):
        h = net.addHost(f"n{i}", ip=f"{HOST_PREFIX}{i}/24")
        net.addLink(h, sw, bw=LINK_BW_MBPS, delay=f"{latency_ms}ms")
        hosts[i] = h
    ctrl = net.addHost("ctrl", ip=f"{CTRL_IP}/24")
    net.addLink(ctrl, sw, bw=1000, delay="0ms")
    return net, hosts, ctrl


def start_nodes(hosts, n, t, binary, sub_path, rev_path, log_dir):
    peers = ",".join(f"{i}={HOST_PREFIX}{i}" for i in range(1, n + 1))
    for i in range(1, n + 1):
        cmd = " ".join(C.node_cmd(binary, i, n, t, BASE, peers=f'"{peers}"', subscribers=sub_path,
                                  revocations=rev_path))
        hosts[i].cmd(f"{cmd} > {log_dir}/frost_node_{i}.log 2>&1 &")


def kill_nodes(hosts, ids, binary):
    for i in ids:
        hosts[i].cmd(f'pkill -f "{binary} --id {i} "')


def orchestrate(ctrl, phase, n, t, latency, failed, sub_path):
    return ctrl.cmd(f"cd {TSS} && {PY} {ORCH} --phase {phase} --n_signers {n} --min_signers {t} "
                    f"--latency_ms {latency} --failed {failed} --reps {REPS} --subscribers {sub_path} "
                    f"--host_prefix {HOST_PREFIX} --out {OUT} --nodes_out {NODES_OUT}")


def run():
    log_dir = os.path.join(HERE, "logs")
    os.makedirs(log_dir, exist_ok=True)
    binary = C.build_binary()
    sub_path, rev_path = C.write_policy_files(os.path.join(log_dir, "issuer_policy"), build_subscribers(1), [])
    max_n = max(N_LIST)
    for latency in LATENCIES_MS:
        net, hosts, ctrl = create_net(max_n, latency)
        try:
            net.start()
            for n in N_LIST:
                for t_spec in T_LIST:
                    t = resolve_t(t_spec, n)
                    if not 2 <= t <= n:
                        continue
                    for f_spec in FAIL_LIST:
                        f = resolve_f(f_spec, n, t)
                        if f < 0 or f >= n:
                            continue
                        print(f"--- L={latency}ms N={n} t={t} failed={f} ---")
                        start_nodes(hosts, n, t, binary, sub_path, rev_path, log_dir)
                        print(orchestrate(ctrl, "dkg", n, t, latency, f, sub_path))
                        kill_nodes(hosts, range(n - f + 1, n + 1), binary)
                        print(orchestrate(ctrl, "sign", n, t, latency, f, sub_path))
                        kill_nodes(hosts, range(1, n + 1), binary)
                        time.sleep(0.5)
        finally:
            net.stop()
    print(f"Results: {OUT} and {NODES_OUT}")


if __name__ == "__main__":
    run()
