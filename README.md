# SSI-5G
This is the repository of the manuscript named _Decentralizing Slice-Specific Authentication and Authorization in Cloud RAN via Threshold-Issued Credentials_.


## Structure
The repo implements an emulated Cloud RAN in which User Equipment (UE) obtains slice-level authorization through
**Self-Sovereign Identity (SSI)** after primary 5G-AKA authentication. Verifiable Credentials (VCs) are not issued by a
single authority: a consortium of N issuers jointly signs them with the **FROST** threshold signature scheme
(RFC 9591, FROST(Ed25519, SHA-512), [ZF FROST](https://github.com/ZcashFoundation/frost) implementation), so that
at least t issuers must agree before a credential exists, while verifiers check a single standard Ed25519 signature.

### Credential (ATTR)
The payload threshold-signed by the consortium is the RFC 8785 (JCS) canonical form of:

| Field | Meaning |
|---|---|
| `credentialId` | index of the credential in the consortium-signed status list (revocation) |
| `holderKey` | Ed25519 public key of the UE wallet: binds the credential to its holder |
| `subscriberId` | SUPI of the subscriber (e.g. `imsi-001010000000001`) |
| `plmnId` | PLMN of the subscriber's MNO |
| `maxPing`, `minThroughputMbps`, `uptimePercentage`, `isolationLevel` | QoS of the subscription |
| `issuanceDate`, `expirationDate` | validity window (UTC) |

### Modules
- `src/tss/frost-node/`: the issuer node (Rust). DKG with proofs of knowledge, encrypted round-2 shares; two-round
  FROST signing driven by any node acting as coordinator; **issuer-side validation** of every request (proof of
  possession of the holder key, attributes equal to the issuer's own subscriber records, credential not revoked,
  validity within policy) before releasing commitments and shares; node-internal timing and per-phase byte
  counters. `--mode single` is the single-issuer Ed25519 baseline behind the same service. `bench` measures the
  crypto-only cost (no network).
- `src/tss/`: orchestration (`consortium.py`, shared by all testbeds), credential encoding (`vc_message.py`),
  drivers for single host (`issuer.py`), Mininet (`issuer_mininet.py`) and Docker (`issuer_docker.py`).
- `src/ssi/`: UE (`user.py`, protocol in `ue_client.py`), Network SSI Verifier (`verifier.py`), Authorization
  Server (`authz_server.py`), inputs generation (`init_json.py`).
- `src/mininet/`: emulated C-RAN and experiment drivers.
- `src/experiments/`: experiment and test harnesses (e.g. `e6_security_tests.py`).
- `formalver/`: ProVerif model of the UE-Verifier exchange.

### Acceptance and decision rules
The **verifier** accepts a presentation only if: the UE's ephemeral key is signed by the announced holder key and
reused in every message; the VC carries a valid consortium signature, the expected schema and a valid time window;
`ATTR.holderKey` equals the key that signed the presentation; the presentation carries this session's nonce and the
requested slice; and the credential is not revoked in the current consortium-signed status list (fail-closed if the
list is missing, invalid or expired). It then issues a short-lived JWT bound to the holder key (`sub`), the session
(`jti`) and the AS (`aud`), embedding the presentation.

The **AS** re-verifies the embedded presentation independently (it does not trust the verifier for credential
validity), rejects replayed `jti`s, applies the slice policy and, if an enforcement point is configured
(`--enforce_cmd`), returns HTTP 200 only after enforcement succeeded (fail-closed).

## Setup

A Docker image with all prerequisites is available (see [Running in Docker](#running-in-docker), *recommended*).
To run on the host (native Linux), install `cargo` (Rust >= 1.85), `python 3.8` (Mininet compatibility) and, only
for the n-of-n multisignature comparison, `go`.

### Instructions for running the project

1. Set the values in `.env` (example values provided).
2. Create and activate a virtual environment, then install the dependencies:
```
python3.8 -m venv venv && source venv/bin/activate && pip install -r requirements.txt
```
3. Build the issuer node (also done automatically on first use):
```
cd src/tss/frost-node && cargo build --release
```
4. Issue the credentials (from `src/tss`): N issuers, threshold t (default t = N), M UEs, optional revoked indices:
```
python3 issuer.py --n_signers 5 --min_signers 3 --n_ues 10 --revoked 9
```
   Output in `src/tss/issued/` (group key, signed status list, one wallet per UE) and timings in
   `src/tss/logs/issuance_results.csv` / `issuance_nodes.csv`.
5. Build the SSI/AS inputs (from `src/ssi`): `python3 init_json.py`
6. *(Optional)* replace the test TLS certificates in `src/ssi/inputs/certs` (test material only; the server
   certificate covers `authz`, `ssi-authz`, `authz-server`, `localhost`, `127.0.0.1` and `10.0.1.2`).
7. Start the SDN controller (`src/mininet/start-ryu.sh`) and, in another terminal, the C-RAN:
```
sudo venv/bin/python3.8 ./src/mininet/net.py
```

### Measurement layers
Issuance is reported at three layers with explicit boundaries, so that the cost of threshold cryptography is
not confused with orchestration: **(a)** crypto only, in-process (`frost-node/target/release/bench`);
**(b)** protocol, timed inside the coordinator node (commit round, share round, aggregation) and inside each node
for the DKG; **(c)** end-to-end service, the round trip of one `POST /issue` as seen by the client. DKG (one-off
setup) and signing (per credential) are always reported separately; status polling never falls inside a measured
region. The UE handshake time runs from opening the connection to the verifier to decrypting m6.

### Experiment: issuance cost, inter-issuer latency and issuer failures
`src/mininet/net_issuers.py` runs each issuer on its own Mininet host behind a TCLink with one-way delay L (RTT
between issuers ~4L). For every (L, N, t, f) it runs the DKG, crashes f issuers, then performs `ISSUER_REPS`
issuances through coordinator node 1, which keeps the first t issuers that commit and retries without signers
that fail. Configure `ISSUER_N_LIST`, `ISSUER_T_LIST` (`n`, `maj`, `2/3` or integers), `ISSUER_FAIL_LIST` (integers,
`max` = N - t, `max+1`), `ISSUER_LATENCIES_MS`, `ISSUER_REPS`.
```
sudo venv/bin/python3.8 ./src/mininet/net_issuers.py
```
Crypto-only cost and message sizes: `src/tss/frost-node/target/release/bench --n 5,10,20,40 --t n,maj --reps 10`.

### Experiment: single-issuer baseline
Same service, same validation, same client path, one Ed25519 key:
```
python3 issuer.py --mode single --n_signers 1 --reps 30
```

### Experiment: concurrent UEs
`src/mininet/net_scalability.py` launches M concurrent UEs, each presenting **its own** credential
(run `issuer.py --n_ues` with at least max(M) first), against one verifier with W pre-forked worker processes
(`VERIFIER_WORKERS_LIST`). Throughput is successful authentications divided by the makespan (first launch to last
success); UEs that do not finish within `SCALABILITY_WAIT_TIMEOUT` count as failures. Each configuration is
repeated `SCALABILITY_N_REPEATS` times.

### Security tests
`src/experiments/e6_security_tests.py` runs, locally, the positive and negative scenarios for issuance (invalid
proof of possession, unknown subscriber, attributes not matching the subscription, compromised coordinator with
fewer than / exactly t colluding issuers, crashed issuers with t < N and t = N), for the UE-verifier exchange
(credential swap between enrolled UEs, tampered ATTR, forged issuer signature, revoked credential, replayed
presentation, altered or missing status list, expired credential, policy denial) and for a compromised verifier
talking to the AS (fabricated claims, omitted or reused presentation, replayed JWT, wrong audience), plus an
ablation AS without re-verification. Results in `runs/e6/e6_results.csv`.
```
venv/bin/python src/experiments/e6_security_tests.py
```

### Experiment: non-emulated testbed (Docker)
`docker/run_testbed.sh [N] [T] [N_UES] [REPS]` runs issuers, verifier, AS and UEs as separate containers on a
Docker bridge network, with the same instrumentation; artifacts in `runs/docker_testbed/`. Set `IMAGE=` to choose
the image and `VERIFIER_WORKERS=` for the verifier.

### Experiment: 5G SA testbed (Open5GS + UERANSIM)
`docker/5gc_testbed/` deploys an unmodified Open5GS core and UERANSIM gNB/UE (see its README).
`measure_overhead.sh` compares native registration + PDU session with the SSI authorization step; the script
aborts if the authorization step does not succeed. Note: the results in `overhead_report.md` predate the revision
(single run; the authorization call in that run failed TLS hostname verification) and are being re-measured.


## Running in Docker

The provided Docker image (`Dockerfile`) encapsulates all the prerequisites (Python 3.8, the Rust-built issuer node, Go, Mininet,
Open vSwitch) and is used to run both the full C-RAN (`net.py`) and the inter-issuer latency experiment
(`net_issuers.py`).

**Host prerequisites** (cannot be removed by containerizing, because Mininet creates network namespaces and uses
Open vSwitch, which depend on the kernel shared with the host):
- the `openvswitch` and `sch_netem` kernel modules loaded (`sudo modprobe openvswitch sch_netem`);
- the container must run with `--privileged` (or at least `--cap-add=NET_ADMIN --cap-add=SYS_ADMIN`).

### Build
```
docker build -t ssi-5g .
```

### Interactive run
```
cp .env.docker.example .env.docker   # customize values if needed
docker run --rm -it --privileged --cap-add=NET_ADMIN --cap-add=SYS_ADMIN \
  -v /lib/modules:/lib/modules:ro \
  --env-file .env.docker \
  ssi-5g
```
Alternatively, with `docker compose up -d && docker compose exec ssi-5g bash` (requires first running
`cp .env.docker.example .env.docker`).

Inside the container the project is located at `/opt/ssi-5g` with the venv already set up and active
(`source venv/bin/activate` is run automatically by the entrypoint); from there you run the same commands
described in the previous sections (e.g. `python3.8 src/tss/issuer.py --n_signers N`,
`python3.8 src/mininet/net_issuers.py`, `python3.8 src/mininet/net.py` after starting `start-ryu.sh` in the
background).

**Note**: the `.env` file tracked in the repository contains absolute paths intended for running on the host
(e.g. `/home/.../venv/bin/python3.8`); `.env.docker.example` provides the equivalent in-container paths
(`/opt/ssi-5g/...`) and should be used instead of `.env` when working in Docker.


### .env file
`SUB_PLMN_ID`: value (string) of `plmnId` to insert into the generated VC

`SUB_MAX_PING`: value (integer) of `maxPing` to insert into the generated VC

`SUB_MIN_THROUGHPUT_MBPS`: value (integer) of `minThroughputMbps` to insert into the generated VC

`SUB_UPTIME_PERCENTAGE`: value (integer) of `uptimePercentage` to insert into the generated VC

`SUB_ISOLATION_LEVEL`: value (integer) of `isolationLevel` to insert into the generated VC

`REQ_SITE_ID`: identifier (integer) of the resource pool where the network slice the UE wants to access is located

`REQ_SLICE_ID`: identifier (integer) of the network slice the UE wants to access

`N_BBUs`: number of decentralized BBUs to include in the emulated C-RAN

`N_RRHs`: number of RRHs to include in the emulated C-RAN

`N_UEs`: number of UEs to include in the emulated C-RAN

`ISSUER_BASE_PORT`: port number from which to instantiate the _n_ signer processes

`CENTRAL_BBU_IP_1`: IP address of the CU's first network interface

`CENTRAL_BBU_IP_2`: IP address of the CU's second network interface

`AUTHZ_SERVER_IP`: IP address of the authorization server

`AUTHZ_SERVER_PORT`: port number of the authorization server

`MININET_INTERPRETER_PATH`: path of the Python interpreter to use in the `mininet` module (default `/venv/bin/python3.8`)

`SSI_INTERPRETER_PATH`: path of the Python interpreter to use in the `ssi` module (default `/venv/bin/python3.8`)

`SSI_USER_PATH`: path of the `user.py` script (default `/src/ssi/user.py`)

`SSI_VERIFIER_PATH`: path of the `verifier.py` script (default `/src/ssi/verifier.py`)

`SSI_AUTHZ_SERVER_PATH`: path of the `authz_server.py` script (default `/src/ssi/authz_server.py`)

`VERIFIER_PORT`: verifier port

`SSI_INPUT_FOLDER`: path of the folder containing the input files for the SSI agents (default `/src/ssi/inputs`)

`ISSUER_N_LIST`: comma-separated list of N values (number of issuers) to test in the latency experiment (default `5,10,15,20,25,30`)

`SCALABILITY_UE_LIST`: comma-separated list of M values (number of concurrent UEs) to test in the scalability experiment (default `1,5,10,20,50`)

`SCALABILITY_RESULTS_CSV`: path of the CSV file where the results of the scalability experiment are saved (default `./logs/scalability_results.csv`)

`SCALABILITY_WAIT_TIMEOUT`: timeout in seconds to wait for each UE's registration to complete in the scalability experiment (default `60`)

`SCALABILITY_N_REPEATS`: number of repeats per value of M in the scalability experiment (default `1`)

`ISSUER_LATENCIES_MS`: comma-separated list of link latencies (in ms) to test between issuers in the dedicated Mininet topology (default `0,5,20,50,100`)

`ISSUER_LATENCY_RESULTS_CSV`: path of the CSV file where the results of the inter-issuer latency experiment are saved (default `../tss/logs/latency_results.csv`)




`ISSUER_T_LIST`, `ISSUER_FAIL_LIST`, `ISSUER_REPS`: thresholds, crashed issuers and issuances per configuration in `net_issuers.py` (see above)

`VERIFIER_WORKERS`: worker processes of the verifier (default 1); `VERIFIER_WORKERS_LIST`: values swept by `net_scalability.py`

`AUTHZ_ENFORCE_CMD`: command the AS runs on a grant (environment: `SUPI`, `SITE_ID`, `SLICE_ID`, `PLMN_ID`); a non-zero exit turns the grant into a denial

`FROST_NODE_BIN`: path of the issuer node binary (default `src/tss/frost-node/target/release/frost-node`)


## Authors and contacts

| Author              | Email address                  |
|---------------------|--------------------------------|
| Biagio Boi          | bboi@unisa.it                  |
| Francesco Giorgione | francesco.giorgione01@gmail.com|