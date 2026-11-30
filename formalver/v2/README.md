# Formal model v2 (revision)

ProVerif 2.05 model of the revised protocol: UE <-> Network SSI Verifier exchange (Fig. 4) and the
Verifier -> Authorization Server JWT, matching `src/ssi/ue_client.py`, `verifier.py` and `authz_server.py`.
Shared declarations and processes are in `ssi5g.pvl`; each `.pv` file is one threat scenario.
Run everything with `./run_all.sh` (about 3 minutes); `formalver/protocol.pv` is the submitted model, kept unchanged.

## Verified scope
- **In the model:** the six-message UE-Verifier exchange with X25519 ephemeral keys in clear, the Verifier's
  static X25519 key for m1 and ephemeral-ephemeral DH afterwards, the holder key announced in m1 and bound
  into the credential, unboundedly many sessions, honest holders and corrupted holders (keys and credentials
  given to the attacker), the JWT signed by the Verifier and the AS decision with re-verification of the VP.
- **Abstracted:** per-message key wrapping (as in the submitted model: message key `F(iv, pt2key(DH))`,
  justified in the paper); the consortium's threshold signature as a single issuer key (FROST signatures verify as
  Ed25519 and are unforgeable with fewer than t corrupted issuers); the TLS channel Verifier-AS as a private
  channel in P1/P2.
- **Outside the model (covered by tests, `src/experiments/e6_security_tests.py`):** threshold issuance and
  issuer-side validation, revocation status list, expiry, AS replay cache (AS properties are therefore stated
  non-injectively).

## Results

| File | Scenario | Property | Result |
|---|---|---|---|
| s0_reachability | honest runs | VerifierAccepts, UserReceivesToken, ASGrants reachable (sanity) | reachable (as expected) |
| p1_main | honest V/AS, honest + corrupted holders | Q1 secrecy of honest holders' ATTR | true |
| | + phase 1: all long-term keys (skH, skV, v) leaked | Q1' forward secrecy of ATTR | true |
| | | Q2 holder -> verifier injective authentication | true |
| | | Q3 verifier -> holder injective authentication | true |
| | | Q4 AS grant => holder presented that VC for that slice and nonce | true |
| p2_credential_leak | every honest VC public + corrupted holders | Q2 (credential substitution) | true |
| | | Q4 | true |
| p3_compromised_verifier | attacker holds skV and v, talks to the AS directly | Q4 | true |
| p3b_ablation_no_reverify | as P3, AS without VP re-verification | Q4 | **false** (attack, as expected) |
| m1_mutant_no_binding | as P2, verifier without the holder-binding check | Q2 | **false** (substitution attack, as expected) |
| | | Q4 | true (the AS re-checks the binding) |

The two expected failures show that the verified properties depend on the holder-binding check and on the AS
re-verification, i.e. the model is not vacuously true.
