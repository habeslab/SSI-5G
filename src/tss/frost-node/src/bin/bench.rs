//! Crypto-only cost of FROST(Ed25519, SHA-512): every party simulated
//! in-process, no network and no orchestration. Isolates the intrinsic
//! cost of DKG and threshold signing from transport effects (layer (a) of
//! the measurement decomposition), and reports the serialized size of
//! every protocol message so the per-issuer traffic model can be checked.
//!
//! Output: CSV on stdout, one row per (n, t, rep).

use clap::Parser;
use ed25519_dalek::Signer as _;
use frost_ed25519 as frost;
use frost::Identifier;
use std::collections::BTreeMap;
use std::time::Instant;

#[derive(Parser)]
struct Args {
    /// comma-separated list of N values
    #[arg(long, default_value = "5,10,15,20,25,30,35,40")]
    n: String,
    /// comma-separated thresholds: integers, or "n" (t=N), "maj" (floor(N/2)+1), "2/3" (ceil(2N/3))
    #[arg(long, default_value = "n")]
    t: String,
    #[arg(long, default_value_t = 10)]
    reps: usize,
    /// payload size in bytes for the signed message (a canonical VC is ~400 B)
    #[arg(long, default_value_t = 400)]
    msg_len: usize,
}

fn ms(t: Instant) -> f64 {
    t.elapsed().as_secs_f64() * 1000.0
}

fn main() {
    let args = Args::parse();
    let mut rng = rand::thread_rng();
    let msg = vec![b'a'; args.msg_len];
    println!("n,t,rep,dkg_part1_ms,dkg_part2_ms,dkg_part3_ms,dkg_total_ms,dkg_per_party_ms,\
              commit_ms,share_ms,aggregate_ms,verify_ms,sign_total_ms,single_sign_ms,\
              r1_pkg_bytes,r2_pkg_bytes,commitment_bytes,signing_pkg_bytes,share_bytes,signature_bytes");
    let single = ed25519_dalek::SigningKey::generate(&mut rand::rngs::OsRng);
    for n in args.n.split(',').map(|s| s.trim().parse::<u16>().unwrap()) {
        for tspec in args.t.split(',') {
            let t: u16 = match tspec.trim() {
                "n" => n,
                "maj" => n / 2 + 1,
                "2/3" => (2 * n).div_ceil(3),
                x => x.parse().unwrap(),
            };
            if t < 2 || t > n {
                continue;
            }
            for rep in 0..args.reps {
                let ids: Vec<Identifier> = (1..=n).map(|i| Identifier::try_from(i).unwrap()).collect();

                // DKG part 1 (all parties)
                let t1 = Instant::now();
                let mut s1 = BTreeMap::new();
                let mut p1 = BTreeMap::new();
                for id in &ids {
                    let (s, p) = frost::keys::dkg::part1(*id, n, t, &mut rng).unwrap();
                    s1.insert(*id, s);
                    p1.insert(*id, p);
                }
                let d1 = ms(t1);
                let r1_bytes = p1.values().next().unwrap().serialize().unwrap().len();

                // DKG part 2
                let t2 = Instant::now();
                let mut s2 = BTreeMap::new();
                let mut p2: BTreeMap<Identifier, BTreeMap<Identifier, _>> = BTreeMap::new();
                for id in &ids {
                    let recv: BTreeMap<_, _> = p1.iter().filter(|(k, _)| *k != id).map(|(k, v)| (*k, v.clone())).collect();
                    let (s, out) = frost::keys::dkg::part2(s1.remove(id).unwrap(), &recv).unwrap();
                    s2.insert(*id, s);
                    for (to, pkg) in out {
                        p2.entry(to).or_default().insert(*id, pkg);
                    }
                }
                let d2 = ms(t2);
                let r2_bytes = p2.values().next().unwrap().values().next().unwrap().serialize().unwrap().len();

                // DKG part 3
                let t3 = Instant::now();
                let mut kps = BTreeMap::new();
                let mut pp = None;
                for id in &ids {
                    let recv1: BTreeMap<_, _> = p1.iter().filter(|(k, _)| *k != id).map(|(k, v)| (*k, v.clone())).collect();
                    let (kp, p) = frost::keys::dkg::part3(&s2[id], &recv1, &p2[id]).unwrap();
                    kps.insert(*id, kp);
                    pp = Some(p);
                }
                let d3 = ms(t3);
                let pp = pp.unwrap();

                // Signing with the first t parties
                let signers: Vec<Identifier> = ids.iter().take(t as usize).copied().collect();
                let tc = Instant::now();
                let mut nonces = BTreeMap::new();
                let mut comms = BTreeMap::new();
                for id in &signers {
                    let (nn, c) = frost::round1::commit(kps[id].signing_share(), &mut rng);
                    nonces.insert(*id, nn);
                    comms.insert(*id, c);
                }
                let dc = ms(tc);
                let commitment_bytes = comms.values().next().unwrap().serialize().unwrap().len();
                let pkg = frost::SigningPackage::new(comms, &msg);
                let signing_pkg_bytes = pkg.serialize().unwrap().len();
                let ts = Instant::now();
                let mut shares = BTreeMap::new();
                for id in &signers {
                    shares.insert(*id, frost::round2::sign(&pkg, &nonces[id], &kps[id]).unwrap());
                }
                let dsh = ms(ts);
                let share_bytes = shares.values().next().unwrap().serialize().len();
                let ta = Instant::now();
                let sig = frost::aggregate(&pkg, &shares, &pp).unwrap();
                let da = ms(ta);
                let tv = Instant::now();
                pp.verifying_key().verify(&msg, &sig).unwrap();
                let dv = ms(tv);
                let sig_bytes = sig.serialize().unwrap().len();

                let tsingle = Instant::now();
                let _ = single.sign(&msg);
                let dsingle = ms(tsingle);

                println!(
                    "{n},{t},{rep},{d1:.4},{d2:.4},{d3:.4},{:.4},{:.4},{dc:.4},{dsh:.4},{da:.4},{dv:.4},{:.4},{dsingle:.5},\
                     {r1_bytes},{r2_bytes},{commitment_bytes},{signing_pkg_bytes},{share_bytes},{sig_bytes}",
                    d1 + d2 + d3,
                    (d1 + d2 + d3) / n as f64,
                    dc + dsh + da,
                );
            }
        }
    }
}
