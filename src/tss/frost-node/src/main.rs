//! Issuer consortium node (ZF FROST, RFC 9591 FROST(Ed25519, SHA-512)).
//!
//! Every node exposes the same HTTP API; any node can act as signing
//! coordinator for a request. DKG is peer-to-peer (round-1 broadcast,
//! round-2 point-to-point, with round-2 shares encrypted under an
//! X25519-derived key announced in round 1). Signing is the two-round
//! FROST protocol with a coordinator that contacts all candidate signers,
//! keeps the first `t` that validate the request and return commitments,
//! and retries with a different subset if a chosen signer fails in round 2
//! (FROST is not robust: an unresponsive signer aborts that attempt).
//!
//! Each signer validates the request independently (see lib.rs) before
//! releasing a commitment and again before releasing its share (the
//! signing package must carry exactly the message it validated).
//!
//! Timings are measured inside the node (not by an external poller) and
//! returned in the /issue response; byte counters are kept per phase.

use axum::{Router, body::Bytes, extract::State, http::StatusCode, routing::{get, post}};
use base64::{Engine, engine::general_purpose::STANDARD as B64};
use chacha20poly1305::{ChaCha20Poly1305, KeyInit, aead::Aead};
use clap::Parser;
use ed25519_dalek::Signer as _;
use frost_ed25519 as frost;
use frost::Identifier;
use frost::keys::dkg::{round1, round2};
use frost_node::{Policy, canonical};
use futures::stream::{FuturesUnordered, StreamExt};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[derive(Parser, Debug, Clone)]
struct Args {
    /// 1-based identifier of this issuer
    #[arg(long)]
    id: u16,
    /// total number of issuers N
    #[arg(long)]
    n: u16,
    /// signing threshold t (minimum number of signers), 2 <= t <= N
    #[arg(long)]
    min_signers: u16,
    /// listen port; defaults to base_port + id - 1
    #[arg(long)]
    port: Option<u16>,
    #[arg(long, default_value_t = 8000)]
    base_port: u16,
    /// comma-separated id=host or id=host:port list (default 127.0.0.1:base_port+id-1)
    #[arg(long, default_value = "")]
    peers: String,
    /// issuer-local subscriber records (JSON object)
    #[arg(long)]
    subscribers: Option<String>,
    /// issuer-local revoked credential indices (JSON array)
    #[arg(long)]
    revocations: Option<String>,
    /// "threshold" (FROST) or "single" (single-issuer Ed25519 baseline behind the same service)
    #[arg(long, default_value = "threshold")]
    mode: String,
    /// per-request timeout towards peers
    #[arg(long, default_value_t = 5000)]
    peer_timeout_ms: u64,
    /// testing only: skip issuer-side validation (models a compromised/colluding issuer)
    #[arg(long, default_value_t = false)]
    no_validate: bool,
}

#[derive(Default)]
struct Counters {
    dkg_tx: AtomicU64,
    dkg_rx: AtomicU64,
    sign_tx: AtomicU64,
    sign_rx: AtomicU64,
}

#[derive(Default)]
struct Dkg {
    started: Option<Instant>,
    r1_secret: Option<round1::SecretPackage>,
    r1_recv: BTreeMap<Identifier, round1::Package>,
    x_secret: Option<x25519_dalek::StaticSecret>,
    peer_x: BTreeMap<u16, [u8; 32]>,
    r2_secret: Option<round2::SecretPackage>,
    r2_raw: BTreeMap<u16, Vec<u8>>,
    key_package: Option<frost::keys::KeyPackage>,
    pubkey_package: Option<frost::keys::PublicKeyPackage>,
    dkg_ms: Option<f64>,
    error: Option<String>,
}

struct App {
    args: Args,
    addrs: BTreeMap<u16, String>,
    client: reqwest::Client,
    dkg: Mutex<Dkg>,
    /// open signing sessions at this signer: nonces, validated message, creation time
    sessions: Mutex<HashMap<String, (frost::round1::SigningNonces, Vec<u8>, Instant)>>,
    single_key: ed25519_dalek::SigningKey,
    counters: Counters,
}

const SESSION_TTL: Duration = Duration::from_secs(60);

type Resp = (StatusCode, [(axum::http::HeaderName, &'static str); 1], Vec<u8>);

fn reply(app: &App, phase_sign: bool, code: StatusCode, v: Value) -> Resp {
    let body = serde_json::to_vec(&v).unwrap();
    let c = if phase_sign { &app.counters.sign_tx } else { &app.counters.dkg_tx };
    c.fetch_add(body.len() as u64, Relaxed);
    (code, [(axum::http::header::CONTENT_TYPE, "application/json")], body)
}

fn ms(d: Duration) -> f64 {
    d.as_secs_f64() * 1000.0
}

fn ident(i: u16) -> Identifier {
    Identifier::try_from(i).expect("nonzero id")
}

impl App {
    fn ids(&self) -> Vec<u16> {
        (1..=self.args.n).collect()
    }

    /// POST JSON to a peer, counting application-layer bytes in the given phase.
    async fn post(&self, peer: u16, path: &str, body: &Value, sign_phase: bool) -> Result<Value, String> {
        let data = serde_json::to_vec(body).unwrap();
        let (tx, rx) = if sign_phase {
            (&self.counters.sign_tx, &self.counters.sign_rx)
        } else {
            (&self.counters.dkg_tx, &self.counters.dkg_rx)
        };
        tx.fetch_add(data.len() as u64, Relaxed);
        let url = format!("http://{}{}", self.addrs[&peer], path);
        let resp = self
            .client
            .post(url)
            .header("content-type", "application/json")
            .body(data)
            .send()
            .await
            .map_err(|e| format!("peer {peer}: {e}"))?;
        let status = resp.status();
        let bytes = resp.bytes().await.map_err(|e| format!("peer {peer}: {e}"))?;
        rx.fetch_add(bytes.len() as u64, Relaxed);
        let v: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        if !status.is_success() {
            return Err(format!("peer {peer}: HTTP {status}: {v}"));
        }
        Ok(v)
    }

    fn r2_key(&self, peer: u16, peer_x: &[u8; 32], own: &x25519_dalek::StaticSecret) -> ChaCha20Poly1305 {
        let shared = own.diffie_hellman(&x25519_dalek::PublicKey::from(*peer_x));
        let (a, b) = (self.args.id.min(peer), self.args.id.max(peer));
        let hk = hkdf::Hkdf::<sha2::Sha256>::new(None, shared.as_bytes());
        let mut key = [0u8; 32];
        hk.expand(format!("frost-dkg-round2|{a}|{b}").as_bytes(), &mut key).unwrap();
        ChaCha20Poly1305::new(&key.into())
    }
}

// ---------------------------------------------------------------- DKG

async fn admin_dkg(State(app): State<Arc<App>>) -> Resp {
    if app.args.mode != "threshold" {
        return reply(&app, false, StatusCode::OK, json!({"ok": true, "mode": "single"}));
    }
    let msg = {
        let mut d = app.dkg.lock().unwrap();
        if d.started.is_some() {
            return reply(&app, false, StatusCode::CONFLICT, json!({"error": "dkg already started"}));
        }
        d.started = Some(Instant::now());
        let (secret, pkg) =
            match frost::keys::dkg::part1(ident(app.args.id), app.args.n, app.args.min_signers, rand::thread_rng()) {
                Ok(x) => x,
                Err(e) => return reply(&app, false, StatusCode::BAD_REQUEST, json!({"error": e.to_string()})),
            };
        d.r1_secret = Some(secret);
        let xs = x25519_dalek::StaticSecret::random_from_rng(rand::thread_rng());
        let xpub = x25519_dalek::PublicKey::from(&xs).to_bytes();
        d.x_secret = Some(xs);
        json!({"from": app.args.id, "pkg": B64.encode(pkg.serialize().unwrap()), "x": B64.encode(xpub)})
    };
    let app2 = app.clone();
    tokio::spawn(async move {
        let peers: Vec<u16> = app2.ids().into_iter().filter(|p| *p != app2.args.id).collect();
        {
            let mut futs: FuturesUnordered<_> =
                peers.iter().map(|p| app2.post(*p, "/dkg/r1", &msg, false)).collect();
            while let Some(r) = futs.next().await {
                if let Err(e) = r {
                    app2.dkg.lock().unwrap().error = Some(e);
                }
            }
        }
        advance_dkg(app2).await;
    });
    reply(&app, false, StatusCode::ACCEPTED, json!({"ok": true}))
}

async fn dkg_r1(State(app): State<Arc<App>>, body: Bytes) -> Resp {
    app.counters.dkg_rx.fetch_add(body.len() as u64, Relaxed);
    let v: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
    let parsed = (|| -> Option<(u16, round1::Package, [u8; 32])> {
        let from = v["from"].as_u64()? as u16;
        let pkg = round1::Package::deserialize(&B64.decode(v["pkg"].as_str()?).ok()?).ok()?;
        let x: [u8; 32] = B64.decode(v["x"].as_str()?).ok()?.try_into().ok()?;
        Some((from, pkg, x))
    })();
    let Some((from, pkg, x)) = parsed else {
        return reply(&app, false, StatusCode::BAD_REQUEST, json!({"error": "bad round1 message"}));
    };
    {
        let mut d = app.dkg.lock().unwrap();
        d.r1_recv.insert(ident(from), pkg);
        d.peer_x.insert(from, x);
    }
    tokio::spawn(advance_dkg(app.clone()));
    reply(&app, false, StatusCode::OK, json!({"ok": true}))
}

async fn dkg_r2(State(app): State<Arc<App>>, body: Bytes) -> Resp {
    app.counters.dkg_rx.fetch_add(body.len() as u64, Relaxed);
    let v: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
    let (Some(from), Some(ct)) = (v["from"].as_u64(), v["ct"].as_str().and_then(|s| B64.decode(s).ok())) else {
        return reply(&app, false, StatusCode::BAD_REQUEST, json!({"error": "bad round2 message"}));
    };
    app.dkg.lock().unwrap().r2_raw.insert(from as u16, ct);
    tokio::spawn(advance_dkg(app.clone()));
    reply(&app, false, StatusCode::OK, json!({"ok": true}))
}

/// Drives the DKG state machine forward whenever enough messages arrived.
async fn advance_dkg(app: Arc<App>) {
    let n1 = (app.args.n - 1) as usize;
    // part2: all round-1 packages received and own part1 done
    let outgoing = {
        let mut d = app.dkg.lock().unwrap();
        if d.r1_secret.is_some() && d.r1_recv.len() == n1 && d.r2_secret.is_none() {
            let secret = d.r1_secret.take().unwrap();
            match frost::keys::dkg::part2(secret, &d.r1_recv) {
                Ok((s2, pkgs)) => {
                    d.r2_secret = Some(s2);
                    let own = d.x_secret.clone().unwrap();
                    let mut out = Vec::new();
                    for (id, pkg) in pkgs {
                        let peer = (1..=app.args.n).find(|i| ident(*i) == id).unwrap();
                        let cipher = app.r2_key(peer, &d.peer_x[&peer], &own);
                        let nonce: [u8; 12] = rand::random();
                        let mut ct = nonce.to_vec();
                        ct.extend(cipher.encrypt(&nonce.into(), pkg.serialize().unwrap().as_ref()).unwrap());
                        out.push((peer, json!({"from": app.args.id, "ct": B64.encode(ct)})));
                    }
                    Some(out)
                }
                Err(e) => {
                    d.error = Some(format!("part2: {e}"));
                    None
                }
            }
        } else {
            None
        }
    };
    if let Some(out) = outgoing {
        let mut futs: FuturesUnordered<_> = out.iter().map(|(p, m)| app.post(*p, "/dkg/r2", m, false)).collect();
        while let Some(r) = futs.next().await {
            if let Err(e) = r {
                app.dkg.lock().unwrap().error = Some(e);
            }
        }
    }
    // part3: all round-2 packages received and own part2 done
    let mut d = app.dkg.lock().unwrap();
    if d.r2_secret.is_some() && d.r2_raw.len() == n1 && d.key_package.is_none() {
        let own = d.x_secret.clone().unwrap();
        let mut r2 = BTreeMap::new();
        for (peer, ct) in d.r2_raw.iter() {
            let cipher = app.r2_key(*peer, &d.peer_x[peer], &own);
            let Ok(pt) = cipher.decrypt(ct[..12].into(), &ct[12..]) else {
                d.error = Some(format!("round2 decryption from {peer} failed"));
                return;
            };
            r2.insert(ident(*peer), round2::Package::deserialize(&pt).unwrap());
        }
        match frost::keys::dkg::part3(d.r2_secret.as_ref().unwrap(), &d.r1_recv, &r2) {
            Ok((kp, pp)) => {
                d.key_package = Some(kp);
                d.pubkey_package = Some(pp);
                d.dkg_ms = Some(ms(d.started.unwrap().elapsed()));
                eprintln!("[node {}] DKG done in {:.2} ms", app.args.id, d.dkg_ms.unwrap());
            }
            Err(e) => d.error = Some(format!("part3: {e}")),
        }
    }
}

// ------------------------------------------------------------ signing

fn group_key_b64(app: &App) -> Option<String> {
    if app.args.mode == "single" {
        return Some(B64.encode(app.single_key.verifying_key().to_bytes()));
    }
    let d = app.dkg.lock().unwrap();
    d.pubkey_package.as_ref().map(|p| B64.encode(p.verifying_key().serialize().unwrap()))
}

/// Issuer-side validation; returns the bytes this issuer agrees to sign.
fn validate(app: &App, req: &Value) -> Result<Vec<u8>, String> {
    let kind = req["kind"].as_str().unwrap_or("");
    let payload = match kind {
        "vc" => &req["attr"],
        "status_list" => &req["list"],
        _ => return Err(format!("unknown kind {kind}")),
    };
    if app.args.no_validate {
        return Ok(canonical(payload));
    }
    let policy = Policy::load(app.args.subscribers.as_deref(), app.args.revocations.as_deref())?;
    match kind {
        "vc" => policy.validate_vc(&req["request"], payload),
        _ => policy.validate_status_list(payload),
    }
}

/// Round 1 at a signer: validate, then commit.
fn local_commit(app: &App, req: &Value) -> Result<Value, String> {
    let msg = validate(app, req)?;
    let session = req["session"].as_str().ok_or("missing session")?.to_string();
    let d = app.dkg.lock().unwrap();
    let kp = d.key_package.as_ref().ok_or("dkg not completed")?;
    let (nonces, commitments) = frost::round1::commit(kp.signing_share(), &mut rand::thread_rng());
    drop(d);
    let mut sessions = app.sessions.lock().unwrap();
    // commitments released to a coordinator that then picked other signers are never
    // used: drop sessions older than SESSION_TTL so their nonces do not accumulate
    sessions.retain(|_, (_, _, t)| t.elapsed() < SESSION_TTL);
    sessions.insert(session, (nonces, msg, Instant::now()));
    Ok(json!({"id": app.args.id, "commitments": B64.encode(commitments.serialize().unwrap())}))
}

/// Round 2 at a signer: the signing package must carry the validated message.
fn local_share(app: &App, req: &Value) -> Result<Value, String> {
    let session = req["session"].as_str().ok_or("missing session")?;
    let pkg = frost::SigningPackage::deserialize(
        &B64.decode(req["signing_package"].as_str().ok_or("missing package")?).map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())?;
    let (nonces, msg, _) = app.sessions.lock().unwrap().remove(session).ok_or("unknown, expired or used session")?;
    if pkg.message() != &msg {
        return Err("signing package message differs from the validated request".into());
    }
    let d = app.dkg.lock().unwrap();
    let kp = d.key_package.as_ref().ok_or("dkg not completed")?;
    let share = frost::round2::sign(&pkg, &nonces, kp).map_err(|e| e.to_string())?;
    Ok(json!({"id": app.args.id, "share": B64.encode(share.serialize())}))
}

async fn sign_commit(State(app): State<Arc<App>>, body: Bytes) -> Resp {
    app.counters.sign_rx.fetch_add(body.len() as u64, Relaxed);
    let req: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
    match local_commit(&app, &req) {
        Ok(v) => reply(&app, true, StatusCode::OK, v),
        Err(e) => reply(&app, true, StatusCode::FORBIDDEN, json!({"error": e})),
    }
}

async fn sign_share(State(app): State<Arc<App>>, body: Bytes) -> Resp {
    app.counters.sign_rx.fetch_add(body.len() as u64, Relaxed);
    let req: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
    match local_share(&app, &req) {
        Ok(v) => reply(&app, true, StatusCode::OK, v),
        Err(e) => reply(&app, true, StatusCode::FORBIDDEN, json!({"error": e})),
    }
}

async fn call(app: &Arc<App>, peer: u16, path: &str, body: &Value) -> Result<Value, String> {
    if peer == app.args.id {
        return if path == "/sign/commit" { local_commit(app, body) } else { local_share(app, body) };
    }
    app.post(peer, path, body, true).await
}

/// Coordinator entry point: runs a full threshold issuance for one request.
async fn issue(State(app): State<Arc<App>>, body: Bytes) -> Resp {
    app.counters.sign_rx.fetch_add(body.len() as u64, Relaxed);
    let t0 = Instant::now();
    let mut req: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);

    if app.args.mode == "single" {
        let msg = match validate(&app, &req) {
            Ok(m) => m,
            Err(e) => return reply(&app, true, StatusCode::FORBIDDEN, json!({"error": e})),
        };
        let t_val = t0.elapsed();
        let sig = app.single_key.sign(&msg);
        let total = t0.elapsed();
        return reply(&app, true, StatusCode::OK, json!({
            "signature": B64.encode(sig.to_bytes()),
            "group_key": group_key_b64(&app),
            "signers": [app.args.id], "attempts": 1,
            "timings_ms": {"validate": ms(t_val), "sign": ms(total - t_val), "total": ms(total)},
        }));
    }

    let t = app.args.min_signers as usize;
    let mut candidates: Vec<u16> = match req["signers"].as_array() {
        Some(a) => a.iter().filter_map(|x| x.as_u64().map(|x| x as u16)).collect(),
        None => app.ids(),
    };
    let msg = canonical(if req["kind"] == "vc" { &req["attr"] } else { &req["list"] });
    let mut excluded: BTreeSet<u16> = BTreeSet::new();
    let mut errors: Vec<String> = Vec::new();
    let mut timings = serde_json::Map::new();

    for attempt in 1..=3u32 {
        candidates.retain(|c| !excluded.contains(c));
        if candidates.len() < t {
            break;
        }
        let session = format!("{}-{}-{}", app.args.id, attempt, hex::encode(rand::random::<[u8; 8]>()));
        req["session"] = json!(session);

        // Round 1: first t validating signers to answer
        let tc = Instant::now();
        let mut commitments = BTreeMap::new();
        let mut chosen = Vec::new();
        {
            let mut futs: FuturesUnordered<_> = candidates
                .iter()
                .map(|p| {
                    let (app, req, p) = (app.clone(), req.clone(), *p);
                    async move { (p, call(&app, p, "/sign/commit", &req).await) }
                })
                .collect();
            while let Some((p, r)) = futs.next().await {
                match r.and_then(|v| {
                    frost::round1::SigningCommitments::deserialize(
                        &B64.decode(v["commitments"].as_str().unwrap_or("")).map_err(|e| e.to_string())?,
                    )
                    .map_err(|e| e.to_string())
                }) {
                    Ok(c) if chosen.len() < t => {
                        commitments.insert(ident(p), c);
                        chosen.push(p);
                        if chosen.len() == t {
                            break;
                        }
                    }
                    Ok(_) => {}
                    Err(e) => {
                        excluded.insert(p);
                        errors.push(e);
                    }
                }
            }
        }
        let commit_ms = ms(tc.elapsed());
        if chosen.len() < t {
            errors.push(format!("attempt {attempt}: only {} of {t} signers committed", chosen.len()));
            timings.insert(format!("attempt{attempt}_commit"), json!(commit_ms));
            break;
        }

        // Round 2: signature shares from the chosen signers
        let ts = Instant::now();
        let pkg = frost::SigningPackage::new(commitments, &msg);
        let body2 = json!({"session": session, "signing_package": B64.encode(pkg.serialize().unwrap())});
        let mut shares = BTreeMap::new();
        let mut failed = false;
        {
            let mut futs: FuturesUnordered<_> = chosen
                .iter()
                .map(|p| {
                    let (app, b, p) = (app.clone(), body2.clone(), *p);
                    async move { (p, call(&app, p, "/sign/share", &b).await) }
                })
                .collect();
            while let Some((p, r)) = futs.next().await {
                match r.and_then(|v| {
                    frost::round2::SignatureShare::deserialize(
                        &B64.decode(v["share"].as_str().unwrap_or("")).map_err(|e| e.to_string())?,
                    )
                    .map_err(|e| e.to_string())
                }) {
                    Ok(s) => {
                        shares.insert(ident(p), s);
                    }
                    Err(e) => {
                        excluded.insert(p);
                        errors.push(e);
                        failed = true;
                    }
                }
            }
        }
        let share_ms = ms(ts.elapsed());
        if failed {
            timings.insert(format!("attempt{attempt}_commit"), json!(commit_ms));
            timings.insert(format!("attempt{attempt}_share"), json!(share_ms));
            continue; // retry without the failed signer(s)
        }

        // Aggregation (verifies shares) and final check
        let ta = Instant::now();
        let pp = app.dkg.lock().unwrap().pubkey_package.clone();
        let Some(pp) = pp else {
            return reply(&app, true, StatusCode::SERVICE_UNAVAILABLE, json!({"error": "dkg not completed"}));
        };
        let sig = match frost::aggregate(&pkg, &shares, &pp) {
            Ok(s) => s,
            Err(e) => return reply(&app, true, StatusCode::INTERNAL_SERVER_ERROR, json!({"error": e.to_string()})),
        };
        let ok = pp.verifying_key().verify(&msg, &sig).is_ok();
        let aggregate_ms = ms(ta.elapsed());
        timings.insert("commit".into(), json!(commit_ms));
        timings.insert("share".into(), json!(share_ms));
        timings.insert("aggregate".into(), json!(aggregate_ms));
        timings.insert("total".into(), json!(ms(t0.elapsed())));
        return reply(&app, true, StatusCode::OK, json!({
            "signature": B64.encode(sig.serialize().unwrap()),
            "group_key": group_key_b64(&app),
            "verified": ok, "signers": chosen, "attempts": attempt,
            "errors": errors, "timings_ms": timings,
        }));
    }
    timings.insert("total".into(), json!(ms(t0.elapsed())));
    reply(&app, true, StatusCode::SERVICE_UNAVAILABLE, json!({
        "error": "threshold not reached", "errors": errors, "timings_ms": timings,
    }))
}

// ------------------------------------------------------------- status

async fn status(State(app): State<Arc<App>>) -> Resp {
    let (dkg_done, dkg_ms, err) = {
        let d = app.dkg.lock().unwrap();
        (app.args.mode == "single" || d.key_package.is_some(), d.dkg_ms, d.error.clone())
    };
    let c = &app.counters;
    let v = json!({
        "id": app.args.id, "n": app.args.n, "min_signers": app.args.min_signers, "mode": app.args.mode,
        "dkg_done": dkg_done, "dkg_ms": dkg_ms, "error": err, "group_key": group_key_b64(&app),
        "bytes": {"dkg_tx": c.dkg_tx.load(Relaxed), "dkg_rx": c.dkg_rx.load(Relaxed),
                  "sign_tx": c.sign_tx.load(Relaxed), "sign_rx": c.sign_rx.load(Relaxed)},
        "rss_kb": rss_kb(), "open_sessions": app.sessions.lock().unwrap().len(),
    });
    // status traffic is orchestration, not protocol: not counted
    (StatusCode::OK, [(axum::http::header::CONTENT_TYPE, "application/json")], serde_json::to_vec(&v).unwrap())
}

async fn reset_counters(State(app): State<Arc<App>>) -> Resp {
    for c in [&app.counters.dkg_tx, &app.counters.dkg_rx, &app.counters.sign_tx, &app.counters.sign_rx] {
        c.store(0, Relaxed);
    }
    (StatusCode::OK, [(axum::http::header::CONTENT_TYPE, "application/json")], b"{\"ok\":true}".to_vec())
}

fn rss_kb() -> Option<u64> {
    std::fs::read_to_string("/proc/self/status")
        .ok()?
        .lines()
        .find(|l| l.starts_with("VmRSS:"))?
        .split_whitespace()
        .nth(1)?
        .parse()
        .ok()
}

#[tokio::main]
async fn main() {
    let args = Args::parse();
    assert!(args.id >= 1 && args.id <= args.n, "id must be in 1..=n");
    if args.mode == "threshold" {
        assert!(args.min_signers >= 2 && args.min_signers <= args.n, "need 2 <= min_signers <= n");
    }
    let mut addrs = BTreeMap::new();
    for i in 1..=args.n {
        addrs.insert(i, format!("127.0.0.1:{}", args.base_port + i - 1));
    }
    for pair in args.peers.split(',').filter(|s| !s.is_empty()) {
        if let Some((id, host)) = pair.split_once('=') {
            let id: u16 = id.trim().parse().expect("peer id");
            let host = host.trim();
            let addr = if host.contains(':') { host.to_string() } else { format!("{host}:{}", args.base_port + id - 1) };
            addrs.insert(id, addr);
        }
    }
    let port = args.port.unwrap_or(args.base_port + args.id - 1);
    let client = reqwest::Client::builder()
        .timeout(Duration::from_millis(args.peer_timeout_ms))
        .pool_max_idle_per_host(4)
        .build()
        .unwrap();
    let app = Arc::new(App {
        single_key: ed25519_dalek::SigningKey::generate(&mut rand::rngs::OsRng),
        args,
        addrs,
        client,
        dkg: Mutex::new(Dkg::default()),
        sessions: Mutex::new(HashMap::new()),
        counters: Counters::default(),
    });
    let router = Router::new()
        .route("/status", get(status))
        .route("/admin/dkg", post(admin_dkg))
        .route("/admin/reset-counters", post(reset_counters))
        .route("/dkg/r1", post(dkg_r1))
        .route("/dkg/r2", post(dkg_r2))
        .route("/sign/commit", post(sign_commit))
        .route("/sign/share", post(sign_share))
        .route("/issue", post(issue))
        .with_state(app.clone());
    let listener = tokio::net::TcpListener::bind(("0.0.0.0", port)).await.expect("bind");
    eprintln!("[node {}] listening on 0.0.0.0:{port} (n={}, t={}, mode={})",
              app.args.id, app.args.n, app.args.min_signers, app.args.mode);
    axum::serve(listener, router).await.unwrap();
}
