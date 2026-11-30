//! Shared logic for the issuer consortium node and the benchmark binary:
//! canonical encoding of credential payloads and the issuer-side
//! validation rules every signer applies independently before it agrees
//! to contribute a signature share (so that a compromised coordinator or
//! orchestrator cannot obtain a credential for arbitrary attributes).

use base64::{Engine, engine::general_purpose::STANDARD as B64};
use chrono::{NaiveDateTime, TimeZone, Utc};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;

pub const DATE_FMT: &str = "%Y-%m-%d %H:%M:%S";

/// Fields an issued VC payload (ATTR) must contain, and nothing else.
pub const ATTR_FIELDS: [&str; 10] = [
    "credentialId",
    "expirationDate",
    "holderKey",
    "isolationLevel",
    "issuanceDate",
    "maxPing",
    "minThroughputMbps",
    "plmnId",
    "subscriberId",
    "uptimePercentage",
];
/// Subscription-derived fields checked against the issuer's own records.
pub const SUBSCRIPTION_FIELDS: [&str; 5] =
    ["plmnId", "maxPing", "minThroughputMbps", "uptimePercentage", "isolationLevel"];
pub const STATUS_LIST_FIELDS: [&str; 6] =
    ["encodedList", "issued", "listId", "size", "type", "validUntil"];

/// RFC 8785 (JCS) canonical form for the flat, ASCII, string-valued
/// objects used here: serde_json's default `Map` is a BTreeMap, so keys
/// are serialized sorted and without whitespace, which coincides with JCS
/// for this restricted value domain (the Python side uses the `jcs` package).
pub fn canonical(v: &Value) -> Vec<u8> {
    serde_json::to_vec(v).expect("serializable")
}

pub fn parse_date(s: &str) -> Result<i64, String> {
    NaiveDateTime::parse_from_str(s, DATE_FMT)
        .map(|d| Utc.from_utc_datetime(&d).timestamp())
        .map_err(|e| format!("bad date {s}: {e}"))
}

pub fn now() -> i64 {
    Utc::now().timestamp()
}

fn str_field<'a>(o: &'a Map<String, Value>, k: &str) -> Result<&'a str, String> {
    o.get(k).and_then(Value::as_str).ok_or_else(|| format!("missing/non-string field {k}"))
}

fn exact_keys(o: &Map<String, Value>, expected: &[&str]) -> Result<(), String> {
    let got: BTreeSet<&str> = o.keys().map(String::as_str).collect();
    let exp: BTreeSet<&str> = expected.iter().copied().collect();
    if got != exp {
        return Err(format!("unexpected field set {got:?}"));
    }
    Ok(())
}

/// Issuer-local view of the subscriber base and of revoked credentials.
pub struct Policy {
    pub subscribers: Map<String, Value>,
    pub revoked: BTreeSet<u64>,
    pub max_validity_s: i64,
    pub max_status_validity_s: i64,
    pub clock_skew_s: i64,
}

impl Policy {
    pub fn load(subscribers: Option<&str>, revocations: Option<&str>) -> Result<Self, String> {
        let subscribers = match subscribers {
            Some(p) => serde_json::from_str::<Value>(
                &std::fs::read_to_string(p).map_err(|e| format!("{p}: {e}"))?,
            )
            .map_err(|e| e.to_string())?
            .as_object()
            .cloned()
            .ok_or("subscribers file must be an object")?,
            None => Map::new(),
        };
        let revoked = match revocations {
            Some(p) if std::path::Path::new(p).exists() => {
                serde_json::from_str::<Vec<u64>>(&std::fs::read_to_string(p).map_err(|e| e.to_string())?)
                    .map_err(|e| e.to_string())?
                    .into_iter()
                    .collect()
            }
            _ => BTreeSet::new(),
        };
        Ok(Policy {
            subscribers,
            revoked,
            max_validity_s: 180 * 86400,
            max_status_validity_s: 3600,
            clock_skew_s: 300,
        })
    }

    /// Validates an issuance request (UE enrollment request + coordinator-
    /// proposed ATTR) and returns the exact bytes this issuer agrees to sign.
    pub fn validate_vc(&self, request: &Value, attr: &Value) -> Result<Vec<u8>, String> {
        let req = request.as_object().ok_or("request must be an object")?;
        let attr_o = attr.as_object().ok_or("attr must be an object")?;
        exact_keys(attr_o, &ATTR_FIELDS)?;
        for k in ATTR_FIELDS {
            str_field(attr_o, k)?;
        }

        // 1) Proof of possession of the holder key by the requesting UE.
        let holder_key = str_field(req, "holderKey")?;
        let subscriber_id = str_field(req, "subscriberId")?;
        let pop_msg = serde_json::json!({
            "holderKey": holder_key,
            "nonce": str_field(req, "nonce")?,
            "subscriberId": subscriber_id,
            "timestamp": str_field(req, "timestamp")?,
        });
        let pk_bytes: [u8; 32] = B64
            .decode(holder_key)
            .map_err(|e| e.to_string())?
            .try_into()
            .map_err(|_| "holderKey must be 32 bytes")?;
        let pk = VerifyingKey::from_bytes(&pk_bytes).map_err(|e| e.to_string())?;
        let sig_bytes: [u8; 64] = B64
            .decode(str_field(req, "popSig")?)
            .map_err(|e| e.to_string())?
            .try_into()
            .map_err(|_| "popSig must be 64 bytes")?;
        pk.verify(&canonical(&pop_msg), &Signature::from_bytes(&sig_bytes))
            .map_err(|_| "proof-of-possession signature invalid")?;
        let ts: i64 = str_field(req, "timestamp")?.parse().map_err(|_| "bad timestamp")?;
        if (now() - ts).abs() > self.clock_skew_s {
            return Err("stale enrollment request".into());
        }

        // 2) The proposed ATTR is bound to that key and subscriber.
        if str_field(attr_o, "holderKey")? != holder_key {
            return Err("attr.holderKey differs from the requesting key".into());
        }
        if str_field(attr_o, "subscriberId")? != subscriber_id {
            return Err("attr.subscriberId differs from the request".into());
        }

        // 3) Subscription-derived fields match this issuer's own records.
        let sub = self
            .subscribers
            .get(subscriber_id)
            .and_then(Value::as_object)
            .ok_or("unknown subscriber")?;
        if sub.get("active").and_then(Value::as_bool) != Some(true) {
            return Err("subscription not active".into());
        }
        for k in SUBSCRIPTION_FIELDS {
            if sub.get(k).and_then(Value::as_str) != Some(str_field(attr_o, k)?) {
                return Err(format!("attr.{k} does not match subscription record"));
            }
        }
        let idx = str_field(sub, "statusIndex")?;
        if str_field(attr_o, "credentialId")? != idx {
            return Err("attr.credentialId does not match the subscriber's status index".into());
        }
        if self.revoked.contains(&idx.parse::<u64>().map_err(|_| "bad statusIndex")?) {
            return Err("credential index is revoked".into());
        }

        // 4) Validity window within policy.
        let iss = parse_date(str_field(attr_o, "issuanceDate")?)?;
        let exp = parse_date(str_field(attr_o, "expirationDate")?)?;
        if (now() - iss).abs() > self.clock_skew_s {
            return Err("issuanceDate not current".into());
        }
        if exp <= now() || exp - iss > self.max_validity_s {
            return Err("expirationDate outside policy".into());
        }
        Ok(canonical(attr))
    }

    /// Validates a proposed status list against this issuer's own
    /// revocation records and returns the bytes it agrees to sign.
    pub fn validate_status_list(&self, list: &Value) -> Result<Vec<u8>, String> {
        let o = list.as_object().ok_or("status list must be an object")?;
        exact_keys(o, &STATUS_LIST_FIELDS)?;
        if str_field(o, "type")? != "StatusList" {
            return Err("wrong type".into());
        }
        let size: u64 = str_field(o, "size")?.parse().map_err(|_| "bad size")?;
        let bits = decode_status_list(str_field(o, "encodedList")?, size)?;
        let expected: BTreeSet<u64> = self.revoked.iter().copied().filter(|i| *i < size).collect();
        if bits != expected {
            return Err("status list does not match local revocation records".into());
        }
        let issued = parse_date(str_field(o, "issued")?)?;
        let until = parse_date(str_field(o, "validUntil")?)?;
        if (now() - issued).abs() > self.clock_skew_s || until <= issued
            || until - issued > self.max_status_validity_s
        {
            return Err("status list validity window outside policy".into());
        }
        Ok(canonical(list))
    }
}

/// Bitstring status list: bit i (MSB-first within each byte) set means
/// credential i is revoked; the bitstring is gzip-compressed and base64'd.
pub fn decode_status_list(encoded: &str, size: u64) -> Result<BTreeSet<u64>, String> {
    let gz = B64.decode(encoded).map_err(|e| e.to_string())?;
    let mut raw = Vec::new();
    flate2::read::GzDecoder::new(&gz[..]).read_to_end(&mut raw).map_err(|e| e.to_string())?;
    if (raw.len() as u64) * 8 < size {
        return Err("bitstring shorter than size".into());
    }
    Ok((0..size).filter(|i| raw[(i / 8) as usize] & (0x80 >> (i % 8)) != 0).collect())
}

pub type Timings = BTreeMap<String, f64>;
