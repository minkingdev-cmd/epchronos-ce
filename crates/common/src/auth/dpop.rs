/*
 * SPDX-FileCopyrightText: 2026 EPChronos contributors
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

use ahash::AHashMap;
use aws_lc_rs::digest;
use encodify::base64::URL_SAFE_NO_PAD;
use hyper::Uri;
use jsonwebtoken::{
    Algorithm, DecodingKey, Validation, decode,
    jwk::{AlgorithmParameters, EllipticCurve, Jwk, ThumbprintHash},
};
use parking_lot::Mutex;
use reqwest::Url;
use serde::Deserialize;
use serde_json::{Map, Value};
use std::{collections::hash_map::Entry, sync::LazyLock};

const MAX_AGE: u64 = 120;
const FUTURE_SKEW: u64 = 10;
const MAX_JTI_LEN: usize = 256;
const MAX_REPLAYS_PER_KEY: usize = 8192;

static REPLAYS: LazyLock<Mutex<ReplayCache>> = LazyLock::new(Mutex::default);

#[derive(Default)]
struct ReplayCache {
    live: AHashMap<String, AHashMap<[u8; 32], u64>>,
    swept_at: u64,
}

#[derive(Deserialize)]
struct ProofHeader {
    alg: Algorithm,
    typ: String,
    jwk: Map<String, Value>,
    #[serde(default)]
    crit: Vec<String>,
}

#[derive(Deserialize)]
struct Claims {
    jti: String,
    htm: String,
    htu: String,
    iat: u64,
    ath: String,
}

pub(super) struct Proof {
    jkt: String,
    jti: String,
    iat: u64,
}

pub fn invalid_proof() -> trc::Error {
    trc::AuthEvent::Failed.into_err().code("invalid_dpop_proof")
}

pub(super) fn invalid_token() -> trc::Error {
    trc::AuthEvent::Failed.into_err().code("invalid_token")
}

impl Proof {
    pub(super) fn verify(
        proof: &str,
        token: &str,
        method: &str,
        public_url: &str,
        path: &str,
        now: u64,
        started_at: u64,
    ) -> Option<Self> {
        let (header, _) = proof.split_once('.')?;
        let header: ProofHeader =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(header).ok()?).ok()?;
        if header.typ != "dpop+jwt"
            || !header.crit.is_empty()
            || ["d", "p", "q", "dp", "dq", "qi", "oth", "k"]
                .iter()
                .any(|name| header.jwk.contains_key(*name))
        {
            return None;
        }

        let jwk: Jwk = serde_json::from_value(Value::Object(header.jwk)).ok()?;
        match (header.alg, &jwk.algorithm) {
            (Algorithm::ES256, AlgorithmParameters::EllipticCurve(key))
                if key.curve == EllipticCurve::P256 => {}
            (Algorithm::ES384, AlgorithmParameters::EllipticCurve(key))
                if key.curve == EllipticCurve::P384 => {}
            (Algorithm::RS256 | Algorithm::PS256, AlgorithmParameters::RSA(_)) => {}
            (Algorithm::EdDSA, AlgorithmParameters::OctetKeyPair(key))
                if key.curve == EllipticCurve::Ed25519 => {}
            _ => return None,
        }

        let mut validation = Validation::new(header.alg);
        validation.required_spec_claims.clear();
        validation.validate_exp = false;
        validation.validate_aud = false;
        let Claims {
            jti,
            htm,
            htu,
            iat,
            ath,
        } = decode::<Claims>(proof, &DecodingKey::from_jwk(&jwk).ok()?, &validation)
            .ok()?
            .claims;
        if jti.is_empty()
            || jti.len() > MAX_JTI_LEN
            || htm != method
            || !matches_target(&htu, public_url, path)
            || ath != token_hash(token)
            || iat < now.saturating_sub(MAX_AGE).max(started_at + FUTURE_SKEW)
            || iat > now + FUTURE_SKEW
        {
            return None;
        }

        Some(Self {
            jkt: jwk.thumbprint(ThumbprintHash::SHA256).ok()?,
            jti,
            iat,
        })
    }

    pub(super) fn matches_binding(&self, jkt: &str) -> bool {
        self.jkt == jkt
    }

    pub(super) fn consume(self, now: u64) -> trc::Result<()> {
        if REPLAYS.lock().insert(self, now) {
            Ok(())
        } else {
            Err(invalid_proof())
        }
    }
}

impl ReplayCache {
    // Credential caches can evict live entries under pressure; replay entries
    // must stay until the last second in which the proof can be accepted.
    fn insert(&mut self, proof: Proof, now: u64) -> bool {
        if now > self.swept_at {
            self.live.retain(|_, entries| {
                entries.retain(|_, expires| *expires >= now);
                !entries.is_empty()
            });
            self.swept_at = now;
        }

        let expires = proof.iat + MAX_AGE;
        // A backward clock adjustment must not revive an already expired entry.
        if expires < self.swept_at || proof.iat > now + FUTURE_SKEW {
            return false;
        }

        let mut digest = digest::Context::new(&digest::SHA256);
        digest.update(proof.jkt.as_bytes());
        digest.update(&[0]);
        digest.update(proof.jti.as_bytes());
        let mut key = [0; 32];
        key.copy_from_slice(digest.finish().as_ref());

        let entries = self.live.entry(proof.jkt).or_default();
        if entries.len() >= MAX_REPLAYS_PER_KEY {
            return false;
        }
        match entries.entry(key) {
            Entry::Vacant(entry) => {
                entry.insert(expires);
                true
            }
            Entry::Occupied(_) => false,
        }
    }
}

fn matches_target(htu: &str, public_url: &str, path: &str) -> bool {
    let (Ok(htu_uri), Ok(public_url)) = (htu.parse::<Uri>(), Url::parse(public_url)) else {
        return false;
    };
    let (Some(authority), Some(public_host)) = (htu_uri.authority(), public_url.host_str()) else {
        return false;
    };
    if authority.as_str().contains('@') {
        return false;
    }
    let host = authority.host();
    htu_uri.scheme_str() == Some("https")
        && public_url.scheme() == "https"
        && host.eq_ignore_ascii_case(public_host)
        && match &authority.as_str()[host.len()..] {
            "" => public_url.port().is_none(),
            port => {
                port.strip_prefix(':')
                    .and_then(|port| port.parse::<u16>().ok())
                    == public_url.port_or_known_default()
            }
        }
        && htu_uri.path() == path
        && htu_uri.query().is_none()
        && !htu.contains('#')
}

fn token_hash(token: &str) -> String {
    URL_SAFE_NO_PAD.encode(digest::digest(&digest::SHA256, token.as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use aws_lc_rs::{
        hmac,
        rand::SystemRandom,
        signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair},
    };
    use serde_json::json;

    const NOW: u64 = 1_000;
    const STARTED: u64 = 800;
    const TOKEN: &str = "access-token";
    const PATH: &str = "/dav/cal/Primary";
    const PUBLIC_URL: &str = "https://calendar.example:8443";

    struct Fixture {
        key: EcdsaKeyPair,
        header: Value,
        claims: Value,
        jkt: String,
    }

    impl Fixture {
        fn new() -> Self {
            let key = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap();
            let public = key.public_key().as_ref();
            let x = URL_SAFE_NO_PAD.encode(&public[1..33]);
            let y = URL_SAFE_NO_PAD.encode(&public[33..]);
            let jkt = token_hash(&format!(
                r#"{{"crv":"P-256","kty":"EC","x":"{x}","y":"{y}"}}"#
            ));
            Self {
                key,
                header: json!({
                    "alg": "ES256",
                    "typ": "dpop+jwt",
                    "jwk": {"kty": "EC", "crv": "P-256", "x": x, "y": y}
                }),
                claims: json!({
                    "jti": "f7-unique-proof",
                    "htm": "GET",
                    "htu": format!("HTTPS://CALENDAR.example:8443{PATH}"),
                    "iat": NOW,
                    "ath": token_hash(TOKEN)
                }),
                jkt,
            }
        }

        fn signed(&self) -> String {
            let header = URL_SAFE_NO_PAD.encode(self.header.to_string());
            let claims = URL_SAFE_NO_PAD.encode(self.claims.to_string());
            let input = format!("{header}.{claims}");
            let signature = match self.header["alg"].as_str().unwrap() {
                "none" => String::new(),
                "HS256" => URL_SAFE_NO_PAD.encode(hmac::sign(
                    &hmac::Key::new(hmac::HMAC_SHA256, b"test-only-key"),
                    input.as_bytes(),
                )),
                _ => URL_SAFE_NO_PAD.encode(
                    self.key
                        .sign(&SystemRandom::new(), input.as_bytes())
                        .unwrap(),
                ),
            };
            format!("{input}.{signature}")
        }

        fn verify(&self, started_at: u64) -> Option<Proof> {
            Proof::verify(
                &self.signed(),
                TOKEN,
                "GET",
                PUBLIC_URL,
                PATH,
                NOW,
                started_at,
            )
        }
    }

    #[test]
    fn valid_es256_proof_and_binding() {
        let fixture = Fixture::new();
        let proof = fixture.verify(STARTED).unwrap();
        assert!(proof.matches_binding(&fixture.jkt));
        let other_key = Fixture::new();
        assert!(!proof.matches_binding(&other_key.jkt));
    }

    #[test]
    fn rejects_method_target_and_access_token_mismatches() {
        for (claim, bad_value) in [
            ("htm", json!("POST")),
            (
                "htu",
                json!("https://calendar.example:8443/dav/cal/primary"),
            ),
            ("htu", json!(format!("https://other.example:8443{PATH}"))),
            ("htu", json!(format!("https://calendar.example{PATH}"))),
            ("htu", json!(format!("{PUBLIC_URL}{PATH}?query"))),
            ("htu", json!(format!("{PUBLIC_URL}{PATH}#fragment"))),
            ("ath", json!(token_hash("a-different-access-token"))),
        ] {
            let mut fixture = Fixture::new();
            fixture.claims[claim] = bad_value;
            assert!(
                fixture.verify(STARTED).is_none(),
                "{claim}: {}",
                fixture.claims[claim]
            );
        }
    }

    #[test]
    fn checks_iat_at_both_window_edges_and_at_restart_cutoff() {
        let mut fixture = Fixture::new();
        for (iat, started_at, accepted) in [
            (NOW - 121, STARTED, false),
            (NOW - 120, STARTED, true),
            (NOW + 10, STARTED, true),
            (NOW + 11, STARTED, false),
            (NOW - 1, NOW, false),
            (NOW + 9, NOW, false),
            (NOW + 10, NOW, true),
        ] {
            fixture.claims["iat"] = json!(iat);
            assert_eq!(
                fixture.verify(started_at).is_some(),
                accepted,
                "iat={iat}, start={started_at}"
            );
        }
    }

    #[test]
    fn rejects_replayed_jti_through_the_last_valid_second() {
        let mut replay = ReplayCache::default();
        let mut fixture = Fixture::new();
        fixture.claims["iat"] = json!(NOW + 10);
        assert!(replay.insert(fixture.verify(STARTED).unwrap(), NOW));
        assert!(!replay.insert(fixture.verify(STARTED).unwrap(), NOW));
        assert!(!replay.insert(fixture.verify(STARTED).unwrap(), NOW + 130));
        assert!(!replay.insert(fixture.verify(STARTED).unwrap(), NOW + 131));
        assert!(replay.live.is_empty());
        assert!(!replay.insert(fixture.verify(STARTED).unwrap(), NOW + 130));
    }

    #[test]
    fn limits_jti_length_in_bytes() {
        let mut fixture = Fixture::new();
        for (jti, accepted) in [
            (String::new(), false),
            ("é".repeat(128), true),
            (format!("{}a", "é".repeat(128)), false),
        ] {
            fixture.claims["jti"] = json!(jti);
            assert_eq!(fixture.verify(STARTED).is_some(), accepted);
        }
    }

    #[test]
    fn replay_limit_is_per_key_and_releases_after_expiry() {
        let mut replay = ReplayCache::default();
        let proof = |jkt: &str, jti: usize, iat| Proof {
            jkt: jkt.to_string(),
            jti: jti.to_string(),
            iat,
        };
        for jti in 0..8192 {
            assert!(replay.insert(proof("first", jti, NOW), NOW));
        }
        assert!(!replay.insert(proof("first", 8192, NOW), NOW));
        assert!(replay.insert(proof("second", 0, NOW), NOW));

        let expires = NOW + MAX_AGE;
        assert!(!replay.insert(proof("first", 8192, expires), expires));
        assert!(replay.insert(proof("first", 8192, expires + 1), expires + 1));
    }

    #[test]
    fn rejects_private_jwk_incorrect_typ_and_forbidden_algorithms() {
        let mut fixture = Fixture::new();
        fixture.header["jwk"]["d"] = json!("private");
        assert!(fixture.verify(STARTED).is_none());

        fixture = Fixture::new();
        fixture.header["typ"] = json!("JWT");
        assert!(fixture.verify(STARTED).is_none());

        fixture = Fixture::new();
        fixture.header["alg"] = json!("none");
        assert!(fixture.verify(STARTED).is_none());
        fixture.header["alg"] = json!("HS256");
        fixture.header["jwk"] =
            json!({"kty": "oct", "k": URL_SAFE_NO_PAD.encode(b"test-only-key")});
        assert!(fixture.verify(STARTED).is_none());
    }

    #[test]
    fn rejects_bad_signature_and_missing_claims() {
        let mut fixture = Fixture::new();
        fixture.header["jwk"] = Fixture::new().header["jwk"].take();
        assert!(fixture.verify(STARTED).is_none());

        for claim in ["jti", "htm", "htu", "iat", "ath"] {
            let mut fixture = Fixture::new();
            fixture.claims.as_object_mut().unwrap().remove(claim);
            assert!(fixture.verify(STARTED).is_none(), "missing {claim}");
        }
    }
}
