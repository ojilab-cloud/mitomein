mod support;

use base64::{
    Engine,
    prelude::{BASE64_STANDARD, BASE64_URL_SAFE_NO_PAD},
};
use mitomein_httpsig::{Error, Request, SessionKey, SigningMode, content_digest, verify};
use serde_json::Value;

fn request() -> Request<'static> {
    Request {
        method: "GET",
        target_uri: "https://broker.example/v1/session?check=1",
        body: None,
        created: 1_800_000_000,
        expires: 1_800_000_060,
        nonce: "test-nonce",
    }
}

#[test]
fn fixture_regeneration_is_byte_identical() {
    assert_eq!(
        support::fixtures(),
        include_str!("../../../fixtures/httpsig/requests.json")
    );
}

#[test]
fn shared_fixtures_accept_valid_and_reject_all_six_mutations() {
    let document: Value =
        serde_json::from_str(include_str!("../../../fixtures/httpsig/requests.json")).unwrap();
    let public = BASE64_URL_SAFE_NO_PAD
        .decode(document["publicJwk"]["pub"].as_str().unwrap())
        .unwrap();
    let mut rejected = 0;
    for case in document["cases"].as_array().unwrap() {
        let signature = case["signature"]
            .as_str()
            .unwrap()
            .strip_prefix("sig1=:")
            .unwrap()
            .strip_suffix(':')
            .unwrap();
        let signature = BASE64_STANDARD.decode(signature).unwrap();
        let request = Request {
            method: case["method"].as_str().unwrap(),
            target_uri: case["targetUri"].as_str().unwrap(),
            body: case["body"].as_str().map(str::as_bytes),
            created: case["created"].as_u64().unwrap(),
            expires: case["expires"].as_u64().unwrap(),
            nonce: case["nonce"].as_str().unwrap(),
        };
        let prepared = request.prepare(case["keyId"].as_str().unwrap()).unwrap();
        // The one changed algorithm cannot be emitted by the signing API. Rebuild
        // its base explicitly to show the old signature does not bind that value.
        let base = if case["mutation"] == "alg" {
            prepared
                .signature_base
                .replace("ml-dsa-65", "ecdsa-p384-sha384")
        } else {
            prepared.signature_base.clone()
        };
        let body_matches = prepared.content_digest.as_deref() == case["contentDigest"].as_str();
        let valid = body_matches
            && case["keyId"] == document["keyId"]
            && verify(&public, base.as_bytes(), &signature);
        assert_eq!(valid, case["valid"].as_bool().unwrap(), "{}", case["name"]);
        if body_matches {
            assert_eq!(base, case["signatureBase"].as_str().unwrap());
        }
        if !valid {
            rejected += 1;
        }
    }
    assert_eq!(rejected, 6);
}

#[test]
fn rfc9421_base_and_rfc9530_digest_have_exact_bytes() {
    // SHA-256's independently known digest for the empty byte string.
    assert_eq!(
        content_digest(b""),
        "sha-256=:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=:"
    );
    let prepared = request().prepare("key-1").unwrap();
    assert_eq!(
        prepared.signature_base,
        concat!(
            "\"@method\": GET\n",
            "\"@target-uri\": https://broker.example/v1/session?check=1\n",
            "\"@signature-params\": (\"@method\" \"@target-uri\");created=1800000000;expires=1800000060;nonce=\"test-nonce\";keyid=\"key-1\";alg=\"ml-dsa-65\";tag=\"mitomein-v1\""
        )
    );
    assert!(prepared.content_digest.is_none());
    let mut req = request();
    req.method = "POST";
    req.body = Some(b"");
    let prepared = req.prepare("key-1").unwrap();
    assert!(
        prepared
            .parameters
            .starts_with("(\"@method\" \"@target-uri\" \"content-digest\")")
    );
    assert!(
        prepared.signature_base.contains(
            "\"content-digest\": sha-256=:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=:\n"
        )
    );
    assert!(!prepared.signature_base.ends_with('\n'));
}

#[test]
fn structured_strings_are_escaped_not_injected() {
    let mut req = request();
    req.nonce = "quote\" slash\\";
    let p = req.prepare("key\"\\").unwrap();
    assert!(p.parameters.contains("nonce=\"quote\\\" slash\\\\\""));
    assert!(p.parameters.contains("keyid=\"key\\\"\\\\\""));
    for bad in ["", "line\nbreak", "line\rbreak", "\0", "日本語", "\u{7f}"] {
        req.nonce = bad;
        assert!(req.prepare("key").is_err());
        assert!(request().prepare(bad).is_err());
    }
}

#[test]
fn reject_ambiguous_or_incomplete_requests_without_defaults() {
    for method in ["", "post", "GET\n", "GET /", "GÉT"] {
        let mut req = request();
        req.method = method;
        assert!(matches!(req.prepare("key"), Err(Error::InvalidRequest)));
    }
    for uri in [
        "/relative",
        "http://broker.example/",
        "https://user@broker.example/",
        "https://broker.example/#fragment",
        "https://broker.example/a b",
        "https://broker.example:443/",
        "https://BROKER.example/",
        "https://broker.example",
        "https://broker.example/a/../b",
        "https://broker.example/%",
        "https://broker.example/%0",
        "https://broker.example/%GG",
    ] {
        let mut req = request();
        req.target_uri = uri;
        assert!(req.prepare("key").is_err(), "{uri}");
    }
    let mut req = request();
    req.method = "POST";
    assert!(req.prepare("key").is_err());
    req = request();
    req.expires = req.created;
    assert!(req.prepare("key").is_err());
    req.expires -= 1;
    assert!(req.prepare("key").is_err());
    req.expires = 1_000_000_000_000_000;
    assert!(req.prepare("key").is_err());
}

#[test]
fn empty_context_is_mandatory_and_uri_bytes_are_preserved() {
    use fips204::{
        ml_dsa_65,
        traits::{KeyGen, Signer},
    };
    let seed = [0x42; 32];
    let key = SessionKey::from_seed(seed);
    let (_, secret) = ml_dsa_65::KG::keygen_from_seed(&seed);
    let signature = secret
        .try_sign_with_seed(&[0; 32], b"message", b"context")
        .unwrap();
    assert!(!verify(&key.public_key(), b"message", &signature));
    let mut req = request();
    req.target_uri = "https://broker.example/a%2Fb?x=%2f&y=1";
    assert!(
        req.prepare("key")
            .unwrap()
            .signature_base
            .contains(req.target_uri)
    );
}

#[test]
fn fresh_keys_hedged_signatures_wrong_keys_and_lengths() {
    let key = SessionKey::generate().unwrap();
    let other = SessionKey::generate().unwrap();
    assert_ne!(key.public_key(), other.public_key());
    let a = key.sign(b"message", SigningMode::Hedged).unwrap();
    let b = key.sign(b"message", SigningMode::Hedged).unwrap();
    assert_ne!(a, b);
    assert!(verify(&key.public_key(), b"message", &a));
    assert!(verify(&key.public_key(), b"message", &b));
    assert!(!verify(&other.public_key(), b"message", &a));
    assert!(!verify(&key.public_key(), b"altered", &a));
    assert!(!verify(&key.public_key()[1..], b"message", &a));
    assert!(!verify(&key.public_key(), b"message", &a[1..]));
    let d = key.sign(b"message", SigningMode::Deterministic).unwrap();
    assert_eq!(d, key.sign(b"message", SigningMode::Deterministic).unwrap());
}
