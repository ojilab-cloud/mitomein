use fips204::{
    ml_dsa_65,
    traits::{KeyGen, SerDes, Verifier},
};
use mitomein_httpsig::SessionKey;
use serde_json::Value;

fn bytes(case: &Value, field: &str) -> Vec<u8> {
    hex::decode(case[field].as_str().unwrap()).unwrap()
}

#[test]
fn acvp_keygen_all_25_ml_dsa_65_cases() {
    let vectors: Value =
        serde_json::from_str(include_str!("../../../fixtures/httpsig/acvp/keyGen.json")).unwrap();
    let cases = vectors["testGroups"][0]["tests"].as_array().unwrap();
    assert_eq!(cases.len(), 25);
    for case in cases {
        let seed: [u8; 32] = bytes(case, "seed").try_into().unwrap();
        assert_eq!(
            SessionKey::from_seed(seed).public_key().as_slice(),
            bytes(case, "pk"),
            "tcId {}",
            case["tcId"]
        );
        let (_, secret) = ml_dsa_65::KG::keygen_from_seed(&seed);
        assert_eq!(
            secret.into_bytes().as_slice(),
            bytes(case, "sk"),
            "tcId {}",
            case["tcId"]
        );
    }
}

#[test]
fn acvp_sigver_all_15_external_pure_ml_dsa_65_cases() {
    let vectors: Value =
        serde_json::from_str(include_str!("../../../fixtures/httpsig/acvp/sigVer.json")).unwrap();
    let cases = vectors["testGroups"][0]["tests"].as_array().unwrap();
    assert_eq!(cases.len(), 15);
    let mut valid = 0;
    let mut invalid = 0;
    for case in cases {
        let pk =
            ml_dsa_65::PublicKey::try_from_bytes(bytes(case, "pk").try_into().unwrap()).unwrap();
        let signature = bytes(case, "signature").try_into().unwrap();
        let expected = case["testPassed"].as_bool().unwrap();
        if expected {
            valid += 1;
        } else {
            invalid += 1;
        }
        assert_eq!(
            pk.verify(&bytes(case, "message"), &signature, &bytes(case, "context")),
            expected,
            "tcId {}: {}",
            case["tcId"],
            case["reason"]
        );
    }
    assert!(valid > 0 && invalid > 0);
}
