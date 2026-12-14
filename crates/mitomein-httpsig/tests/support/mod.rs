use mitomein_httpsig::{Request, SessionKey, SigningMode};
use serde_json::{Value, json};

/// Only public, deliberately fixed test seeds belong in generated fixtures.
pub fn fixtures() -> String {
    let seed = [0x42; 32];
    let key = SessionKey::from_seed(seed);
    let mut cases = Vec::new();
    for (name, method, body) in [
        ("get", "GET", None),
        ("post", "POST", Some("{\"purpose\":\"fixture\"}")),
        ("post-empty", "POST", Some("")),
    ] {
        let request = Request {
            method,
            target_uri: "https://broker.example/v1/session?check=1",
            body: body.map(str::as_bytes),
            created: 1_800_000_000,
            expires: 1_800_000_060,
            nonce: "fixture-nonce-1",
        };
        let signed = key
            .sign_request(&request, SigningMode::Deterministic)
            .unwrap();
        cases.push(json!({
            "name": name, "valid": true, "method": method,
            "targetUri": request.target_uri, "body": body,
            "created": request.created, "expires": request.expires, "nonce": request.nonce,
            "keyId": key.key_id(), "signatureInput": signed.signature_input,
            "signatureBase": signed.signature_base, "signature": signed.signature,
            "contentDigest": signed.content_digest,
        }));
    }
    let original = cases[1].clone();
    for mutation in ["method", "target-uri", "body", "signature", "keyid", "alg"] {
        let mut case = original.clone();
        case["name"] = json!(format!("reject-{mutation}"));
        case["valid"] = json!(false);
        case["mutation"] = json!(mutation);
        match mutation {
            "method" => {
                case["method"] = json!("PUT");
                case["signatureBase"] = json!(
                    case["signatureBase"]
                        .as_str()
                        .unwrap()
                        .replacen("POST", "PUT", 1)
                );
            }
            "target-uri" => {
                case["targetUri"] = json!("https://other.example/v1/session?check=1");
                case["signatureBase"] = json!(
                    case["signatureBase"]
                        .as_str()
                        .unwrap()
                        .replace("broker.example", "other.example")
                );
            }
            "body" => {
                case["body"] = json!("{\"purpose\":\"tampered\"}");
            }
            "signature" => {
                let sig = case["signature"].as_str().unwrap();
                let replacement = if &sig[6..7] == "A" { "B" } else { "A" };
                case["signature"] = json!(format!("{}{}{}", &sig[..6], replacement, &sig[7..]));
            }
            "keyid" | "alg" => {
                let (from, to) = if mutation == "keyid" {
                    (key.key_id(), "wrong-key".to_owned())
                } else {
                    ("ml-dsa-65".to_owned(), "ecdsa-p384-sha384".to_owned())
                };
                for field in ["signatureInput", "signatureBase"] {
                    case[field] = json!(case[field].as_str().unwrap().replace(&from, &to));
                }
                if mutation == "keyid" {
                    case["keyId"] = json!(to);
                }
            }
            _ => unreachable!(),
        }
        cases.push(case);
    }
    let jwk: Value = serde_json::from_str(&key.public_jwk()).unwrap();
    let document = json!({
        "version": 1, "seedHex": hex::encode(seed), "publicJwk": jwk,
        "keyId": key.key_id(), "cases": cases,
    });
    format!("{}\n", serde_json::to_string_pretty(&document).unwrap())
}
