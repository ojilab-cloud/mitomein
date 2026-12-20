use mitomein_github_app::github_app::{Manifest, OrgLogin};
use serde_json::{Value, json};

fn parse(value: Value) -> bool {
    Manifest::parse(&serde_json::to_vec(&value).unwrap()).is_ok()
}

#[test]
fn organization_format_is_bounded_ascii_and_starts_alphanumeric() {
    for org in ["a", "OJILab-cloud", "a-", &"a".repeat(39)] {
        assert_eq!(OrgLogin::parse(org).unwrap().as_str(), org);
    }
    for org in ["", "-org", "org/name", "org.name", "組織", &"a".repeat(40)] {
        assert!(OrgLogin::parse(org).is_err());
    }
}

#[test]
fn manifest_preserves_values_and_only_inserts_redirect() {
    let input = json!({
        "name": "test <script>&\"'", "url": "not URL validated by CLI",
        "description": "description", "public": false,
        "callback_urls": ["https://example.test/one", "https://example.test/two"],
        "setup_url": "https://example.test", "request_oauth_on_install": false,
        "setup_on_update": true,
        "hook_attributes": {"url": "https://example.test/webhook", "active": true},
        "default_permissions": {"metadata": "read", "contents": "read", "custom": "admin"},
        "default_events": ["issues"]
    });
    let manifest = Manifest::parse(&serde_json::to_vec(&input).unwrap()).unwrap();
    assert_eq!(
        manifest.default_permissions(),
        input["default_permissions"].as_object().unwrap()
    );
    let mut expected = input;
    expected["redirect_url"] = json!("http://127.0.0.1:47823/token/callback");
    assert_eq!(
        serde_json::from_str::<Value>(
            &manifest.form_value("http://127.0.0.1:47823/token/callback")
        )
        .unwrap(),
        expected
    );
    let minimal = Manifest::parse(br#"{"name":"x","url":"x"}"#).unwrap();
    assert!(minimal.default_permissions().is_empty());
}

#[test]
fn rejects_unknown_keys_redirect_types_and_excessive_callbacks() {
    for (key, value) in [
        ("unknown", json!(true)),
        ("redirect_url", json!("http://localhost")),
        ("name", json!(null)),
        ("url", json!(1)),
        ("description", json!([])),
        ("setup_url", json!(false)),
        ("public", json!("false")),
        ("request_oauth_on_install", json!(1)),
        ("setup_on_update", json!(null)),
        ("default_events", json!([1])),
        ("callback_urls", json!("x")),
        ("callback_urls", json!(vec!["x"; 11])),
        ("default_permissions", json!({"contents": "owner"})),
        ("default_permissions", json!({"contents": false})),
        ("default_permissions", json!([])),
        ("hook_attributes", json!({"active": false})),
        ("hook_attributes", json!({"url": "x", "unknown": true})),
        ("hook_attributes", json!({"url": "x", "active": "true"})),
        ("hook_attributes", json!({"url": null})),
        ("hook_attributes", json!(null)),
    ] {
        let mut input = json!({"name": "x", "url": "x"});
        input[key] = value;
        assert!(!parse(input), "accepted {key}");
    }
    for input in [
        json!({}),
        json!({"name": "x"}),
        json!({"url": "x"}),
        json!([]),
        json!(null),
    ] {
        assert!(!parse(input));
    }
    assert!(parse(
        json!({"name":"x", "url":"x", "callback_urls":vec!["x"; 10]})
    ));
    assert!(Manifest::parse(b"not JSON").is_err());
    assert!(Manifest::parse(&[b' '; 65537]).is_err());
}

#[test]
fn size_limit_includes_whitespace_and_accepts_exactly_64_kib() {
    let mut input = br#"{"name":"x","url":"x"}"#.to_vec();
    input.resize(65536, b' ');
    assert!(Manifest::parse(&input).is_ok());
    input.push(b' ');
    assert!(Manifest::parse(&input).is_err());
}
