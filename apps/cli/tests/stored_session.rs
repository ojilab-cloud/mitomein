use mitomein::{
    broker::{BrokerOrigin, Id},
    stored_session::*,
};
use mitomein_httpsig::SessionKey;
use zeroize::Zeroizing;

fn binding() -> Binding {
    Binding::new(
        BrokerOrigin::parse("https://broker.test").unwrap(),
        b"synthetic PEM",
    )
    .unwrap()
}
fn record(expiry: u64, workload: &str, human: &str) -> Result<SessionRecord, InvalidRecord> {
    SessionRecord::new(
        Zeroizing::new([7; 32]),
        binding(),
        expiry,
        Id::parse(&SessionKey::from_seed([7; 32]).key_id()).unwrap(),
        workload.into(),
        human.into(),
    )
}
#[test]
fn roundtrip_restores_key_metadata_and_exact_binding() {
    let record = record(200, "workload", "human").unwrap();
    assert!(!record.is_expired(199));
    assert!(record.is_expired(200));
    assert!(record.is_expired(201));
    let encoded = record.encode();
    assert!(encoded.len() <= MAX_RECORD_BYTES);
    assert_eq!(&encoded[..5], b"MTMS\x01");
    let decoded = SessionRecord::decode(&encoded).unwrap();
    assert_eq!(decoded.expires_at(), 200);
    assert_eq!(decoded.workload_session_id(), "workload");
    assert_eq!(decoded.human_session_id(), "human");
    assert!(decoded.binding().matches(&binding()));
    assert_eq!(
        decoded.key_thumbprint().as_str(),
        SessionKey::from_seed([7; 32]).key_id()
    );
    let restored = decoded.restore();
    assert_eq!(restored.key.key_id(), restored.key_thumbprint.as_str());
    assert_eq!(restored.workload_session_id, "workload");
    assert_eq!(restored.human_session_id, "human");
    assert_eq!(restored.expires_at, 200);
    assert!(restored.binding.matches(&binding()));
}
#[test]
fn every_truncation_trailing_data_and_oversized_input_is_rejected() {
    let bytes = record(200, "w", "h").unwrap().encode();
    for end in 0..bytes.len() {
        assert!(
            SessionRecord::decode(&bytes[..end]).is_err(),
            "length {end}"
        );
    }
    let mut extra = bytes.clone();
    extra.push(0);
    assert!(SessionRecord::decode(&extra).is_err());
    assert!(SessionRecord::decode(&vec![0; MAX_RECORD_BYTES + 1]).is_err());
}
#[test]
fn fields_are_validated_and_key_is_bound_to_seed() {
    let original = record(200, "w", "h").unwrap().encode();
    // Magic, version, seed, thumbprint, lengths, ID text, origin length and scheme.
    for (index, value) in [
        (0, b'X'),
        (4, 2),
        (5, 8),
        (45, b'!'),
        (45, b'A'),
        (88, 0),
        (89, b'\n'),
        (90, 129),
        (91, 0xff),
        (92, 9),
        (93, 0),
        (94, b'x'),
    ] {
        let mut bytes = original.clone();
        bytes[index] = value;
        assert!(SessionRecord::decode(&bytes).is_err(), "index {index}");
    }
    for expiry in [0, 9_007_199_254_740_992, u64::MAX] {
        assert!(record(expiry, "w", "h").is_err());
        let mut bytes = original.clone();
        bytes[37..45].copy_from_slice(&expiry.to_be_bytes());
        assert!(SessionRecord::decode(&bytes).is_err());
    }
    for expiry in [1, 9_007_199_254_740_991] {
        let bytes = record(expiry, "w", "h").unwrap().encode();
        assert_eq!(SessionRecord::decode(&bytes).unwrap().expires_at(), expiry);
    }
    for bad in ["", "\n", "é", &"x".repeat(129)] {
        assert!(record(200, bad, "h").is_err());
        assert!(record(200, "w", bad).is_err());
    }
    for id in [" ".to_owned(), "~".repeat(128)] {
        let bytes = record(200, &id, &id).unwrap().encode();
        let decoded = SessionRecord::decode(&bytes).unwrap();
        assert_eq!(decoded.workload_session_id(), id);
        assert_eq!(decoded.human_session_id(), id);
    }
    assert!(
        SessionRecord::new(
            Zeroizing::new([8; 32]),
            binding(),
            200,
            Id::parse(&SessionKey::from_seed([7; 32]).key_id()).unwrap(),
            "w".into(),
            "h".into()
        )
        .is_err()
    );
}
#[test]
fn binding_compares_exact_origin_and_pem_contents_not_paths() {
    let same = Binding::new(
        BrokerOrigin::parse("https://broker.test").unwrap(),
        b"synthetic PEM",
    )
    .unwrap();
    let changed_pem = Binding::new(
        BrokerOrigin::parse("https://broker.test").unwrap(),
        b"synthetic PEm",
    )
    .unwrap();
    let changed_origin = Binding::new(
        BrokerOrigin::parse("https://other.test").unwrap(),
        b"synthetic PEM",
    )
    .unwrap();
    assert!(binding().matches(&same));
    assert!(!binding().matches(&changed_pem));
    assert!(!binding().matches(&changed_origin));
    assert_eq!(binding().origin().as_str(), "https://broker.test");
    // Exercise the exact maximum origin length through encode/decode.
    let origin = format!("https://{}", "a".repeat(2040));
    let b = Binding::new(BrokerOrigin::parse(&origin).unwrap(), b"pem").unwrap();
    let r = SessionRecord::new(
        Zeroizing::new([7; 32]),
        b,
        1,
        Id::parse(&SessionKey::from_seed([7; 32]).key_id()).unwrap(),
        "w".into(),
        "h".into(),
    )
    .unwrap();
    assert_eq!(
        SessionRecord::decode(&r.encode())
            .unwrap()
            .binding()
            .origin()
            .as_str(),
        origin
    );
    assert!(Binding::new(BrokerOrigin::parse(&(origin + "a")).unwrap(), b"pem").is_err());
}
#[test]
fn errors_do_not_expose_input_or_seed() {
    let err = SessionRecord::decode(b"synthetic-secret-sentinel")
        .err()
        .unwrap();
    assert_eq!(format!("{err:?}"), "InvalidRecord");
    assert_eq!(err.to_string(), "invalid stored session");
    // SessionRecord, StoredSession and Binding intentionally do not implement Debug.
}
