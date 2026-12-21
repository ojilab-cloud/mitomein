use mitomein::{
    broker::transport::*,
    exec::{Credential, Revocation},
    flow::ProviderRevoker,
    github::GithubRevoker,
};
use zeroize::Zeroizing;
const TOKEN: &str = "synthetic-private-revocation-token";
struct Fake {
    result: Result<u16, TransportError>,
    calls: usize,
}
impl Transport for Fake {
    fn send(&mut self, request: &HttpRequest) -> Result<HttpResponse, TransportError> {
        self.calls += 1;
        assert_eq!(request.method, Method::Delete);
        assert_eq!(request.url, "https://api.github.com/installation/token");
        assert!(request.body.is_none());
        assert_eq!(
            request.headers,
            vec![
                ("Authorization".into(), format!("Bearer {TOKEN}")),
                ("Accept".into(), "application/vnd.github+json".into()),
                ("X-GitHub-Api-Version".into(), "2022-11-28".into()),
            ]
        );
        self.result.map(|status| HttpResponse {
            status,
            content_type: None,
            retry_after_seconds: None,
            body: Zeroizing::new(TOKEN.as_bytes().to_vec()),
        })
    }
}
impl Transport for &mut Fake {
    fn send(&mut self, request: &HttpRequest) -> Result<HttpResponse, TransportError> {
        (**self).send(request)
    }
}
#[test]
fn exact_request_once_and_all_outcome_classes_without_secret_diagnostics() {
    for (result, expected) in [
        (Ok(204), Revocation::Confirmed),
        (Ok(200), Revocation::Unknown),
        (Ok(301), Revocation::Unknown),
        (Ok(401), Revocation::Failed),
        (Ok(403), Revocation::Failed),
        (Ok(404), Revocation::Failed),
        (Ok(422), Revocation::Failed),
        (Ok(429), Revocation::Failed),
        (Ok(500), Revocation::Unknown),
        (Ok(502), Revocation::Unknown),
        (Err(TransportError::NotSent), Revocation::Failed),
        (Err(TransportError::Lost), Revocation::Unknown),
    ] {
        let mut fake = Fake { result, calls: 0 };
        let credential = Credential::new(TOKEN).unwrap();
        let observed = GithubRevoker::new(&mut fake).revoke(&credential);
        assert_eq!(observed, expected);
        assert_eq!(fake.calls, 1);
        assert!(!format!("{credential:?} {observed:?} {result:?}").contains(TOKEN));
    }
}
#[test]
fn invalid_header_tokens_are_not_sent() {
    let mut values = vec![
        "bad\r\nheader".into(),
        "bad\ttoken".into(),
        "bad token".into(),
        "bad\u{7f}token".into(),
        "日本語".into(),
    ];
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStringExt;
        values.push(std::ffi::OsString::from_vec(vec![0xff]));
    }
    for value in values {
        let mut fake = Fake {
            result: Ok(204),
            calls: 0,
        };
        assert_eq!(
            GithubRevoker::new(&mut fake).revoke(&Credential::new(value).unwrap()),
            Revocation::Failed
        );
        assert_eq!(fake.calls, 0);
    }
}
