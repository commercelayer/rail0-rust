mod common;

use common::{client, key, vectors};
use rail0::*;
use serde_json::{json, Value};

#[test]
fn message_matches_the_typescript_sdk() {
    let v = vectors();
    let build = |statement| {
        build_siwe_message(&SiweMessage {
            domain: "api.rail0.xyz",
            address: v["address"].as_str().unwrap(),
            uri: "http://api.rail0.xyz",
            chain_id: 1,
            nonce: "abc12345",
            statement,
            issued_at: Some("2026-01-01T00:00:00Z"),
        })
    };
    assert_eq!(build(""), v["siwe"]["plain"]);
    assert_eq!(build(LOGIN_STATEMENT), v["siwe"]["login"]);
}

async fn nonces(server: &mut mockito::Server) {
    let body = json!({"nonce": "abc12345", "expires_at": "2026-01-01T00:05:00Z"});
    server
        .mock("POST", "/auth/nonces")
        .with_body(body.to_string())
        .create_async()
        .await;
}

/// Whether a request carries a proof signed by the test key, with these lines in its message.
fn proves(request: &mockito::Request, lines: &[&str]) -> bool {
    let body: Value = serde_json::from_slice(request.body().unwrap()).unwrap();
    let message = body["message"].as_str().unwrap();
    let sent: Vec<_> = message.split('\n').collect();
    lines.iter().all(|line| sent.contains(line))
        && body["signature"] == personal_sign(&key(), message).unwrap()
}

#[tokio::test]
async fn login_installs_the_token() {
    let mut server = mockito::Server::new_async().await;
    nonces(&mut server).await;
    let session = json!({"token": "jwt", "address": "0x", "account_id": null, "expires_at": "x"});
    let auth = server
        .mock("POST", "/auth")
        .match_request(|request| {
            proves(
                request,
                &[
                    // The host alone in the domain, the port only in the URI.
                    "localhost wants you to sign in with your Ethereum account:",
                    LOGIN_STATEMENT,
                    "URI: http://localhost:3000",
                    "Chain ID: 84532",
                ],
            )
        })
        .with_body(session.to_string())
        .create_async()
        .await;
    let next = server
        .mock("GET", "/tokens")
        .match_header("authorization", "Bearer jwt")
        .with_body("[]")
        .create_async()
        .await;

    let c = client(&server.url());
    let session = c.auth.login(&key(), "localhost:3000", 84532).await.unwrap();
    assert_eq!(session.account_id, None);
    c.tokens.list(&Default::default()).await.unwrap();
    auth.assert_async().await;
    next.assert_async().await;
}

#[tokio::test]
async fn a_failed_verify_keeps_the_current_token() {
    let mut server = mockito::Server::new_async().await;
    let route = server
        .mock("POST", "/auth")
        .match_header("authorization", "Bearer old")
        .with_status(401)
        .with_body(r#"{"code": "invalid_nonce"}"#)
        .expect(2)
        .create_async()
        .await;
    let c = client(&server.url());
    c.set_auth_token(Some("old"));
    for _ in 0..2 {
        let error = c.auth.verify("m", "s").await.unwrap_err();
        assert_eq!(error.code(), Some("invalid_nonce"));
    }
    route.assert_async().await;
}

#[tokio::test]
async fn other_proofs_have_their_own_statement() {
    let mut server = mockito::Server::new_async().await;
    nonces(&mut server).await;
    let route = server
        .mock("POST", "/auth/revoke_all")
        .match_request(|request| proves(request, &[REVOKE_ALL_STATEMENT]))
        .with_body(r#"{"revoked_all": true, "cutoff_at": "x"}"#)
        .create_async()
        .await;
    let c = client(&server.url());
    let proof = c
        .auth
        .prove_address(&key(), "api.rail0.xyz", 1)
        .await
        .unwrap();
    assert!(proof.message.contains(WALLET_LINK_STATEMENT));
    assert!(
        c.auth
            .revoke_all(&key(), "api.rail0.xyz", 1)
            .await
            .unwrap()
            .revoked_all
    );
    route.assert_async().await;
}

#[tokio::test]
async fn an_answer_without_a_token_keeps_the_current_one() {
    for body in [
        r#"{"address": "0x"}"#,
        r#"{"token": null}"#,
        r#"{"token": ""}"#,
        r#"["jwt"]"#,
    ] {
        let mut server = mockito::Server::new_async().await;
        for route in ["/auth", "/claim"] {
            server
                .mock("POST", route)
                .with_body(body)
                .create_async()
                .await;
        }
        let next = server
            .mock("GET", "/tokens")
            .match_header("authorization", "Bearer old")
            .with_body("[]")
            .create_async()
            .await;
        let c = client(&server.url());
        c.set_auth_token(Some("old"));
        for error in [
            c.auth.verify("m", "s").await.unwrap_err(),
            c.auth.claim(&Default::default()).await.unwrap_err(),
        ] {
            let unexpected = matches!(error, Rail0Error::UnexpectedResponse { .. });
            assert!(unexpected, "{body}: {error}");
        }
        c.tokens.list(&Default::default()).await.unwrap();
        next.assert_async().await;
    }
}

#[tokio::test]
async fn signup_is_sent_without_the_session() {
    let mut server = mockito::Server::new_async().await;
    let params = SignupRequest {
        name: "Shop".into(),
        email: "a@b.c".into(),
        address: "0xa".into(),
    };
    let route = server
        .mock("POST", "/signup")
        .match_header("authorization", mockito::Matcher::Missing)
        .match_header("x-a", "1")
        .match_body(mockito::Matcher::Json(json!(params)))
        .with_status(202)
        .with_body(r#"{"status": "check_your_email"}"#)
        .expect(2)
        .create_async()
        .await;
    // The caller's own header, and the session's: neither may turn the sign-up into an invite.
    let c = Rail0Client::new(ClientOptions {
        headers: [("AUTHORIZATION", "Bearer own"), ("X-A", "1")]
            .map(|(k, v)| (k.into(), v.into()))
            .into(),
        ..common::options(&server.url())
    });
    for token in [None, Some("operator")] {
        if token.is_some() {
            c.set_auth_token(token);
        }
        let result = c.auth.signup(&params).await.unwrap();
        assert_eq!(result.status, "check_your_email");
    }
    route.assert_async().await;
}

#[tokio::test]
async fn claim_with_key_installs_the_session() {
    assert_eq!(
        CLAIM_STATEMENT,
        "Claim this RAIL0 merchant account with this wallet"
    );
    let mut server = mockito::Server::new_async().await;
    nonces(&mut server).await;
    let claim = server
        .mock("POST", "/claim")
        .match_header("authorization", mockito::Matcher::Missing)
        .match_request(|request| {
            let body: Value = serde_json::from_slice(request.body().unwrap()).unwrap();
            proves(request, &[CLAIM_STATEMENT, "Chain ID: 1"])
                && body["token"] == "link"
                && body["terms_version"] == "2026-01"
                && body.as_object().unwrap().len() == 4
        })
        .with_status(201)
        .with_body(r#"{"token": "jwt", "account_id": "a"}"#)
        .create_async()
        .await;
    let next = server
        .mock("GET", "/tokens")
        .match_header("authorization", "Bearer jwt")
        .with_body("[]")
        .create_async()
        .await;
    let c = client(&server.url());
    c.set_auth_token(Some("old"));
    let session = c
        .auth
        .claim_with_key(&key(), "api.rail0.xyz", 1, "link", "2026-01")
        .await
        .unwrap();
    assert_eq!(session.account_id.as_deref(), Some("a"));
    c.tokens.list(&Default::default()).await.unwrap();
    claim.assert_async().await;
    next.assert_async().await;
}
