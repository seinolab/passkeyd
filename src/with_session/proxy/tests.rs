use super::*;
use axum::{body::to_bytes, http::Request};
use hyper::service::service_fn;

#[tokio::test]
async fn forwards_post_over_unix_without_basic_credentials() {
    let (client, server) = UnixStream::pair().unwrap();
    let mock = service_fn(
        |request: hyper::Request<hyper::body::Incoming>| async move {
            assert_eq!(request.method(), "POST");
            assert_eq!(request.uri(), "/_action?service=test");
            assert!(!request.headers().contains_key(header::AUTHORIZATION));
            assert_eq!(request.headers()[header::HOST], "testapp.example.com:9443");
            assert_eq!(request.headers()["remote-user"], "alice");
            assert!(!request.headers().contains_key("x-authenticated-user"));
            assert!(!request.headers().contains_key("x-hop"));
            assert_eq!(
                to_bytes(Body::new(request.into_body()), 1024)
                    .await
                    .unwrap(),
                "action=restart"
            );
            Ok::<_, std::convert::Infallible>(hyper::Response::new(Body::from("Upstream response")))
        },
    );
    tokio::spawn(async move {
        let _ = hyper::server::conn::http1::Builder::new()
            .serve_connection(TokioIo::new(server), mock)
            .await;
    });
    let upstream = Upstream {
        path: PathBuf::from("/unused"),
    };
    let mut request = Request::post("/_action?service=test")
        .header(header::AUTHORIZATION, "Basic client")
        .header("remote-user", "attacker")
        .header("x-authenticated-user", "attacker")
        .header(header::CONNECTION, "x-hop")
        .header("x-hop", "discard")
        .body(Body::from("action=restart"))
        .unwrap();
    let origin = Origin::parse("https://testapp.example.com:9443").unwrap();
    Upstream::prepare_headers(request.headers_mut(), "alice", &origin).unwrap();
    let response = upstream.exchange(client, request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        to_bytes(Body::new(response.into_body()), 1024)
            .await
            .unwrap(),
        "Upstream response"
    );
}
