mod common;

use axum::body::Body;
use behemoth::application::AppServices;
use behemoth::interfaces::http::{build_router, AuthConfig, AppState, MetricsRegistry};
use http::{Request, StatusCode};
use http_body_util::BodyExt;
use tower::ServiceExt;

async fn app(api_key: Option<&str>, require_read: bool) -> axum::Router {
    let store = common::memory_store().await;
    let services = AppServices::new(store);
    build_router(AppState {
        services,
        auth: AuthConfig {
            api_key: api_key.map(|s| s.to_string()),
            require_auth_read: require_read,
        },
        metrics: MetricsRegistry::new(),
    })
}

async fn status(app: axum::Router, req: Request<Body>) -> (StatusCode, String) {
    let res = app.oneshot(req).await.expect("oneshot");
    let status = res.status();
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    (status, String::from_utf8_lossy(&bytes).into_owned())
}

#[tokio::test]
async fn open_mode_allows_post_without_key() {
    let app = app(None, false).await;
    let (st, _) = status(
        app,
        Request::builder()
            .method("POST")
            .uri("/engagements")
            .header("content-type", "application/json")
            .body(Body::from(
                r#"{"name":"t","type":"network_pentest","roe_json":{},"scope_json":{}}"#,
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
}

#[tokio::test]
async fn key_required_for_post_without_bearer() {
    let app = app(Some("secret"), false).await;
    let (st, body) = status(
        app,
        Request::builder()
            .method("POST")
            .uri("/engagements")
            .header("content-type", "application/json")
            .body(Body::from(
                r#"{"name":"t","type":"network_pentest","roe_json":{},"scope_json":{}}"#,
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    assert!(body.contains("unauthorized"));
}

#[tokio::test]
async fn key_allows_post_with_bearer() {
    let app = app(Some("secret"), false).await;
    let (st, _) = status(
        app,
        Request::builder()
            .method("POST")
            .uri("/engagements")
            .header("content-type", "application/json")
            .header("authorization", "Bearer secret")
            .body(Body::from(
                r#"{"name":"t","type":"network_pentest","roe_json":{},"scope_json":{}}"#,
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
}

#[tokio::test]
async fn ui_and_health_public_with_key() {
    let app = app(Some("secret"), true).await;
    let (st, body) = status(
        app.clone(),
        Request::builder()
            .uri("/health")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(body, "ok");

    let (st, _) = status(app, Request::builder().uri("/ui").body(Body::empty()).unwrap()).await;
    assert_eq!(st, StatusCode::OK);
}

#[tokio::test]
async fn require_auth_read_gates_get_api() {
    let app = app(Some("secret"), true).await;
    let (st, _) = status(
        app.clone(),
        Request::builder()
            .uri("/engagements")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    let (st, _) = status(
        app,
        Request::builder()
            .uri("/engagements")
            .header("authorization", "Bearer secret")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
}

#[tokio::test]
async fn metrics_and_version_public() {
    let app = app(Some("secret"), true).await;
    let (st, body) = status(
        app.clone(),
        Request::builder()
            .uri("/metrics")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(body.contains("behemoth_http_") || body.contains("# HELP"));

    let (st, body) = status(
        app,
        Request::builder()
            .uri("/version")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(body.contains("behemoth"));
    assert!(body.contains("agents_sha256"));
}

#[tokio::test]
async fn agents_playbook_public_under_require_auth_read() {
    let app = app(Some("secret"), true).await;
    let (st, body) = status(
        app.clone(),
        Request::builder()
            .uri("/agents.md")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(body.contains("Hard rules"), "{body}");

    let (st, body) = status(
        app,
        Request::builder()
            .uri("/agents")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(body.contains("content_sha256"));
    assert!(body.contains("markdown"));
}
