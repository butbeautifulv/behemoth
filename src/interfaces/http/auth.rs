use axum::extract::Request;
use axum::http::{header, Method, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::Json;

use super::error::ErrorBody;

#[derive(Clone, Debug, Default)]
pub struct AuthConfig {
    /// When set, mutating methods require `Authorization: Bearer <key>`.
    pub api_key: Option<String>,
    /// When true (and api_key set), non-public GETs also require Bearer.
    pub require_auth_read: bool,
}

impl AuthConfig {
    pub fn from_env() -> Self {
        let api_key = std::env::var("BEHEMOTH_API_KEY")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let require_auth_read = std::env::var("BEHEMOTH_REQUIRE_AUTH_READ")
            .map(|v| matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
            .unwrap_or(false);
        Self {
            api_key,
            require_auth_read,
        }
    }

    pub fn warn_if_open_bind(bind: &str) {
        let open_bind = bind.starts_with("0.0.0.0") || bind.starts_with("[::]");
        if open_bind {
            tracing::warn!(
                "BEHEMOTH_API_KEY is unset while binding {bind}; mutating APIs are open"
            );
        }
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn bearer_matches(header_val: Option<&str>, expected: &str) -> bool {
    let Some(raw) = header_val else {
        return false;
    };
    let raw = raw.trim();
    let token = raw
        .strip_prefix("Bearer ")
        .or_else(|| raw.strip_prefix("bearer "))
        .unwrap_or("")
        .trim();
    constant_time_eq(token.as_bytes(), expected.as_bytes())
}

fn is_always_public(method: &Method, path: &str) -> bool {
    if method != Method::GET {
        return false;
    }
    path == "/health"
        || path == "/ready"
        || path == "/metrics"
        || path == "/version"
        || path == "/agents"
        || path == "/agents.md"
        || path == "/ui"
        || path == "/ui/"
        || path.starts_with("/ui/")
        || path.starts_with("/static/")
}

fn is_mutating(method: &Method) -> bool {
    matches!(
        *method,
        Method::POST | Method::PUT | Method::PATCH | Method::DELETE
    )
}

fn unauthorized() -> Response {
    (
        StatusCode::UNAUTHORIZED,
        Json(ErrorBody {
            error: "unauthorized: Bearer API key required".into(),
        }),
    )
        .into_response()
}

pub async fn auth_middleware(
    axum::extract::State(auth): axum::extract::State<AuthConfig>,
    req: Request,
    next: Next,
) -> Response {
    let Some(expected) = auth.api_key.as_deref() else {
        return next.run(req).await;
    };

    let method = req.method().clone();
    let path = req.uri().path().to_string();

    if is_always_public(&method, &path) {
        return next.run(req).await;
    }

    let needs_auth = is_mutating(&method) || auth.require_auth_read;
    if !needs_auth {
        return next.run(req).await;
    }

    let header = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok());
    if bearer_matches(header, expected) {
        return next.run(req).await;
    }
    unauthorized()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn constant_time_eq_ok() {
        assert!(constant_time_eq(b"abc", b"abc"));
        assert!(!constant_time_eq(b"abc", b"abd"));
        assert!(!constant_time_eq(b"abc", b"ab"));
    }

    #[test]
    fn bearer_parse() {
        assert!(bearer_matches(Some("Bearer secret"), "secret"));
        assert!(bearer_matches(Some("bearer secret"), "secret"));
        assert!(!bearer_matches(Some("Bearer wrong"), "secret"));
        assert!(!bearer_matches(None, "secret"));
        assert!(!bearer_matches(Some("Token secret"), "secret"));
    }

    #[test]
    fn public_paths() {
        assert!(is_always_public(&Method::GET, "/health"));
        assert!(is_always_public(&Method::GET, "/version"));
        assert!(is_always_public(&Method::GET, "/agents"));
        assert!(is_always_public(&Method::GET, "/agents.md"));
        assert!(is_always_public(&Method::GET, "/ui/e/1"));
        assert!(is_always_public(&Method::GET, "/static/home.html"));
        assert!(!is_always_public(&Method::POST, "/health"));
        assert!(!is_always_public(&Method::GET, "/engagements"));
    }
}
