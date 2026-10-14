//! Canonical AGENTS.md embedded at compile time (playbook ≡ image).

use std::sync::OnceLock;

use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use sha2::{Digest, Sha256};

pub const AGENTS_MD: &str = include_str!("../../../AGENTS.md");

pub fn agents_sha256() -> &'static str {
    static HASH: OnceLock<String> = OnceLock::new();
    HASH.get_or_init(|| {
        let digest = Sha256::digest(AGENTS_MD.as_bytes());
        digest.iter().map(|b| format!("{b:02x}")).collect()
    })
}

pub fn agents_json() -> serde_json::Value {
    serde_json::json!({
        "name": "behemoth",
        "version": env!("CARGO_PKG_VERSION"),
        "git_sha": std::env::var("BEHEMOTH_GIT_SHA").ok(),
        "content_sha256": agents_sha256(),
        "links": "repo-relative",
        "markdown": AGENTS_MD,
    })
}

fn etag_header() -> HeaderValue {
    HeaderValue::from_str(&format!("\"{}\"", agents_sha256()))
        .unwrap_or_else(|_| HeaderValue::from_static("\"0\""))
}

fn if_none_match_hits(headers: &HeaderMap) -> bool {
    let Some(raw) = headers.get(header::IF_NONE_MATCH).and_then(|v| v.to_str().ok()) else {
        return false;
    };
    let want = agents_sha256();
    raw.split(',')
        .map(str::trim)
        .any(|t| t == "*" || t.trim_matches('"') == want)
}

pub fn agents_md_response(headers: &HeaderMap) -> Response {
    if if_none_match_hits(headers) {
        let mut res = StatusCode::NOT_MODIFIED.into_response();
        res.headers_mut().insert(header::ETAG, etag_header());
        return res;
    }
    let mut res = AGENTS_MD.into_response();
    *res.status_mut() = StatusCode::OK;
    res.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/markdown; charset=utf-8"),
    );
    res.headers_mut().insert(header::ETAG, etag_header());
    res.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=60"),
    );
    res
}

pub fn agents_json_response(headers: &HeaderMap) -> Response {
    if if_none_match_hits(headers) {
        let mut res = StatusCode::NOT_MODIFIED.into_response();
        res.headers_mut().insert(header::ETAG, etag_header());
        return res;
    }
    let mut res = Json(agents_json()).into_response();
    res.headers_mut().insert(header::ETAG, etag_header());
    res.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=60"),
    );
    res
}
