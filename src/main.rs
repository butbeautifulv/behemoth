use behemoth::application::AppServices;
use behemoth::infrastructure::turso::TursoStore;
use behemoth::interfaces::http::{build_router, AuthConfig, AppState, MetricsRegistry};

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "behemoth=info,tower_http=info".into()),
        )
        .init();

    let db_path = std::env::var("BEHEMOTH_DB").unwrap_or_else(|_| "./data/behemoth.db".into());
    let bind = std::env::var("BEHEMOTH_BIND").unwrap_or_else(|_| "127.0.0.1:3000".into());
    let auth = AuthConfig::from_env();
    if auth.api_key.is_none() {
        AuthConfig::warn_if_open_bind(&bind);
    }
    let roe_hard_gates = std::env::var("BEHEMOTH_ROE_HARD_GATES")
        .map(|v| matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
        .unwrap_or(false);

    let store = TursoStore::open(&db_path)
        .await
        .unwrap_or_else(|e| panic!("failed to open turso db at {db_path}: {e}"));
    let services = AppServices::new(store).with_roe_hard_gates(roe_hard_gates);
    let app = build_router(AppState {
        services,
        auth,
        metrics: MetricsRegistry::new(),
    });

    let listener = tokio::net::TcpListener::bind(&bind)
        .await
        .unwrap_or_else(|e| panic!("Failed to bind {bind}: {e}"));

    tracing::info!(
        "behemoth listening on http://{bind} (db={db_path}, roe_hard_gates={roe_hard_gates})"
    );
    axum::serve(listener, app)
        .await
        .expect("Server failed");
}
