use behemoth::application::AppServices;
use behemoth::infrastructure::turso::TursoStore;
use behemoth::interfaces::http::{build_router, AppState};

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

    let store = TursoStore::open(&db_path)
        .await
        .unwrap_or_else(|e| panic!("failed to open turso db at {db_path}: {e}"));
    let services = AppServices::new(store);
    let app = build_router(AppState { services });

    let listener = tokio::net::TcpListener::bind(&bind)
        .await
        .unwrap_or_else(|e| panic!("Failed to bind {bind}: {e}"));

    tracing::info!("behemoth listening on http://{bind} (db={db_path})");
    axum::serve(listener, app)
        .await
        .expect("Server failed");
}
