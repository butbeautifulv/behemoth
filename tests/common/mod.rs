use behemoth::infrastructure::turso::TursoStore;

pub async fn memory_store() -> TursoStore {
    TursoStore::open(":memory:")
        .await
        .expect("open :memory: turso")
}
