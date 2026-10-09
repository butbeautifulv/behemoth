use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;

use crate::application::AppServices;
use crate::domain::attack::{CreateTactic, CreateTechnique, TacticPayload, TechniquePayload};
use crate::domain::diamond::DiamondEventPayload;
use crate::domain::approach::{DeadEndRequest, ForkApproach};
use crate::domain::engagement::{CreateEngagement, CreateVector, PatchEngagement};
use crate::domain::kill_chain::PhasePayload;
use crate::domain::ledger::{AdvanceRequest, AppendAction, AppendFinding};
use crate::interfaces::http::ApiError;

#[derive(Clone)]
pub struct AppState {
    pub services: AppServices,
}

pub fn build_router(state: AppState) -> Router {
    Router::new()
        .route("/health", get(health))
        .route("/ready", get(ready))
        .route(
            "/kill-chain/phases",
            get(list_phases).post(create_phase),
        )
        .route(
            "/kill-chain/phases/{id}",
            get(get_phase)
                .put(update_phase)
                .delete(delete_phase),
        )
        .route("/attack/tactics", get(list_tactics).post(create_tactic))
        .route(
            "/attack/tactics/{tactic_id}",
            get(get_tactic).put(update_tactic).delete(delete_tactic),
        )
        .route(
            "/attack/techniques",
            get(list_techniques).post(create_technique),
        )
        .route(
            "/attack/techniques/{technique_id}",
            get(get_technique)
                .put(update_technique)
                .delete(delete_technique),
        )
        .route("/diamond/events", get(list_events).post(create_event))
        .route(
            "/diamond/events/{id}",
            get(get_event).put(update_event).delete(delete_event),
        )
        .route(
            "/engagements",
            get(list_engagements).post(create_engagement),
        )
        .route(
            "/engagements/{id}",
            get(get_engagement).patch(patch_engagement),
        )
        .route(
            "/engagements/{id}/vectors",
            get(list_vectors).post(create_vector),
        )
        .route("/vectors/{id}", get(get_vector))
        .route("/vectors/{id}/orientation", get(orientation))
        .route("/vectors/{id}/actions", post(append_action))
        .route("/vectors/{id}/findings", post(append_finding))
        .route("/vectors/{id}/advance", post(advance))
        .route("/vectors/{id}/ledger", get(list_ledger))
        .route(
            "/vectors/{id}/approaches",
            get(list_approaches).post(fork_approach),
        )
        .route(
            "/vectors/{id}/approaches/{aid}/dead-end",
            post(dead_end_approach),
        )
        .route(
            "/vectors/{id}/approaches/{aid}/activate",
            post(activate_approach),
        )
        .route("/methodology/domains", get(list_domains))
        .route("/methodology/skills", get(list_skills))
        .with_state(state)
}

async fn health() -> &'static str {
    "ok"
}

async fn ready(State(state): State<AppState>) -> Result<&'static str, ApiError> {
    state.services.ready().await?;
    Ok("ready")
}

async fn list_phases(
    State(state): State<AppState>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let v = state.services.list_phases().await?;
    Ok(Json(serde_json::to_value(v).unwrap()))
}

async fn get_phase(
    State(state): State<AppState>,
    Path(id): Path<i64>,
) -> Result<Json<serde_json::Value>, ApiError> {
    Ok(Json(
        serde_json::to_value(state.services.get_phase(id).await?).unwrap(),
    ))
}

async fn create_phase(
    State(state): State<AppState>,
    Json(payload): Json<PhasePayload>,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    let phase = state.services.create_phase(payload).await?;
    Ok((
        StatusCode::CREATED,
        Json(serde_json::to_value(phase).unwrap()),
    ))
}

async fn update_phase(
    State(state): State<AppState>,
    Path(id): Path<i64>,
    Json(payload): Json<PhasePayload>,
) -> Result<Json<serde_json::Value>, ApiError> {
    Ok(Json(
        serde_json::to_value(state.services.update_phase(id, payload).await?).unwrap(),
    ))
}

async fn delete_phase(
    State(state): State<AppState>,
    Path(id): Path<i64>,
) -> Result<StatusCode, ApiError> {
    state.services.delete_phase(id).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn list_tactics(
    State(state): State<AppState>,
) -> Result<Json<serde_json::Value>, ApiError> {
    Ok(Json(
        serde_json::to_value(state.services.list_tactics().await?).unwrap(),
    ))
}

async fn get_tactic(
    State(state): State<AppState>,
    Path(tactic_id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    Ok(Json(
        serde_json::to_value(state.services.get_tactic(&tactic_id).await?).unwrap(),
    ))
}

async fn create_tactic(
    State(state): State<AppState>,
    Json(input): Json<CreateTactic>,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    let t = state.services.create_tactic(input).await?;
    Ok((StatusCode::CREATED, Json(serde_json::to_value(t).unwrap())))
}

async fn update_tactic(
    State(state): State<AppState>,
    Path(tactic_id): Path<String>,
    Json(payload): Json<TacticPayload>,
) -> Result<Json<serde_json::Value>, ApiError> {
    Ok(Json(
        serde_json::to_value(state.services.update_tactic(&tactic_id, payload).await?).unwrap(),
    ))
}

async fn delete_tactic(
    State(state): State<AppState>,
    Path(tactic_id): Path<String>,
) -> Result<StatusCode, ApiError> {
    state.services.delete_tactic(&tactic_id).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn list_techniques(
    State(state): State<AppState>,
) -> Result<Json<serde_json::Value>, ApiError> {
    Ok(Json(
        serde_json::to_value(state.services.list_techniques().await?).unwrap(),
    ))
}

async fn get_technique(
    State(state): State<AppState>,
    Path(technique_id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    Ok(Json(
        serde_json::to_value(state.services.get_technique(&technique_id).await?).unwrap(),
    ))
}

async fn create_technique(
    State(state): State<AppState>,
    Json(input): Json<CreateTechnique>,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    let t = state.services.create_technique(input).await?;
    Ok((StatusCode::CREATED, Json(serde_json::to_value(t).unwrap())))
}

async fn update_technique(
    State(state): State<AppState>,
    Path(technique_id): Path<String>,
    Json(payload): Json<TechniquePayload>,
) -> Result<Json<serde_json::Value>, ApiError> {
    Ok(Json(
        serde_json::to_value(
            state
                .services
                .update_technique(&technique_id, payload)
                .await?,
        )
        .unwrap(),
    ))
}

async fn delete_technique(
    State(state): State<AppState>,
    Path(technique_id): Path<String>,
) -> Result<StatusCode, ApiError> {
    state.services.delete_technique(&technique_id).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn list_events(
    State(state): State<AppState>,
) -> Result<Json<serde_json::Value>, ApiError> {
    Ok(Json(
        serde_json::to_value(state.services.list_events().await?).unwrap(),
    ))
}

async fn get_event(
    State(state): State<AppState>,
    Path(id): Path<i64>,
) -> Result<Json<serde_json::Value>, ApiError> {
    Ok(Json(
        serde_json::to_value(state.services.get_event(id).await?).unwrap(),
    ))
}

async fn create_event(
    State(state): State<AppState>,
    Json(payload): Json<DiamondEventPayload>,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    let e = state.services.create_event(payload).await?;
    Ok((StatusCode::CREATED, Json(serde_json::to_value(e).unwrap())))
}

async fn update_event(
    State(state): State<AppState>,
    Path(id): Path<i64>,
    Json(payload): Json<DiamondEventPayload>,
) -> Result<Json<serde_json::Value>, ApiError> {
    Ok(Json(
        serde_json::to_value(state.services.update_event(id, payload).await?).unwrap(),
    ))
}

async fn delete_event(
    State(state): State<AppState>,
    Path(id): Path<i64>,
) -> Result<StatusCode, ApiError> {
    state.services.delete_event(id).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn create_engagement(
    State(state): State<AppState>,
    Json(input): Json<CreateEngagement>,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    let e = state.services.create_engagement(input).await?;
    Ok((StatusCode::CREATED, Json(serde_json::to_value(e).unwrap())))
}

async fn list_engagements(
    State(state): State<AppState>,
) -> Result<Json<serde_json::Value>, ApiError> {
    Ok(Json(
        serde_json::to_value(state.services.list_engagements().await?).unwrap(),
    ))
}

async fn get_engagement(
    State(state): State<AppState>,
    Path(id): Path<i64>,
) -> Result<Json<serde_json::Value>, ApiError> {
    Ok(Json(
        serde_json::to_value(state.services.get_engagement(id).await?).unwrap(),
    ))
}

async fn patch_engagement(
    State(state): State<AppState>,
    Path(id): Path<i64>,
    Json(patch): Json<PatchEngagement>,
) -> Result<Json<serde_json::Value>, ApiError> {
    Ok(Json(
        serde_json::to_value(state.services.patch_engagement(id, patch).await?).unwrap(),
    ))
}

async fn create_vector(
    State(state): State<AppState>,
    Path(id): Path<i64>,
    Json(input): Json<CreateVector>,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    let v = state.services.create_vector(id, input).await?;
    Ok((StatusCode::CREATED, Json(serde_json::to_value(v).unwrap())))
}

async fn list_vectors(
    State(state): State<AppState>,
    Path(id): Path<i64>,
) -> Result<Json<serde_json::Value>, ApiError> {
    Ok(Json(
        serde_json::to_value(state.services.list_vectors(id).await?).unwrap(),
    ))
}

async fn get_vector(
    State(state): State<AppState>,
    Path(id): Path<i64>,
) -> Result<Json<serde_json::Value>, ApiError> {
    Ok(Json(
        serde_json::to_value(state.services.get_vector(id).await?).unwrap(),
    ))
}

async fn orientation(
    State(state): State<AppState>,
    Path(id): Path<i64>,
) -> Result<Json<serde_json::Value>, ApiError> {
    Ok(Json(
        serde_json::to_value(state.services.orientation(id).await?).unwrap(),
    ))
}

async fn append_action(
    State(state): State<AppState>,
    Path(id): Path<i64>,
    Json(input): Json<AppendAction>,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    let e = state.services.append_action(id, input).await?;
    Ok((StatusCode::CREATED, Json(serde_json::to_value(e).unwrap())))
}

async fn append_finding(
    State(state): State<AppState>,
    Path(id): Path<i64>,
    Json(input): Json<AppendFinding>,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    let (entry, finding) = state.services.append_finding(id, input).await?;
    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({ "entry": entry, "finding": finding })),
    ))
}

async fn advance(
    State(state): State<AppState>,
    Path(id): Path<i64>,
    Json(req): Json<AdvanceRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    Ok(Json(
        serde_json::to_value(state.services.advance(id, req).await?).unwrap(),
    ))
}

#[derive(Deserialize)]
struct LedgerQuery {
    #[serde(default = "default_limit")]
    limit: i64,
}

fn default_limit() -> i64 {
    50
}

async fn list_ledger(
    State(state): State<AppState>,
    Path(id): Path<i64>,
    Query(q): Query<LedgerQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    Ok(Json(
        serde_json::to_value(state.services.list_ledger(id, q.limit).await?).unwrap(),
    ))
}

async fn list_approaches(
    State(state): State<AppState>,
    Path(id): Path<i64>,
) -> Result<Json<serde_json::Value>, ApiError> {
    Ok(Json(
        serde_json::to_value(state.services.list_approaches(id).await?).unwrap(),
    ))
}

async fn fork_approach(
    State(state): State<AppState>,
    Path(id): Path<i64>,
    Json(input): Json<ForkApproach>,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    let a = state.services.fork_approach(id, input).await?;
    Ok((StatusCode::CREATED, Json(serde_json::to_value(a).unwrap())))
}

async fn dead_end_approach(
    State(state): State<AppState>,
    Path((id, aid)): Path<(i64, i64)>,
    Json(req): Json<DeadEndRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    Ok(Json(
        serde_json::to_value(state.services.dead_end_approach(id, aid, req).await?).unwrap(),
    ))
}

async fn activate_approach(
    State(state): State<AppState>,
    Path((id, aid)): Path<(i64, i64)>,
) -> Result<Json<serde_json::Value>, ApiError> {
    Ok(Json(
        serde_json::to_value(state.services.activate_approach(id, aid).await?).unwrap(),
    ))
}

async fn list_domains(
    State(state): State<AppState>,
) -> Result<Json<serde_json::Value>, ApiError> {
    Ok(Json(
        serde_json::to_value(state.services.list_domains().await?).unwrap(),
    ))
}

async fn list_skills(
    State(state): State<AppState>,
) -> Result<Json<serde_json::Value>, ApiError> {
    Ok(Json(
        serde_json::to_value(state.services.list_skills().await?).unwrap(),
    ))
}
