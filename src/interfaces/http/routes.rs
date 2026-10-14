use axum::extract::{DefaultBodyLimit, Path, Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::middleware;
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{delete, get, patch, post};
use axum::{Json, Router};
use serde::Deserialize;

use crate::interfaces::http::agents_playbook::{
    agents_json_response, agents_md_response, agents_sha256,
};

use crate::application::AppServices;
use crate::domain::attack::{CreateTactic, CreateTechnique, TacticPayload, TechniquePayload};
use crate::domain::diamond::DiamondEventPayload;
use crate::domain::approach::{DeadEndRequest, ForkApproach};
use crate::domain::engagement::{CreateEngagement, CreateVector, PatchEngagement, SetFocusRequest};
use crate::domain::kill_chain::PhasePayload;
use crate::domain::ledger::{
    AdvanceRequest, AppendAction, AppendFinding, FindingListFilter, PatchFindingIssue,
    PatchFindingRemediation,
};
use crate::domain::topology::{
    CreateAddress, CreateHost, CreateHostComponent, CreateHostPresence, CreateLink, CreatePort,
    CreateSegment, DnsIngestRequest, EndpointsIngestRequest, NmapIngestRequest, PatchFindingAsset,
    PatchHost, SegmentsIngestRequest,
    PatchSegment, TopologyUpsert,
};
use crate::interfaces::http::auth::{auth_middleware, AuthConfig};
use crate::interfaces::http::metrics::{metrics_middleware, MetricsRegistry};
use crate::interfaces::http::ApiError;

const BODY_LIMIT_BYTES: usize = 32 * 1024 * 1024;

#[derive(Clone)]
pub struct AppState {
    pub services: AppServices,
    pub auth: AuthConfig,
    pub metrics: MetricsRegistry,
}

pub fn build_router(state: AppState) -> Router {
    let auth = state.auth.clone();
    let metrics = state.metrics.clone();
    Router::new()
        .route("/health", get(health))
        .route("/ready", get(ready))
        .route("/metrics", get(metrics_scrape))
        .route("/version", get(version))
        .route("/agents", get(agents_json))
        .route("/agents.md", get(agents_md))
        .route("/mcp", post(crate::interfaces::http::mcp::mcp_post))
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
            "/engagements/{id}/orientation",
            get(engagement_orientation),
        )
        .route("/engagements/{id}/focus", post(set_focus))
        .route(
            "/engagements/{id}/vectors",
            get(list_vectors).post(create_vector),
        )
        .route("/vectors/{id}", get(get_vector))
        .route("/vectors/{id}/orientation", get(orientation))
        .route("/vectors/{id}/attack-graph", get(attack_graph))
        .route("/vectors/{id}/actions", post(append_action))
        .route(
            "/findings/{id}/remediation",
            patch(patch_finding_remediation),
        )
        .route("/findings/{id}/issue", patch(patch_finding_issue))
        .route(
            "/vectors/{id}/findings",
            get(list_vector_findings).post(append_finding),
        )
        .route("/engagements/{id}/findings", get(list_engagement_findings))
        .route("/vectors/{id}/soc-handoff", get(soc_handoff))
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
        .route(
            "/engagements/{id}/segments",
            get(list_segments).post(create_segment),
        )
        .route(
            "/segments/{id}",
            patch(patch_segment).delete(delete_segment),
        )
        .route(
            "/engagements/{id}/hosts",
            get(list_hosts).post(create_host),
        )
        .route(
            "/hosts/{id}",
            get(get_host_aggregate).patch(patch_host).delete(delete_host),
        )
        .route("/hosts/{id}/addresses", post(add_address))
        .route("/hosts/{id}/ports", post(add_port))
        .route(
            "/hosts/{id}/components",
            get(list_host_components).post(upsert_host_component),
        )
        .route(
            "/engagements/{id}/links",
            get(list_links).post(create_link),
        )
        .route("/links/{id}", delete(delete_link))
        .route("/engagements/{id}/topology", get(get_topology))
        .route(
            "/engagements/{id}/topology/upsert",
            post(topology_upsert),
        )
        .route(
            "/engagements/{id}/topology/ingest/nmap",
            post(ingest_nmap),
        )
        .route(
            "/engagements/{id}/topology/ingest/endpoints",
            post(ingest_endpoints),
        )
        .route(
            "/engagements/{id}/topology/ingest/segments",
            post(ingest_segments),
        )
        .route(
            "/engagements/{id}/topology/ingest/dns",
            post(ingest_dns),
        )
        .route("/engagements/{id}/graph", get(get_graph))
        .route("/findings/{id}/asset", patch(patch_finding_asset))
        .route(
            "/vectors/{id}/presences",
            get(list_presences).post(create_presence),
        )
        .route("/presences/{id}", delete(delete_presence))
        .route(
            "/engagements/{id}/export",
            get(export_engagement),
        )
        .route(
            "/engagements/{id}/report.md",
            get(report_markdown),
        )
        .route("/ui", get(ui_home))
        .route("/ui/", get(ui_home))
        .route("/ui/e/{id}", get(ui_engagement))
        .route("/ui/cti", get(ui_cti))
        .route("/ui/cti/", get(ui_cti))
        .route("/static/{*path}", get(static_asset))
        .layer(DefaultBodyLimit::max(BODY_LIMIT_BYTES))
        .layer(middleware::from_fn_with_state(metrics, metrics_middleware))
        .layer(middleware::from_fn_with_state(auth, auth_middleware))
        .with_state(state)
}

async fn metrics_scrape(State(state): State<AppState>) -> Response {
    (
        [(
            header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        state.metrics.render_prometheus(),
    )
        .into_response()
}

async fn version() -> Json<serde_json::Value> {
    Json(serde_json::json!({
        "name": "behemoth",
        "version": env!("CARGO_PKG_VERSION"),
        "git_sha": std::env::var("BEHEMOTH_GIT_SHA").ok(),
        "agents_sha256": agents_sha256(),
    }))
}

async fn agents_md(headers: HeaderMap) -> Response {
    agents_md_response(&headers)
}

async fn agents_json(headers: HeaderMap) -> Response {
    agents_json_response(&headers)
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

async fn export_engagement(
    State(state): State<AppState>,
    Path(id): Path<i64>,
) -> Result<Json<serde_json::Value>, ApiError> {
    Ok(Json(state.services.export_engagement(id).await?))
}

async fn report_markdown(
    State(state): State<AppState>,
    Path(id): Path<i64>,
) -> Result<Response, ApiError> {
    let md = state.services.report_markdown(id).await?;
    Ok((
        [(header::CONTENT_TYPE, "text/markdown; charset=utf-8")],
        md,
    )
        .into_response())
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

async fn engagement_orientation(
    State(state): State<AppState>,
    Path(id): Path<i64>,
) -> Result<Json<serde_json::Value>, ApiError> {
    Ok(Json(
        serde_json::to_value(state.services.engagement_orientation(id).await?).unwrap(),
    ))
}

async fn set_focus(
    State(state): State<AppState>,
    Path(id): Path<i64>,
    Json(req): Json<SetFocusRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    Ok(Json(
        serde_json::to_value(state.services.set_focus(id, req).await?).unwrap(),
    ))
}

#[derive(Deserialize)]
struct AttackGraphQuery {
    #[serde(default = "default_graph_format")]
    format: String,
}

async fn attack_graph(
    State(state): State<AppState>,
    Path(id): Path<i64>,
    Query(q): Query<AttackGraphQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    Ok(Json(
        state.services.attack_graph(id, &q.format).await?,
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

async fn patch_finding_remediation(
    State(state): State<AppState>,
    Path(id): Path<i64>,
    Json(input): Json<PatchFindingRemediation>,
) -> Result<Json<serde_json::Value>, ApiError> {
    Ok(Json(
        serde_json::to_value(
            state.services.patch_finding_remediation(id, input).await?,
        )
        .unwrap(),
    ))
}

#[derive(Deserialize)]
struct HandoffQuery {
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    kind: Option<String>,
}

async fn soc_handoff(
    State(state): State<AppState>,
    Path(id): Path<i64>,
    Query(q): Query<HandoffQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    Ok(Json(
        serde_json::to_value(
            state
                .services
                .soc_handoff(id, q.status.as_deref(), q.kind.as_deref())
                .await?,
        )
        .unwrap(),
    ))
}

#[derive(Deserialize)]
struct FindingQuery {
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    kind: Option<String>,
    #[serde(default)]
    host_id: Option<i64>,
}

async fn list_vector_findings(
    State(state): State<AppState>,
    Path(id): Path<i64>,
    Query(q): Query<FindingQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let filter = FindingListFilter {
        status: q.status,
        kind: q.kind,
        host_id: q.host_id,
    };
    Ok(Json(
        serde_json::to_value(state.services.list_vector_findings(id, filter).await?).unwrap(),
    ))
}

async fn list_engagement_findings(
    State(state): State<AppState>,
    Path(id): Path<i64>,
    Query(q): Query<FindingQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let filter = FindingListFilter {
        status: q.status,
        kind: q.kind,
        host_id: q.host_id,
    };
    Ok(Json(
        serde_json::to_value(state.services.list_engagement_findings(id, filter).await?)
            .unwrap(),
    ))
}

async fn patch_finding_issue(
    State(state): State<AppState>,
    Path(id): Path<i64>,
    Json(patch): Json<PatchFindingIssue>,
) -> Result<Json<serde_json::Value>, ApiError> {
    Ok(Json(
        serde_json::to_value(state.services.patch_finding_issue(id, patch).await?).unwrap(),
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

async fn create_segment(
    State(state): State<AppState>,
    Path(id): Path<i64>,
    Json(input): Json<CreateSegment>,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    let s = state.services.create_segment(id, input).await?;
    Ok((StatusCode::CREATED, Json(serde_json::to_value(s).unwrap())))
}

async fn list_segments(
    State(state): State<AppState>,
    Path(id): Path<i64>,
) -> Result<Json<serde_json::Value>, ApiError> {
    Ok(Json(
        serde_json::to_value(state.services.list_segments(id).await?).unwrap(),
    ))
}

async fn patch_segment(
    State(state): State<AppState>,
    Path(id): Path<i64>,
    Json(patch): Json<PatchSegment>,
) -> Result<Json<serde_json::Value>, ApiError> {
    Ok(Json(
        serde_json::to_value(state.services.patch_segment(id, patch).await?).unwrap(),
    ))
}

async fn delete_segment(
    State(state): State<AppState>,
    Path(id): Path<i64>,
) -> Result<StatusCode, ApiError> {
    state.services.delete_segment(id).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn create_host(
    State(state): State<AppState>,
    Path(id): Path<i64>,
    Json(input): Json<CreateHost>,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    let h = state.services.create_host(id, input).await?;
    Ok((StatusCode::CREATED, Json(serde_json::to_value(h).unwrap())))
}

async fn list_hosts(
    State(state): State<AppState>,
    Path(id): Path<i64>,
) -> Result<Json<serde_json::Value>, ApiError> {
    Ok(Json(
        serde_json::to_value(state.services.list_hosts(id).await?).unwrap(),
    ))
}

async fn get_host_aggregate(
    State(state): State<AppState>,
    Path(id): Path<i64>,
) -> Result<Json<serde_json::Value>, ApiError> {
    Ok(Json(
        serde_json::to_value(state.services.host_aggregate(id).await?).unwrap(),
    ))
}

async fn upsert_host_component(
    State(state): State<AppState>,
    Path(id): Path<i64>,
    Json(input): Json<CreateHostComponent>,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    let c = state.services.upsert_host_component(id, input).await?;
    Ok((StatusCode::CREATED, Json(serde_json::to_value(c).unwrap())))
}

async fn list_host_components(
    State(state): State<AppState>,
    Path(id): Path<i64>,
) -> Result<Json<serde_json::Value>, ApiError> {
    Ok(Json(
        serde_json::to_value(state.services.list_host_components(id).await?).unwrap(),
    ))
}

async fn patch_host(
    State(state): State<AppState>,
    Path(id): Path<i64>,
    Json(patch): Json<PatchHost>,
) -> Result<Json<serde_json::Value>, ApiError> {
    Ok(Json(
        serde_json::to_value(state.services.patch_host(id, patch).await?).unwrap(),
    ))
}

async fn delete_host(
    State(state): State<AppState>,
    Path(id): Path<i64>,
) -> Result<StatusCode, ApiError> {
    state.services.delete_host(id).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn add_address(
    State(state): State<AppState>,
    Path(id): Path<i64>,
    Json(input): Json<CreateAddress>,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    let a = state.services.add_address(id, input).await?;
    Ok((StatusCode::CREATED, Json(serde_json::to_value(a).unwrap())))
}

async fn add_port(
    State(state): State<AppState>,
    Path(id): Path<i64>,
    Json(input): Json<CreatePort>,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    let p = state.services.add_port(id, input).await?;
    Ok((StatusCode::CREATED, Json(serde_json::to_value(p).unwrap())))
}

async fn create_link(
    State(state): State<AppState>,
    Path(id): Path<i64>,
    Json(input): Json<CreateLink>,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    let l = state.services.create_link(id, input).await?;
    Ok((StatusCode::CREATED, Json(serde_json::to_value(l).unwrap())))
}

async fn list_links(
    State(state): State<AppState>,
    Path(id): Path<i64>,
) -> Result<Json<serde_json::Value>, ApiError> {
    Ok(Json(
        serde_json::to_value(state.services.list_links(id).await?).unwrap(),
    ))
}

async fn delete_link(
    State(state): State<AppState>,
    Path(id): Path<i64>,
) -> Result<StatusCode, ApiError> {
    state.services.delete_link(id).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn get_topology(
    State(state): State<AppState>,
    Path(id): Path<i64>,
) -> Result<Json<serde_json::Value>, ApiError> {
    Ok(Json(
        serde_json::to_value(state.services.topology_snapshot(id).await?).unwrap(),
    ))
}

async fn topology_upsert(
    State(state): State<AppState>,
    Path(id): Path<i64>,
    Json(input): Json<TopologyUpsert>,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    let b = state.services.topology_upsert(id, input).await?;
    Ok((StatusCode::CREATED, Json(serde_json::to_value(b).unwrap())))
}

async fn ingest_nmap(
    State(state): State<AppState>,
    Path(id): Path<i64>,
    Json(req): Json<NmapIngestRequest>,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    let b = state.services.ingest_nmap(id, req).await?;
    Ok((StatusCode::CREATED, Json(serde_json::to_value(b).unwrap())))
}

async fn ingest_endpoints(
    State(state): State<AppState>,
    Path(id): Path<i64>,
    Json(req): Json<EndpointsIngestRequest>,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    let b = state.services.ingest_endpoints(id, req).await?;
    Ok((StatusCode::CREATED, Json(serde_json::to_value(b).unwrap())))
}

async fn ingest_segments(
    State(state): State<AppState>,
    Path(id): Path<i64>,
    Json(req): Json<SegmentsIngestRequest>,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    let b = state.services.ingest_segments(id, req).await?;
    Ok((StatusCode::CREATED, Json(serde_json::to_value(b).unwrap())))
}

async fn ingest_dns(
    State(state): State<AppState>,
    Path(id): Path<i64>,
    Json(req): Json<DnsIngestRequest>,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    let b = state.services.ingest_dns(id, req).await?;
    Ok((StatusCode::CREATED, Json(serde_json::to_value(b).unwrap())))
}

#[derive(Deserialize)]
struct GraphQuery {
    #[serde(default = "default_graph_format")]
    format: String,
    #[serde(default)]
    vector_id: Option<i64>,
    #[serde(default = "default_true")]
    collapse_ports: bool,
}

fn default_graph_format() -> String {
    "json".into()
}

fn default_true() -> bool {
    true
}

async fn get_graph(
    State(state): State<AppState>,
    Path(id): Path<i64>,
    Query(q): Query<GraphQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    Ok(Json(
        state
            .services
            .topology_graph(id, q.vector_id, q.collapse_ports, &q.format)
            .await?,
    ))
}

async fn patch_finding_asset(
    State(state): State<AppState>,
    Path(id): Path<i64>,
    Json(patch): Json<PatchFindingAsset>,
) -> Result<Json<serde_json::Value>, ApiError> {
    Ok(Json(
        serde_json::to_value(state.services.patch_finding_asset(id, patch).await?).unwrap(),
    ))
}

async fn create_presence(
    State(state): State<AppState>,
    Path(id): Path<i64>,
    Json(input): Json<CreateHostPresence>,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    let p = state.services.create_presence(id, input).await?;
    Ok((StatusCode::CREATED, Json(serde_json::to_value(p).unwrap())))
}

async fn list_presences(
    State(state): State<AppState>,
    Path(id): Path<i64>,
) -> Result<Json<serde_json::Value>, ApiError> {
    Ok(Json(
        serde_json::to_value(state.services.list_presences(id).await?).unwrap(),
    ))
}

async fn delete_presence(
    State(state): State<AppState>,
    Path(id): Path<i64>,
) -> Result<StatusCode, ApiError> {
    state.services.delete_presence(id).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn ui_home() -> Html<&'static str> {
    Html(include_str!("../../../static/home.html"))
}

async fn ui_engagement(Path(_id): Path<i64>) -> Html<&'static str> {
    // Engagement id is read from the path by the page JS.
    Html(include_str!("../../../static/topology.html"))
}

async fn ui_cti() -> Html<&'static str> {
    Html(include_str!("../../../static/cti.html"))
}

async fn static_asset(
    Path(path): Path<String>,
) -> Result<axum::response::Response, ApiError> {
    use axum::body::Body;
    use axum::http::{header, StatusCode};
    use axum::response::IntoResponse;

    let (content_type, bytes): (&str, &'static [u8]) = match path.as_str() {
        "vendor/elk.bundled.js" => (
            "application/javascript; charset=utf-8",
            include_bytes!("../../../static/vendor/elk.bundled.js"),
        ),
        "vendor/dagre.min.js" => (
            "application/javascript; charset=utf-8",
            include_bytes!("../../../static/vendor/dagre.min.js"),
        ),
        "vendor/klay.js" => (
            "application/javascript; charset=utf-8",
            include_bytes!("../../../static/vendor/klay.js"),
        ),
        _ => {
            return Err(ApiError::from(crate::domain::DomainError::not_found(
                format!("static asset '{path}'"),
            )));
        }
    };
    Ok((
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, content_type),
            (header::CACHE_CONTROL, "public, max-age=86400"),
        ],
        Body::from(bytes),
    )
        .into_response())
}
