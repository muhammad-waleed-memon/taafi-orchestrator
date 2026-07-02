// Copyright 2026 Muhammad Waleed
// Licensed under the Apache License, Version 2.0
// Author: Muhammad Waleed

use crate::models::{AgentRegistration, Incident, ApprovalRecord, BillingRecord};
use crate::orchestrator::Orchestrator;
use axum::{
    routing::{get, post},
    Router, Json, Extension, http::StatusCode,
    response::IntoResponse
};
use std::sync::Arc;
use std::net::SocketAddr;
use tower_http::cors::{CorsLayer, AllowOrigin};
use axum::http::{HeaderValue, Method};
use tracing::info;
use uuid::Uuid;

pub struct DashboardApi {
    orchestrator: Arc<Orchestrator>,
}

impl DashboardApi {
    pub fn new(orchestrator: Arc<Orchestrator>) -> Self {
        Self { orchestrator }
    }

    pub async fn start(&self, port: u16) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        // Strict CORS — only the dashboard origin is allowed
        let allowed_origin = std::env::var("DASHBOARD_ORIGIN")
            .unwrap_or_else(|_| "https://localhost".to_string());
        let cors = CorsLayer::new()
            .allow_origin(
                allowed_origin.parse::<HeaderValue>()
                    .unwrap_or_else(|_| HeaderValue::from_static("https://localhost"))
            )
            .allow_methods([Method::GET, Method::POST])
            .allow_headers([
                axum::http::header::AUTHORIZATION,
                axum::http::header::CONTENT_TYPE,
            ]);

        let app = Router::new()
            .route("/api/health", get(health_handler))
            .route("/api/agents", get(list_agents))
            .route("/api/incidents", get(list_incidents))
            .route("/api/approvals", get(list_pending_approvals))
            .route("/api/approvals/:id/approve", post(approve_fix))
            .route("/api/approvals/:id/reject", post(reject_fix))
            .route("/api/billing", get(get_billing))
            // NOTE: /api/terminal/execute has been permanently removed (RCE risk)
            .layer(cors)
            .layer(Extension(self.orchestrator.clone()));

        let addr = SocketAddr::from(([0, 0, 0, 0], port));
        info!("Starting Dashboard HTTP Server on http://localhost:{}...", port);
        
        let listener = tokio::net::TcpListener::bind(addr).await?;
        axum::serve(listener, app).await?;

        Ok(())
    }
}

async fn health_handler() -> impl IntoResponse {
    (StatusCode::OK, Json(serde_json::json!({ "status": "ok", "service": "TAAFI AI Orchestrator" })))
}

async fn list_agents(
    Extension(orch): Extension<Arc<Orchestrator>>
) -> impl IntoResponse {
    let agents = orch.agents.read().await;
    let list: Vec<AgentRegistration> = agents.values().cloned().collect();
    (StatusCode::OK, Json(list))
}

async fn list_incidents(
    Extension(orch): Extension<Arc<Orchestrator>>
) -> impl IntoResponse {
    // Fetch recent incidents from postgres database
    let rows = sqlx::query("SELECT id, incident_type, severity, description, resolved, created_at FROM incidents ORDER BY created_at DESC LIMIT 50")
        .fetch_all(&orch.pool)
        .await;

    match rows {
        Ok(r) => {
            let list: Vec<serde_json::Value> = r.iter().map(|row| {
                let id: Uuid = row.get("id");
                let inc_type: String = row.get("incident_type");
                let severity: String = row.get("severity");
                let description: String = row.get("description");
                let resolved: bool = row.get("resolved");
                let created_at: chrono::DateTime<chrono::Utc> = row.get("created_at");

                serde_json::json!({
                    "id": id.to_string(),
                    "incident_type": inc_type,
                    "severity": severity,
                    "description": description,
                    "resolved": resolved,
                    "timestamp": created_at.to_rfc3339()
                })
            }).collect();
            (StatusCode::OK, Json(serde_json::json!(list)))
        }
        Err(e) => {
            (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({ "error": e.to_string() })))
        }
    }
}

async fn list_pending_approvals(
    Extension(orch): Extension<Arc<Orchestrator>>
) -> impl IntoResponse {
    match orch.approval_queue.list_pending().await {
        Ok(list) => (StatusCode::OK, Json(list)),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({ "error": e.to_string() })))
    }
}

#[derive(serde::Deserialize)]
struct ApprovalAction {
    reviewer: String,
}

async fn approve_fix(
    axum::extract::Path(id): axum::extract::Path<Uuid>,
    Extension(orch): Extension<Arc<Orchestrator>>,
    Json(payload): Json<ApprovalAction>
) -> impl IntoResponse {
    match orch.approval_queue.approve(id, &payload.reviewer).await {
        Ok(_) => (StatusCode::OK, Json(serde_json::json!({ "success": true, "message": "Fix approved" }))),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({ "error": e.to_string() })))
    }
}

async fn reject_fix(
    axum::extract::Path(id): axum::extract::Path<Uuid>,
    Extension(orch): Extension<Arc<Orchestrator>>,
    Json(payload): Json<ApprovalAction>
) -> impl IntoResponse {
    match orch.approval_queue.reject(id, &payload.reviewer).await {
        Ok(_) => (StatusCode::OK, Json(serde_json::json!({ "success": true, "message": "Fix rejected" }))),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({ "error": e.to_string() })))
    }
}

async fn get_billing(
    Extension(orch): Extension<Arc<Orchestrator>>
) -> impl IntoResponse {
    let spend = orch.llm_manager.get_spend();
    let record = BillingRecord {
        daily_spend: spend,
        daily_budget: orch.config.daily_budget_usd,
        total_spend: spend,
        calls_today: 0, // Mock
    };
    (StatusCode::OK, Json(record))
}

// NOTE: execute_terminal_cmd has been permanently removed.
// All administrative CLI access must be performed out-of-band directly on server nodes.
// This prevents Remote Code Execution (RCE) via the REST API surface.
