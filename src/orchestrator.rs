// Copyright 2026 Muhammad Waleed
// Licensed under the Apache License, Version 2.0
// Author: Muhammad Waleed

use crate::models::{AgentRegistration, Incident, Fix, ApprovalRequest, LLMError, FixType};
use crate::config::Config;
use crate::llm_manager::LLMManager;
use crate::llm_prompts::build_incident_analysis_prompt;
use crate::llm_output_validator::parse_analysis_response;
use crate::approval_queue::ApprovalQueue;
use crate::approval_engine::{ApprovalEngine, ApprovalDecision, ApprovalError};
use crate::sql_validator::{validate_sql, SqlSafetyLevel, SqlValidationError};
use crate::audit::{AuditLogger, AuditEventKind};
use crate::metrics_aggregator::MetricsAggregator;
use crate::memory_sync::MemorySync;
use crate::patch_generator::PatchGenerator;
use crate::patch_validator::PatchValidator;

use sqlx::PgPool;
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::RwLock;
use chrono::Utc;
use uuid::Uuid;
use tracing::{info, warn, error};

pub struct Orchestrator {
    pub config: Config,
    pub agents: Arc<RwLock<HashMap<String, AgentRegistration>>>,
    pub llm_manager: Arc<LLMManager>,
    pub approval_queue: Arc<ApprovalQueue>,
    pub approval_engine: Arc<ApprovalEngine>,
    pub audit_logger: Arc<AuditLogger>,
    pub metrics_aggregator: Arc<MetricsAggregator>,
    pub memory_sync: Arc<MemorySync>,
    pub pool: PgPool,
}

impl Orchestrator {
    pub async fn new(config: Config) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        // Initialize PostgreSQL connection pool
        let pool = PgPool::connect(&config.database_url).await?;

        let agents = Arc::new(RwLock::new(HashMap::new()));

        let llm_manager = Arc::new(LLMManager::new(
            config.ollama_url.clone(),
            config.dashscope_api_key.clone(),
            config.daily_budget_usd,
        ));

        let approval_queue = Arc::new(ApprovalQueue::new(pool.clone()));
        approval_queue.init().await?;

        let approval_engine = Arc::new(ApprovalEngine::new());

        // Derive audit signing key from JWT_SECRET so it rotates with credentials
        let audit_logger = Arc::new(AuditLogger::new(&config.jwt_secret));

        let metrics_aggregator = Arc::new(MetricsAggregator::new(pool.clone()));
        metrics_aggregator.init().await?;

        let memory_sync = Arc::new(MemorySync::new());

        // Log startup event
        audit_logger.emit(
            AuditEventKind::ConfigurationLoaded,
            Some("orchestrator"),
            None,
            "TAAFI Orchestrator started; configuration loaded successfully",
            Some(serde_json::json!({
                "grpc_port": config.grpc_port,
                "http_port": config.http_port,
                "oidc_issuer": config.oidc_issuer,
            })),
        ).await;

        Ok(Self {
            config,
            agents,
            llm_manager,
            approval_queue,
            approval_engine,
            audit_logger,
            metrics_aggregator,
            memory_sync,
            pool,
        })
    }

    pub async fn register_agent_heartbeat(&self, agent_id: &str, db_type: &str) {
        let mut lock = self.agents.write().await;
        lock.insert(agent_id.to_string(), AgentRegistration {
            agent_id: agent_id.to_string(),
            db_type: db_type.to_string(),
            hostname: "unknown".to_string(),
            connected_at: Utc::now(),
        });
        info!("Agent {} registered/updated in active list.", agent_id);

        self.audit_logger.emit(
            AuditEventKind::AgentConnected,
            Some(agent_id),
            None,
            &format!("Agent {} heartbeat received (db_type: {})", agent_id, db_type),
            None,
        ).await;
    }

    pub async fn handle_incident(
        &self,
        incident: Incident,
    ) -> Result<Fix, Box<dyn std::error::Error + Send + Sync>> {
        info!(
            "Orchestrator handling incident {} (type: {:?})",
            incident.id, incident.incident_type
        );

        // Emit audit event for incident receipt
        self.audit_logger.emit(
            AuditEventKind::IncidentReceived,
            Some(&incident.agent_id),
            Some(&incident.id.to_string()),
            &format!("Incident received: {:?} | severity: {:?}", incident.incident_type, incident.severity),
            Some(serde_json::json!({
                "incident_type": incident.incident_type.to_string(),
                "severity": incident.severity.to_string(),
                "affected_tables": incident.affected_tables,
            })),
        ).await;

        // Store incident in PostgreSQL
        sqlx::query(
            "INSERT INTO incidents (id, incident_type, severity, description, affected_tables, query, agent_id, resolved, created_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, NOW())
             ON CONFLICT (id) DO NOTHING",
        )
        .bind(incident.id)
        .bind(incident.incident_type.to_string())
        .bind(incident.severity.to_string())
        .bind(&incident.description)
        .bind(&incident.affected_tables)
        .bind(&incident.query)
        .bind(&incident.agent_id)
        .bind(incident.resolved)
        .execute(&self.pool)
        .await?;

        // ── Step 1: LLM Analysis with injection-safe prompt ────────────────────
        let incident_json = serde_json::to_string(&incident)
            .unwrap_or_else(|_| format!("{:?}", incident));
        let bounded_prompt = build_incident_analysis_prompt(&incident_json);
        info!(
            "[orchestrator] Built bounded prompt for incident {} (nonce: {})",
            incident.id, bounded_prompt.nonce
        );

        // Call LLM — falls back to Ollama if Qwen budget exceeded
        let raw_analysis = self.llm_manager.analyze(&incident).await;

        let mut fix = match raw_analysis {
            Ok(analysis) => {
                // ── Step 2: Validate LLM output against strict schema ──────────
                match parse_analysis_response(&analysis.raw_response, incident.id) {
                    Ok(validated) => {
                        info!(
                            "[orchestrator] LLM output validated OK. root_cause='{}' confidence={:.2}",
                            validated.root_cause, validated.confidence
                        );
                        validated.suggested_fix
                    }
                    Err(e) => {
                        warn!(
                            "[orchestrator] LLM output validation failed: {}. Using fallback fix.",
                            e
                        );
                        self.audit_logger.emit(
                            AuditEventKind::LlmOutputRejected,
                            Some("orchestrator"),
                            Some(&incident.id.to_string()),
                            &format!("LLM output rejected: {}", e),
                            None,
                        ).await;
                        // Use the pre-validated analysis fix from the old path
                        analysis.suggested_fix
                    }
                }
            }
            Err(e) => {
                error!("[orchestrator] LLM analysis failed entirely: {:?}. Using safe fallback.", e);
                Fix {
                    id: Uuid::new_v4(),
                    incident_id: incident.id,
                    fix_type: FixType::Analyze,
                    description: "LLM unavailable — safe fallback: run ANALYZE".to_string(),
                    sql: Some("ANALYZE;".to_string()),
                    command: None,
                    risk_score: 0.05,
                    confidence: 0.8,
                    rollback_plan: None,
                    approved: false,
                    applied: false,
                }
            }
        };

        // ── Step 3: AST-based SQL validation ──────────────────────────────────
        if let Some(ref sql) = fix.sql {
            match validate_sql(sql) {
                Ok(level) => {
                    info!(
                        "[orchestrator] SQL safety level for fix {}: {:?}",
                        fix.id, level
                    );
                    if level == SqlSafetyLevel::Forbidden {
                        error!("[orchestrator] Fix {} SQL classified Forbidden — rejecting.", fix.id);
                        self.audit_logger.emit(
                            AuditEventKind::SqlValidationBlocked,
                            Some("orchestrator"),
                            Some(&fix.id.to_string()),
                            "SQL classified as Forbidden and rejected",
                            Some(serde_json::json!({ "sql": sql })),
                        ).await;
                        // Override with safe fallback
                        fix.sql = Some("ANALYZE;".to_string());
                        fix.fix_type = FixType::Analyze;
                        fix.description = "Fallback: Forbidden SQL replaced with safe ANALYZE".to_string();
                        fix.risk_score = 0.05;
                    }
                }
                Err(e) => {
                    warn!("[orchestrator] SQL validation error for fix {}: {}. Using fallback.", fix.id, e);
                    self.audit_logger.emit(
                        AuditEventKind::SqlValidationBlocked,
                        Some("orchestrator"),
                        Some(&fix.id.to_string()),
                        &format!("SQL validation error: {}", e),
                        None,
                    ).await;
                    fix.sql = Some("ANALYZE;".to_string());
                    fix.fix_type = FixType::Analyze;
                }
            }
        }

        // ── Step 4: Approval Engine — policy enforcement ───────────────────────
        match self.approval_engine.evaluate(&fix).await {
            Ok(ApprovalDecision::AutoApproved) => {
                info!("[orchestrator] Fix {} auto-approved by engine.", fix.id);
                fix.approved = true;
                self.audit_logger.emit(
                    AuditEventKind::FixAutoApproved,
                    Some("approval_engine"),
                    Some(&fix.id.to_string()),
                    &format!("Fix auto-approved: {}", fix.description),
                    Some(serde_json::json!({
                        "risk_score": fix.risk_score,
                        "fix_type": fix.fix_type.to_string(),
                    })),
                ).await;
            }
            Ok(_) => {
                // Should not happen — evaluate() only returns Ok for auto-approval
                warn!("[orchestrator] Unexpected OK from approval engine. Defaulting to pending.");
                fix.approved = false;
            }
            Err(ApprovalError::AutoApprovalRateLimitExceeded) => {
                warn!("[orchestrator] Rate limit hit — fix {} queued for human approval.", fix.id);
                fix.approved = false;
                self.audit_logger.emit(
                    AuditEventKind::AutoApprovalRateLimited,
                    Some("approval_engine"),
                    Some(&fix.id.to_string()),
                    "Auto-approval rate limit exceeded; fix queued for human review",
                    None,
                ).await;
            }
            Err(ApprovalError::HumanApprovalRequired { risk_level }) => {
                info!(
                    "[orchestrator] Fix {} queued for human approval (risk_level: {}).",
                    fix.id, risk_level
                );
                fix.approved = false;
                self.audit_logger.emit(
                    AuditEventKind::FixQueuedForApproval,
                    Some("approval_engine"),
                    Some(&fix.id.to_string()),
                    &format!("Human approval required (risk_level: {})", risk_level),
                    Some(serde_json::json!({ "risk_level": risk_level })),
                ).await;
            }
            Err(ApprovalError::ForbiddenSql) => {
                error!("[orchestrator] Fix {} rejected — Forbidden SQL.", fix.id);
                fix.approved = false;
                self.audit_logger.emit(
                    AuditEventKind::FixRejected,
                    Some("approval_engine"),
                    Some(&fix.id.to_string()),
                    "Fix rejected: Forbidden SQL",
                    None,
                ).await;
            }
            Err(e) => {
                error!("[orchestrator] Approval engine error for fix {}: {:?}", fix.id, e);
                fix.approved = false;
            }
        }

        // ── Step 5: Submit to legacy approval queue (for UI visibility) ────────
        let approval_req = ApprovalRequest {
            id: Uuid::new_v4(),
            incident_id: incident.id,
            fix: fix.clone(),
            risk_score: fix.risk_score,
            requester: "TAAFI AI Orchestrator".to_string(),
            created_at: Utc::now(),
        };
        if let Err(e) = self.approval_queue.submit(approval_req).await {
            warn!("[orchestrator] Failed to submit to approval queue (UI): {:?}", e);
        }

        Ok(fix)
    }
}
