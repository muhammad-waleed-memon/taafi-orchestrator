// Copyright 2026 Muhammad Waleed
// Licensed under the Apache License, Version 2.0
// Author: Muhammad Waleed

use crate::models::{AgentRegistration, Incident, Fix, ApprovalRequest, LLMError, FixType};
use crate::config::Config;
use crate::llm_manager::LLMManager;
use crate::approval_queue::ApprovalQueue;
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

        let metrics_aggregator = Arc::new(MetricsAggregator::new(pool.clone()));
        metrics_aggregator.init().await?;

        let memory_sync = Arc::new(MemorySync::new());

        Ok(Self {
            config,
            agents,
            llm_manager,
            approval_queue,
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
            hostname: "localhost".to_string(), // Mock
            connected_at: Utc::now(),
        });
        info!("Agent {} registered/updated in active list.", agent_id);
    }

    pub async fn handle_incident(&self, incident: Incident) -> Result<Fix, Box<dyn std::error::Error + Send + Sync>> {
        info!("Orchestrator handling incident {} (type: {:?})", incident.id, incident.incident_type);

        // Store incident in long-term RDS PostgreSQL storage
        sqlx::query(
            "INSERT INTO incidents (id, incident_type, severity, description, affected_tables, query, agent_id, resolved, created_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, NOW())
             ON CONFLICT (id) DO NOTHING"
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

        // 1. Analyze with LLM Manager
        let analysis = self.llm_manager.analyze(&incident).await?;

        // 2. Generate and validate the fix patch
        let patch_gen = PatchGenerator::new();
        let mut fix = patch_gen.generate_fix(&analysis, &incident);
        
        let patch_val = PatchValidator::new();
        
        if let Err(e) = patch_val.validate(&fix) {
            warn!("LLM generated patch failed validation: {}. Reverting to safe default.", e);
            // Default safe fallback fix (ANALYZE / VACUUM)
            fix = Fix {
                id: Uuid::new_v4(),
                incident_id: incident.id,
                fix_type: FixType::Analyze,
                description: "Security Fallback: Run ANALYZE to refresh query planner metadata safely.".to_string(),
                sql: Some("ANALYZE;".to_string()),
                command: None,
                risk_score: 0.05,
                confidence: 0.8,
                rollback_plan: None,
                approved: true,
                applied: false,
            };
        }

        // 3. Route based on risk score
        let risk = patch_val.calculate_risk_score(&fix);
        fix.risk_score = risk;

        let approval_req = ApprovalRequest {
            id: Uuid::new_v4(),
            incident_id: incident.id,
            fix: fix.clone(),
            risk_score: risk,
            requester: "TAAFI AI Orchestrator".to_string(),
            created_at: Utc::now(),
        };

        let approval_id = self.approval_queue.submit(approval_req).await?;

        if risk < 0.3 {
            info!("Incident {} auto-approved (Risk score: {:.2}).", incident.id, risk);
            fix.approved = true;
        } else {
            info!("Incident {} requires human verification (Risk score: {:.2}, Approval ID: {}).", incident.id, risk, approval_id);
            fix.approved = false;
        }

        Ok(fix)
    }
}
