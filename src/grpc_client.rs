// Copyright 2026 Muhammad Waleed
// Licensed under the Apache License, Version 2.0
// Author: Muhammad Waleed

use crate::models::{Fix, FixResult};
use crate::grpc_server::agent_grpc::agent_service_client::AgentServiceClient;
use crate::grpc_server::agent_grpc::{FixRequest, FixData};
use tracing::info;

pub struct OrchestratorGrpcClient;

impl OrchestratorGrpcClient {
    pub fn new() -> Self {
        Self
    }

    pub async fn push_fix_to_agent(&self, agent_url: &str, fix: Fix) -> Result<FixResult, Box<dyn std::error::Error + Send + Sync>> {
        info!("Pushing approved fix {} to agent at {}", fix.id, agent_url);
        
        let channel = tonic::transport::Endpoint::from_shared(agent_url.to_string())?
            .connect()
            .await?;

        let mut client = AgentServiceClient::new(channel);

        let fix_data = FixData {
            id: fix.id.to_string(),
            incident_id: fix.incident_id.to_string(),
            fix_type: fix.fix_type.to_string(),
            description: fix.description.clone(),
            sql: fix.sql.unwrap_or_default(),
            command: fix.command.unwrap_or_default(),
            risk_score: fix.risk_score,
            confidence: fix.confidence,
            rollback_plan: fix.rollback_plan.unwrap_or_default(),
            approved: fix.approved,
            applied: fix.applied,
        };

        let request = tonic::Request::new(FixRequest {
            agent_id: "orchestrator".to_string(),
            incident_id: fix.incident_id.to_string(),
            fix: Some(fix_data),
        });

        let response = client.request_fix(request).await?.into_inner();

        Ok(FixResult {
            fix_id: fix.id,
            success: response.success,
            message: response.message,
            execution_time_ms: response.execution_time_ms,
        })
    }
}
