// Copyright 2026 Muhammad Waleed
// Licensed under the Apache License, Version 2.0
// Author: Muhammad Waleed

use crate::models::{Incident, Severity, IncidentType, Fix, FixType};
use crate::orchestrator::Orchestrator;
use std::sync::Arc;
use tonic::{Request, Response, Status};
use uuid::Uuid;
use chrono::Utc;

pub mod agent_grpc {
    tonic::include_proto!("taafi.agent");
}

use agent_grpc::agent_service_server::AgentService;
use agent_grpc::{
    MetricsRequest, MetricsResponse, IncidentReport, IncidentResponse,
    FixRequest, FixResponse, HeartbeatRequest, HeartbeatResponse,
    StatusRequest, StatusResponse, FixData
};

pub struct AgentServiceImpl {
    orchestrator: Arc<Orchestrator>,
}

impl AgentServiceImpl {
    pub fn new(orchestrator: Arc<Orchestrator>) -> Self {
        Self { orchestrator }
    }
}

#[tonic::async_trait]
impl AgentService for AgentServiceImpl {
    async fn report_metrics(&self, request: Request<MetricsRequest>) -> Result<Response<MetricsResponse>, Status> {
        let req = request.into_inner();
        
        let metrics: Vec<crate::models::Metric> = req.metrics.iter().map(|m| {
            crate::models::Metric {
                name: m.name.clone(),
                value: m.value,
                labels: m.labels.clone(),
                timestamp: chrono::DateTime::from_timestamp_millis(m.timestamp)
                    .unwrap_or_else(|| Utc::now())
                    .into(),
            }
        }).collect();

        if let Err(e) = self.orchestrator.metrics_aggregator.store_metrics(&req.agent_id, &metrics).await {
            return Err(Status::internal(e.to_string()));
        }

        Ok(Response::new(MetricsResponse { success: true }))
    }

    async fn report_incident(&self, request: Request<IncidentReport>) -> Result<Response<IncidentResponse>, Status> {
        let req = request.into_inner();
        let inc_data = req.incident.ok_or_else(|| Status::invalid_argument("No incident provided"))?;

        let severity = match inc_data.severity.as_str() {
            "Critical" => Severity::Critical,
            "High" => Severity::High,
            "Medium" => Severity::Medium,
            "Low" => Severity::Low,
            _ => Severity::Info,
        };

        let incident_type = match inc_data.incident_type.as_str() {
            "Deadlock" => IncidentType::Deadlock,
            "SlowQuery" => IncidentType::SlowQuery,
            "HighMemory" => IncidentType::HighMemory,
            "ReplicationLag" => IncidentType::ReplicationLag,
            "ConnectionExhaustion" => IncidentType::ConnectionExhaustion,
            "HighCpu" => IncidentType::HighCpu,
            "DiskPressure" => IncidentType::DiskPressure,
            _ => IncidentType::Unknown,
        };

        let incident = Incident {
            id: Uuid::parse_str(&inc_data.id).unwrap_or_else(|_| Uuid::new_v4()),
            incident_type,
            severity,
            description: inc_data.description.clone(),
            affected_tables: inc_data.affected_tables.clone(),
            query: Some(inc_data.query.clone()),
            timestamp: Utc::now(),
            agent_id: req.agent_id.clone(),
            resolved: inc_data.resolved,
        };

        // Handle the incident through LLM + Approval sequence
        match self.orchestrator.handle_incident(incident).await {
            Ok(fix) => {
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
                
                Ok(Response::new(IncidentResponse {
                    success: true,
                    incident_id: inc_data.id,
                    has_suggested_fix: true,
                    suggested_fix: Some(fix_data),
                }))
            }
            Err(e) => {
                Err(Status::internal(format!("Failed to process incident: {}", e)))
            }
        }
    }

    async fn request_fix(&self, _request: Request<FixRequest>) -> Result<Response<FixResponse>, Status> {
        Ok(Response::new(FixResponse {
            success: false,
            message: "Orchestrator pushes fixes; does not serve pull request fixes directly".to_string(),
            execution_time_ms: 0,
        }))
    }

    async fn heartbeat(&self, request: Request<HeartbeatRequest>) -> Result<Response<HeartbeatResponse>, Status> {
        let req = request.into_inner();
        self.orchestrator.register_agent_heartbeat(&req.agent_id, &req.db_type).await;
        Ok(Response::new(HeartbeatResponse { ack: true, request_sync: false }))
    }

    async fn get_status(&self, request: Request<StatusRequest>) -> Result<Response<StatusResponse>, Status> {
        let req = request.into_inner();
        let agent_id = req.agent_id;
        Ok(Response::new(StatusResponse {
            agent_id,
            status: "running".to_string(),
            uptime_secs: 100,
            db_type: "postgresql".to_string(),
            connected: true,
            incident_count: 0,
            fix_count: 0,
        }))
    }
}
