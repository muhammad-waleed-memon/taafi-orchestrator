// Copyright 2026 Muhammad Waleed
// Licensed under the Apache License, Version 2.0
// Author: Muhammad Waleed

mod config;
mod logger;
mod models;
mod crypto_engine;
mod llm_manager;
mod patch_generator;
mod patch_validator;
mod approval_queue;
mod memory_sync;
mod metrics_aggregator;
mod grpc_server;
mod grpc_client;
mod dashboard_api;
mod cloud_provider;
mod orchestrator;

use config::Config;
use logger::init_logger;
use cloud_provider::AlibabaCloudClient;
use orchestrator::Orchestrator;
use grpc_server::AgentServiceImpl;
use grpc_server::agent_grpc::agent_service_server::AgentServiceServer;
use dashboard_api::DashboardApi;

use std::sync::Arc;
use std::net::SocketAddr;
use tracing::{info, warn, error};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    // Load config from environment variables
    let config = Config::load()?;
    
    std::env::set_var("RUST_LOG", &config.rust_log);
    init_logger()?;

    info!("============================================================");
    info!(" TAAFI AI Orchestrator Starting...");
    info!(" Version: 0.1.0");
    info!(" GRPC Port: {}", config.grpc_port);
    info!(" HTTP Port: {}", config.http_port);
    info!("============================================================");

    // Proof of Alibaba Cloud Deployment (Section H)
    let alibaba_client = AlibabaCloudClient::new();
    match alibaba_client.get_instance_metadata().await {
        Ok(metadata) => {
            info!("Alibaba Cloud Deployment Proof: Instance={}, Region={}, Zone={}", 
                metadata.instance_id, metadata.region_id, metadata.zone_id);
            
            if let Err(e) = alibaba_client.verify_gdpr_compliance(&metadata) {
                error!("GDPR COMPLIANCE FAILURE: {:?}", e);
                return Err(Box::new(e));
            }
        }
        Err(e) => {
            warn!("Alibaba Cloud Metadata check skipped: Not running on Alibaba ECS: {:?}", e);
        }
    }

    // Initialize orchestrator central brain
    let orchestrator = Arc::new(Orchestrator::new(config.clone()).await?);

    // Setup Postgres tables for incidents if they don't exist
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS incidents (
            id UUID PRIMARY KEY,
            incident_type TEXT NOT NULL,
            severity TEXT NOT NULL,
            description TEXT NOT NULL,
            affected_tables TEXT[],
            query TEXT,
            agent_id TEXT NOT NULL,
            resolved BOOLEAN NOT NULL DEFAULT FALSE,
            created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        )"
    )
    .execute(&orchestrator.pool)
    .await?;

    // Start gRPC server for agents
    let grpc_orchestrator = orchestrator.clone();
    let grpc_addr = SocketAddr::from(([0, 0, 0, 0], config.grpc_port));
    tokio::spawn(async move {
        let service = AgentServiceImpl::new(grpc_orchestrator);
        info!("Starting tonic gRPC Orchestrator Server on {}", grpc_addr);
        if let Err(e) = tonic::transport::Server::builder()
            .add_service(AgentServiceServer::new(service))
            .serve(grpc_addr)
            .await 
        {
            error!("gRPC Server encountered error: {:?}", e);
        }
    });

    // Start Axum REST API for Dashboard UI
    let api = DashboardApi::new(orchestrator.clone());
    api.start(config.http_port).await?;

    Ok(())
}
