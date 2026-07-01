// Copyright 2026 Muhammad Waleed
// Licensed under the Apache License, Version 2.0
// Author: Muhammad Waleed

use crate::models::Metric;
use sqlx::{PgPool, Row};
use tracing::info;

pub struct MetricsAggregator {
    pool: PgPool,
}

impl MetricsAggregator {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    pub async fn init(&self) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        sqlx::query(
            "CREATE TABLE IF NOT EXISTS metrics (
                id SERIAL PRIMARY KEY,
                agent_id TEXT NOT NULL,
                name TEXT NOT NULL,
                value DOUBLE PRECISION NOT NULL,
                timestamp TIMESTAMPTZ NOT NULL
            )"
        )
        .execute(&self.pool)
        .await?;

        Ok(())
    }

    pub async fn store_metrics(&self, agent_id: &str, metrics: &[Metric]) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        for m in metrics {
            sqlx::query("INSERT INTO metrics (agent_id, name, value, timestamp) VALUES ($1, $2, $3, $4)")
                .bind(agent_id)
                .bind(&m.name)
                .bind(m.value)
                .bind(m.timestamp)
                .execute(&self.pool)
                .await?;
        }
        
        info!("Stored {} metrics for agent {}", metrics.len(), agent_id);
        Ok(())
    }
}
