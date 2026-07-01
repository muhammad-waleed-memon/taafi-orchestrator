// Copyright 2026 Muhammad Waleed
// Licensed under the Apache License, Version 2.0
// Author: Muhammad Waleed

use crate::models::{ApprovalRecord, ApprovalRequest, ApprovalStatus, Fix, FixType};
use sqlx::{PgPool, Row};
use uuid::Uuid;
use chrono::Utc;
use tracing::info;

pub struct ApprovalQueue {
    pool: PgPool,
}

impl ApprovalQueue {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    pub async fn init(&self) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        sqlx::query(
            "CREATE TABLE IF NOT EXISTS approvals (
                id UUID PRIMARY KEY,
                incident_id UUID NOT NULL,
                fix_id UUID NOT NULL,
                fix_type TEXT NOT NULL,
                description TEXT NOT NULL,
                sql TEXT,
                command TEXT,
                risk_score DOUBLE PRECISION NOT NULL,
                status TEXT NOT NULL,
                requester TEXT NOT NULL,
                reviewer TEXT,
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                reviewed_at TIMESTAMPTZ
            )"
        )
        .execute(&self.pool)
        .await?;

        Ok(())
    }

    pub async fn submit(&self, request: ApprovalRequest) -> Result<Uuid, Box<dyn std::error::Error + Send + Sync>> {
        let status_str = if request.risk_score < 0.3 {
            "Approved"
        } else {
            "Pending"
        };

        sqlx::query(
            "INSERT INTO approvals (id, incident_id, fix_id, fix_type, description, sql, command, risk_score, status, requester, created_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)"
        )
        .bind(request.id)
        .bind(request.incident_id)
        .bind(request.fix.id)
        .bind(request.fix.fix_type.to_string())
        .bind(&request.fix.description)
        .bind(&request.fix.sql)
        .bind(&request.fix.command)
        .bind(request.risk_score)
        .bind(status_str)
        .bind(&request.requester)
        .bind(request.created_at)
        .execute(&self.pool)
        .await?;

        info!("Approval request {} submitted (status: {})", request.id, status_str);
        Ok(request.id)
    }

    pub async fn approve(&self, id: Uuid, reviewer: &str) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        sqlx::query(
            "UPDATE approvals SET status = 'Approved', reviewer = $1, reviewed_at = $2 WHERE id = $3"
        )
        .bind(reviewer)
        .bind(Utc::now())
        .bind(id)
        .execute(&self.pool)
        .await?;

        info!("Approval request {} approved by {}", id, reviewer);
        Ok(())
    }

    pub async fn reject(&self, id: Uuid, reviewer: &str) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        sqlx::query(
            "UPDATE approvals SET status = 'Rejected', reviewer = $1, reviewed_at = $2 WHERE id = $3"
        )
        .bind(reviewer)
        .bind(Utc::now())
        .bind(id)
        .execute(&self.pool)
        .await?;

        info!("Approval request {} rejected by {}", id, reviewer);
        Ok(())
    }

    pub async fn list_pending(&self) -> Result<Vec<ApprovalRecord>, Box<dyn std::error::Error + Send + Sync>> {
        let rows = sqlx::query("SELECT * FROM approvals WHERE status = 'Pending'")
            .fetch_all(&self.pool)
            .await?;

        let mut list = Vec::new();
        for r in rows {
            list.push(self.row_to_record(r)?);
        }
        Ok(list)
    }

    pub async fn list_history(&self, limit: i64) -> Result<Vec<ApprovalRecord>, Box<dyn std::error::Error + Send + Sync>> {
        let rows = sqlx::query("SELECT * FROM approvals WHERE status != 'Pending' ORDER BY reviewed_at DESC LIMIT $1")
            .bind(limit)
            .fetch_all(&self.pool)
            .await?;

        let mut list = Vec::new();
        for r in rows {
            list.push(self.row_to_record(r)?);
        }
        Ok(list)
    }

    fn row_to_record(&self, row: sqlx::postgres::PgRow) -> Result<ApprovalRecord, Box<dyn std::error::Error + Send + Sync>> {
        let fix_type_str: String = row.get("fix_type");
        let fix_type = match fix_type_str.as_str() {
            "CreateIndex" => FixType::CreateIndex,
            "Analyze" => FixType::Analyze,
            "Vacuum" => FixType::Vacuum,
            "Reindex" => FixType::Reindex,
            "TerminateBackend" => FixType::TerminateBackend,
            "ConfigChange" => FixType::ConfigChange,
            "KillOp" => FixType::KillOp,
            _ => FixType::Custom,
        };

        let status_str: String = row.get("status");
        let status = match status_str.as_str() {
            "Approved" => ApprovalStatus::Approved,
            "Rejected" => ApprovalStatus::Rejected,
            "Expired" => ApprovalStatus::Expired,
            _ => ApprovalStatus::Pending,
        };

        let fix = Fix {
            id: row.get("fix_id"),
            incident_id: row.get("incident_id"),
            fix_type,
            description: row.get("description"),
            sql: row.get("sql"),
            command: row.get("command"),
            risk_score: row.get("risk_score"),
            confidence: 0.9,
            rollback_plan: None,
            approved: status == ApprovalStatus::Approved,
            applied: false,
        };

        Ok(ApprovalRecord {
            id: row.get("id"),
            request: ApprovalRequest {
                id: row.get("id"),
                incident_id: row.get("incident_id"),
                fix,
                risk_score: row.get("risk_score"),
                requester: row.get("requester"),
                created_at: row.get("created_at"),
            },
            status,
            reviewer: row.get("reviewer"),
            reviewed_at: row.get("reviewed_at"),
        })
    }
}
