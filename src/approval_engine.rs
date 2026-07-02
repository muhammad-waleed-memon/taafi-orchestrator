// Copyright 2026 Muhammad Waleed
// Licensed under the Apache License, Version 2.0
// Author: Muhammad Waleed

//! Approval Engine
//! Enforces zero-trust fix approval policies:
//!   - SafeReadOnly / SafeMaintenance → autonomous auto-approval (rate limited)
//!   - ModerateRisk                  → single human approval required
//!   - HighRisk                      → dual-human approval required (2 distinct reviewers)
//!   - Forbidden                     → always rejected, never queued

use crate::models::Fix;
use crate::sql_validator::{validate_sql, SqlSafetyLevel, SqlValidationError};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Mutex;
use tracing::{info, warn, error};
use thiserror::Error;
use uuid::Uuid;

/// Maximum number of autonomous approvals allowed per hour.
const MAX_AUTO_APPROVALS_PER_HOUR: u32 = 10;

#[derive(Debug, Error)]
pub enum ApprovalError {
    #[error("Fix rejected: SQL validation failed: {0}")]
    ValidationFailed(#[from] SqlValidationError),
    #[error("Fix rejected: Forbidden SQL statement")]
    ForbiddenSql,
    #[error("Auto-approval rate limit exceeded ({MAX_AUTO_APPROVALS_PER_HOUR}/hr). Fix queued for human review.")]
    AutoApprovalRateLimitExceeded,
    #[error("Human approval required (risk level: {risk_level})")]
    HumanApprovalRequired { risk_level: String },
    #[error("Dual human approval required; only {approved} of 2 distinct reviewers have approved")]
    DualApprovalRequired { approved: u32 },
    #[error("Duplicate reviewer: {reviewer}. Two distinct reviewers required.")]
    DuplicateReviewer { reviewer: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApprovalDecision {
    /// Autonomous approval — no human needed
    AutoApproved,
    /// Awaiting single human approval
    PendingSingleApproval,
    /// Awaiting a second distinct human approval
    PendingDualApproval { first_reviewer: String },
    /// Fully approved by required reviewers
    HumanApproved { reviewers: Vec<String> },
    /// Rejected (forbidden or policy violation)
    Rejected { reason: String },
}

/// Sliding-window rate limiter for auto-approvals.
struct AutoApprovalWindow {
    timestamps: Vec<Instant>,
}

impl AutoApprovalWindow {
    fn new() -> Self {
        Self { timestamps: Vec::new() }
    }

    /// Returns `true` if we are still within the hourly budget, and records the approval.
    fn try_consume(&mut self) -> bool {
        let now = Instant::now();
        let window = Duration::from_secs(3600);

        // Prune timestamps older than 1 hour
        self.timestamps.retain(|&ts| now.duration_since(ts) < window);

        if self.timestamps.len() < MAX_AUTO_APPROVALS_PER_HOUR as usize {
            self.timestamps.push(now);
            true
        } else {
            false
        }
    }

    fn count(&self) -> usize {
        let now = Instant::now();
        let window = Duration::from_secs(3600);
        self.timestamps.iter()
            .filter(|&&ts| now.duration_since(ts) < window)
            .count()
    }
}

/// In-flight approval state for a single fix.
#[derive(Debug, Clone)]
pub struct PendingApproval {
    pub fix_id: Uuid,
    pub safety_level: SqlSafetyLevel,
    pub decision: ApprovalDecision,
    pub reviewers: Vec<String>,
    pub created_at: std::time::SystemTime,
}

pub struct ApprovalEngine {
    /// Tracks pending fix approvals keyed by fix_id
    pending: Arc<Mutex<HashMap<Uuid, PendingApproval>>>,
    /// Sliding window rate limiter for auto-approvals
    rate_limiter: Arc<Mutex<AutoApprovalWindow>>,
}

impl ApprovalEngine {
    pub fn new() -> Self {
        Self {
            pending: Arc::new(Mutex::new(HashMap::new())),
            rate_limiter: Arc::new(Mutex::new(AutoApprovalWindow::new())),
        }
    }

    /// Evaluate a fix and return its approval decision.
    /// This is the central policy enforcement point.
    pub async fn evaluate(&self, fix: &Fix) -> Result<ApprovalDecision, ApprovalError> {
        // If there is no SQL, treat as low-risk command (e.g. pg_terminate_backend)
        let safety_level = if let Some(ref sql) = fix.sql {
            validate_sql(sql)?
        } else {
            // No SQL → command-only fix; treat as SafeMaintenance
            SqlSafetyLevel::SafeMaintenance
        };

        info!(
            "[approval_engine] Fix {} | type={:?} | risk={:.2} | safety_level={:?}",
            fix.id, fix.fix_type, fix.risk_score, safety_level
        );

        match &safety_level {
            SqlSafetyLevel::SafeReadOnly | SqlSafetyLevel::SafeMaintenance => {
                // Rate-limited autonomous approval
                let mut window = self.rate_limiter.lock().await;
                if window.try_consume() {
                    info!(
                        "[approval_engine] Fix {} AUTO-APPROVED. Hourly auto-approvals used: {}/{}",
                        fix.id,
                        window.count(),
                        MAX_AUTO_APPROVALS_PER_HOUR
                    );
                    let decision = ApprovalDecision::AutoApproved;
                    self.record_decision(fix.id, safety_level, decision.clone(), vec![]).await;
                    Ok(decision)
                } else {
                    warn!(
                        "[approval_engine] Auto-approval rate limit hit. Fix {} queued for human review.",
                        fix.id
                    );
                    let decision = ApprovalDecision::PendingSingleApproval;
                    self.record_decision(fix.id, safety_level, decision.clone(), vec![]).await;
                    Err(ApprovalError::AutoApprovalRateLimitExceeded)
                }
            }

            SqlSafetyLevel::ModerateRisk => {
                warn!("[approval_engine] Fix {} requires single human approval (ModerateRisk).", fix.id);
                let decision = ApprovalDecision::PendingSingleApproval;
                self.record_decision(fix.id, safety_level, decision.clone(), vec![]).await;
                Err(ApprovalError::HumanApprovalRequired { risk_level: "ModerateRisk".to_string() })
            }

            SqlSafetyLevel::HighRisk => {
                warn!("[approval_engine] Fix {} requires DUAL human approval (HighRisk).", fix.id);
                let decision = ApprovalDecision::PendingDualApproval { first_reviewer: String::new() };
                self.record_decision(fix.id, safety_level, decision.clone(), vec![]).await;
                Err(ApprovalError::HumanApprovalRequired { risk_level: "HighRisk".to_string() })
            }

            SqlSafetyLevel::Forbidden => {
                error!("[approval_engine] Fix {} REJECTED — Forbidden SQL.", fix.id);
                let decision = ApprovalDecision::Rejected { reason: "Forbidden SQL".to_string() };
                self.record_decision(fix.id, safety_level, decision.clone(), vec![]).await;
                Err(ApprovalError::ForbiddenSql)
            }
        }
    }

    /// Record a reviewer's approval for a pending fix.
    /// Enforces dual-approval policy for HighRisk fixes.
    pub async fn record_human_approval(
        &self,
        fix_id: Uuid,
        reviewer: &str,
    ) -> Result<ApprovalDecision, ApprovalError> {
        let mut pending_map = self.pending.lock().await;
        let entry = match pending_map.get_mut(&fix_id) {
            Some(e) => e,
            None => {
                return Err(ApprovalError::HumanApprovalRequired {
                    risk_level: "Unknown — fix not in pending queue".to_string(),
                });
            }
        };

        // Prevent duplicate reviewer
        if entry.reviewers.contains(&reviewer.to_string()) {
            return Err(ApprovalError::DuplicateReviewer { reviewer: reviewer.to_string() });
        }

        entry.reviewers.push(reviewer.to_string());

        let required_approvals = match entry.safety_level {
            SqlSafetyLevel::HighRisk => 2,
            _ => 1,
        };

        if entry.reviewers.len() >= required_approvals {
            let decision = ApprovalDecision::HumanApproved { reviewers: entry.reviewers.clone() };
            entry.decision = decision.clone();
            info!(
                "[approval_engine] Fix {} fully approved by reviewers: {:?}",
                fix_id, entry.reviewers
            );
            Ok(decision)
        } else {
            let first = entry.reviewers[0].clone();
            let decision = ApprovalDecision::PendingDualApproval { first_reviewer: first };
            entry.decision = decision.clone();
            warn!(
                "[approval_engine] Fix {} partially approved (1/2 reviewers). Awaiting second reviewer.",
                fix_id
            );
            Err(ApprovalError::DualApprovalRequired { approved: 1 })
        }
    }

    /// List all pending approvals.
    pub async fn list_pending(&self) -> Vec<PendingApproval> {
        let map = self.pending.lock().await;
        map.values()
            .filter(|p| matches!(
                p.decision,
                ApprovalDecision::PendingSingleApproval |
                ApprovalDecision::PendingDualApproval { .. }
            ))
            .cloned()
            .collect()
    }

    /// How many auto-approvals have been used this hour?
    pub async fn auto_approval_count(&self) -> usize {
        self.rate_limiter.lock().await.count()
    }

    async fn record_decision(
        &self,
        fix_id: Uuid,
        safety_level: SqlSafetyLevel,
        decision: ApprovalDecision,
        reviewers: Vec<String>,
    ) {
        let mut map = self.pending.lock().await;
        map.insert(fix_id, PendingApproval {
            fix_id,
            safety_level,
            decision,
            reviewers,
            created_at: std::time::SystemTime::now(),
        });
    }
}

impl Default for ApprovalEngine {
    fn default() -> Self {
        Self::new()
    }
}
