// Copyright 2026 Muhammad Waleed
// Licensed under the Apache License, Version 2.0
// Author: Muhammad Waleed

//! AST-based SQL Validator
//! Classifies SQL statements into safety levels before execution.
//! Uses the `sqlparser` crate to walk the AST and reject dangerous constructs.

use sqlparser::dialect::GenericDialect;
use sqlparser::parser::Parser;
use sqlparser::ast::{Statement, Expr};
use thiserror::Error;
use tracing::{info, warn};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SqlSafetyLevel {
    /// Read-only SELECTs with no side effects
    SafeReadOnly,
    /// Safe maintenance ops: ANALYZE, VACUUM, REINDEX
    SafeMaintenance,
    /// Moderate-risk ops: CREATE INDEX, ALTER TABLE (requires 1 human approval)
    ModerateRisk,
    /// High-risk ops: DELETE, TRUNCATE, DROP, UPDATE without WHERE (requires 2-person approval)
    HighRisk,
    /// Absolutely forbidden: system catalog writes, COPY TO/FROM, pg_terminate non-backend
    Forbidden,
}

#[derive(Debug, Error)]
pub enum SqlValidationError {
    #[error("SQL parse error: {0}")]
    ParseError(String),
    #[error("SQL statement is forbidden: {reason}")]
    ForbiddenStatement { reason: String },
    #[error("Multiple statements are not allowed")]
    MultipleStatements,
    #[error("Empty SQL statement")]
    EmptyStatement,
}

/// Validates SQL and returns its safety level.
/// Returns `Err` only if the SQL is syntactically invalid or structurally forbidden.
pub fn validate_sql(sql: &str) -> Result<SqlSafetyLevel, SqlValidationError> {
    let sql = sql.trim();
    if sql.is_empty() {
        return Err(SqlValidationError::EmptyStatement);
    }

    let dialect = GenericDialect {};
    let statements = Parser::parse_sql(&dialect, sql)
        .map_err(|e| SqlValidationError::ParseError(e.to_string()))?;

    if statements.is_empty() {
        return Err(SqlValidationError::EmptyStatement);
    }
    if statements.len() > 1 {
        return Err(SqlValidationError::MultipleStatements);
    }

    let stmt = &statements[0];
    classify_statement(stmt)
}

fn classify_statement(stmt: &Statement) -> Result<SqlSafetyLevel, SqlValidationError> {
    match stmt {
        // ── READ-ONLY ──────────────────────────────────────────────────────────
        Statement::Query(_) => {
            info!("[sql_validator] Query classified: SafeReadOnly");
            Ok(SqlSafetyLevel::SafeReadOnly)
        }

        Statement::Explain { .. } => {
            info!("[sql_validator] EXPLAIN classified: SafeReadOnly");
            Ok(SqlSafetyLevel::SafeReadOnly)
        }

        // ── SAFE MAINTENANCE ──────────────────────────────────────────────────
        Statement::Analyze { .. } => {
            info!("[sql_validator] ANALYZE classified: SafeMaintenance");
            Ok(SqlSafetyLevel::SafeMaintenance)
        }

        Statement::Vacuum { .. } => {
            info!("[sql_validator] VACUUM classified: SafeMaintenance");
            Ok(SqlSafetyLevel::SafeMaintenance)
        }

        // ── MODERATE RISK ──────────────────────────────────────────────────────
        Statement::CreateIndex { .. } => {
            info!("[sql_validator] CREATE INDEX classified: ModerateRisk");
            Ok(SqlSafetyLevel::ModerateRisk)
        }

        Statement::AlterTable { .. } => {
            warn!("[sql_validator] ALTER TABLE classified: ModerateRisk");
            Ok(SqlSafetyLevel::ModerateRisk)
        }

        // ── HIGH RISK ──────────────────────────────────────────────────────────
        Statement::Delete(del) => {
            // DELETE without a WHERE clause is catastrophic
            if del.selection.is_none() {
                warn!("[sql_validator] DELETE without WHERE classified: HighRisk");
            } else {
                warn!("[sql_validator] DELETE with WHERE classified: HighRisk");
            }
            Ok(SqlSafetyLevel::HighRisk)
        }

        Statement::Update { selection, .. } => {
            if selection.is_none() {
                warn!("[sql_validator] UPDATE without WHERE classified: HighRisk");
            } else {
                warn!("[sql_validator] UPDATE with WHERE classified: HighRisk");
            }
            Ok(SqlSafetyLevel::HighRisk)
        }

        Statement::Truncate { .. } => {
            warn!("[sql_validator] TRUNCATE classified: HighRisk");
            Ok(SqlSafetyLevel::HighRisk)
        }

        Statement::Drop { .. } => {
            warn!("[sql_validator] DROP classified: HighRisk");
            Ok(SqlSafetyLevel::HighRisk)
        }

        // ── FORBIDDEN ──────────────────────────────────────────────────────────
        Statement::Copy { .. } => {
            Err(SqlValidationError::ForbiddenStatement {
                reason: "COPY statements are forbidden; use application-level ETL instead".to_string(),
            })
        }

        Statement::CreateTable { .. } => {
            // Schema creation is gated: allowed by the platform, not by the agent
            Err(SqlValidationError::ForbiddenStatement {
                reason: "CREATE TABLE is forbidden via agent; use migration tooling".to_string(),
            })
        }

        Statement::Insert { .. } => {
            Err(SqlValidationError::ForbiddenStatement {
                reason: "INSERT is forbidden from the agent; use application data paths".to_string(),
            })
        }

        // Any other statement is treated as forbidden
        other => {
            let reason = format!("Unrecognised or forbidden statement type: {:?}", std::mem::discriminant(other));
            Err(SqlValidationError::ForbiddenStatement { reason })
        }
    }
}

/// Check whether the safety level passes the autonomous auto-apply threshold.
/// Only `SafeReadOnly` and `SafeMaintenance` may be executed without human review.
pub fn is_auto_approvable(level: &SqlSafetyLevel) -> bool {
    matches!(level, SqlSafetyLevel::SafeReadOnly | SqlSafetyLevel::SafeMaintenance)
}

/// Check whether the safety level requires dual-human approval.
pub fn requires_dual_approval(level: &SqlSafetyLevel) -> bool {
    matches!(level, SqlSafetyLevel::HighRisk)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_select_is_safe() {
        let lvl = validate_sql("SELECT * FROM pg_stat_activity").unwrap();
        assert_eq!(lvl, SqlSafetyLevel::SafeReadOnly);
    }

    #[test]
    fn test_analyze_is_maintenance() {
        let lvl = validate_sql("ANALYZE").unwrap();
        assert_eq!(lvl, SqlSafetyLevel::SafeMaintenance);
    }

    #[test]
    fn test_create_index_is_moderate() {
        let lvl = validate_sql("CREATE INDEX idx_test ON orders(created_at)").unwrap();
        assert_eq!(lvl, SqlSafetyLevel::ModerateRisk);
    }

    #[test]
    fn test_delete_is_high_risk() {
        let lvl = validate_sql("DELETE FROM sessions WHERE expired = true").unwrap();
        assert_eq!(lvl, SqlSafetyLevel::HighRisk);
    }

    #[test]
    fn test_insert_is_forbidden() {
        let err = validate_sql("INSERT INTO logs VALUES (1, 'x')").unwrap_err();
        assert!(matches!(err, SqlValidationError::ForbiddenStatement { .. }));
    }

    #[test]
    fn test_copy_is_forbidden() {
        let err = validate_sql("COPY users FROM '/etc/passwd'").unwrap_err();
        assert!(matches!(err, SqlValidationError::ForbiddenStatement { .. }));
    }

    #[test]
    fn test_multiple_statements_rejected() {
        let err = validate_sql("SELECT 1; DROP TABLE users;").unwrap_err();
        assert!(matches!(err, SqlValidationError::MultipleStatements));
    }
}
