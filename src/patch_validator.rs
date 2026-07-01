// Copyright 2026 Muhammad Waleed
// Licensed under the Apache License, Version 2.0
// Author: Muhammad Waleed

use crate::models::Fix;
use regex::Regex;

pub struct PatchValidator {
    whitelist: Vec<Regex>,
}

impl PatchValidator {
    pub fn new() -> Self {
        let patterns = vec![
            r"(?i)^\s*CREATE\s+(UNIQUE\s+)?INDEX\s+",
            r"(?i)^\s*ANALYZE\s+",
            r"(?i)^\s*VACUUM\s+",
            r"(?i)^\s*REINDEX\s+",
            r"(?i)^\s*SELECT\s+pg_terminate_backend\s*\(",
            r"(?i)^\s*CLIENT\s+KILL\s+",
            r"(?i)^\s*CONFIG\s+SET\s+slowlog-log-slower-than\s+",
            r"(?i)^\s*db\.killOp\s*\(",
            r"(?i)^\s*db\..+\.createIndex\s*\(",
        ];

        let whitelist = patterns.into_iter()
            .map(|p| Regex::new(p).expect("Invalid regex in whitelist"))
            .collect();

        Self { whitelist }
    }

    pub fn validate(&self, fix: &Fix) -> Result<(), String> {
        let sql_or_cmd = if let Some(ref sql) = fix.sql {
            sql.as_str()
        } else if let Some(ref cmd) = fix.command {
            cmd.as_str()
        } else {
            return Err("No SQL or command specified in fix".to_string());
        };

        let is_whitelisted = self.whitelist.iter().any(|re| re.is_match(sql_or_cmd));

        if !is_whitelisted {
            return Err("Security Block: Fix contains unwhitelisted operation type.".to_string());
        }

        Ok(())
    }

    pub fn calculate_risk_score(&self, fix: &Fix) -> f64 {
        let sql = fix.sql.as_deref().unwrap_or("");
        
        if sql.to_lowercase().contains("pg_terminate_backend") || sql.to_lowercase().contains("killop") {
            0.5 // High risk
        } else if sql.to_lowercase().contains("create index") {
            0.2 // Moderate risk
        } else {
            0.05 // Low risk (ANALYZE / VACUUM)
        }
    }
}
