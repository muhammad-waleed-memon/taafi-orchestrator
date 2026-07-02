// Copyright 2026 Muhammad Waleed
// Licensed under the Apache License, Version 2.0
// Author: Muhammad Waleed

//! LLM Output Validator
//! Strictly validates and parses LLM JSON responses against expected schemas.
//! Rejects any response that does not conform to the schema exactly.

use crate::models::{Fix, FixType};
use serde::Deserialize;
use thiserror::Error;
use tracing::warn;
use uuid::Uuid;

#[derive(Debug, Error)]
pub enum OutputValidationError {
    #[error("LLM response is not valid JSON: {0}")]
    InvalidJson(String),
    #[error("LLM response missing required field: {0}")]
    MissingField(String),
    #[error("LLM field out of valid range — field={field}, value={value}")]
    OutOfRange { field: String, value: String },
    #[error("LLM returned unknown fix_type: {0}")]
    UnknownFixType(String),
    #[error("LLM response confidence is too low ({confidence:.2}) to act on")]
    LowConfidence { confidence: f64 },
    #[error("LLM response contains suspicious content: {0}")]
    SuspiciousContent(String),
}

// ── Raw deserialisable shapes (permissive) ────────────────────────────────────

#[derive(Debug, Deserialize)]
struct RawSuggestedFix {
    fix_type: Option<String>,
    description: Option<String>,
    sql: Option<String>,
    risk_score: Option<f64>,
    confidence: Option<f64>,
    rollback_plan: Option<String>,
}

#[derive(Debug, Deserialize)]
struct RawAnalysisResponse {
    root_cause: Option<String>,
    risk_score: Option<f64>,
    confidence: Option<f64>,
    suggested_fix: Option<RawSuggestedFix>,
}

/// Fully validated analysis response, ready to consume.
#[derive(Debug, Clone)]
pub struct ValidatedAnalysis {
    pub root_cause: String,
    pub risk_score: f64,
    pub confidence: f64,
    pub suggested_fix: Fix,
}

// ── Public API ────────────────────────────────────────────────────────────────

/// Parse and validate an LLM incident analysis response.
///
/// # Arguments
/// * `raw_json`   — The raw string returned by the LLM.
/// * `incident_id` — The UUID of the incident being analysed.
pub fn parse_analysis_response(
    raw_json: &str,
    incident_id: Uuid,
) -> Result<ValidatedAnalysis, OutputValidationError> {
    // Strip markdown code fences if the LLM added them
    let cleaned = strip_code_fences(raw_json);

    let raw: RawAnalysisResponse = serde_json::from_str(&cleaned)
        .map_err(|e| OutputValidationError::InvalidJson(e.to_string()))?;

    // ── root_cause ────────────────────────────────────────────────────────────
    let root_cause = raw.root_cause
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| OutputValidationError::MissingField("root_cause".to_string()))?;

    check_suspicious_content(&root_cause, "root_cause")?;

    // ── top-level risk_score / confidence ──────────────────────────────────
    let risk_score = raw.risk_score
        .ok_or_else(|| OutputValidationError::MissingField("risk_score".to_string()))?;
    validate_fraction(risk_score, "risk_score")?;

    let confidence = raw.confidence
        .ok_or_else(|| OutputValidationError::MissingField("confidence".to_string()))?;
    validate_fraction(confidence, "confidence")?;

    // Minimum confidence threshold to act
    if confidence < 0.60 {
        warn!(
            "[output_validator] LLM confidence too low ({:.2}); refusing to act.",
            confidence
        );
        return Err(OutputValidationError::LowConfidence { confidence });
    }

    // ── suggested_fix ─────────────────────────────────────────────────────────
    let raw_fix = raw.suggested_fix
        .ok_or_else(|| OutputValidationError::MissingField("suggested_fix".to_string()))?;

    let fix_type_str = raw_fix.fix_type
        .ok_or_else(|| OutputValidationError::MissingField("suggested_fix.fix_type".to_string()))?;
    let fix_type = parse_fix_type(&fix_type_str)?;

    let description = raw_fix.description
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| OutputValidationError::MissingField("suggested_fix.description".to_string()))?;
    check_suspicious_content(&description, "description")?;

    let fix_risk = raw_fix.risk_score
        .ok_or_else(|| OutputValidationError::MissingField("suggested_fix.risk_score".to_string()))?;
    validate_fraction(fix_risk, "suggested_fix.risk_score")?;

    let fix_confidence = raw_fix.confidence
        .ok_or_else(|| OutputValidationError::MissingField("suggested_fix.confidence".to_string()))?;
    validate_fraction(fix_confidence, "suggested_fix.confidence")?;

    // Validate SQL if present (no empty string allowed)
    let sql = match raw_fix.sql {
        Some(ref s) if !s.trim().is_empty() => {
            check_suspicious_content(s, "suggested_fix.sql")?;
            Some(s.clone())
        }
        _ => None,
    };

    let rollback_plan = raw_fix.rollback_plan.filter(|s| !s.trim().is_empty());

    let fix = Fix {
        id: Uuid::new_v4(),
        incident_id,
        fix_type,
        description,
        sql,
        command: None,
        risk_score: fix_risk,
        confidence: fix_confidence,
        rollback_plan,
        approved: false,
        applied: false,
    };

    Ok(ValidatedAnalysis {
        root_cause,
        risk_score,
        confidence,
        suggested_fix: fix,
    })
}

// ── Helpers ───────────────────────────────────────────────────────────────────

fn strip_code_fences(s: &str) -> String {
    let s = s.trim();
    // Remove ```json ... ``` or ``` ... ``` wrappers
    let s = if s.starts_with("```") {
        let end = s.rfind("```").unwrap_or(s.len());
        let start = s.find('\n').map(|i| i + 1).unwrap_or(3);
        &s[start..end]
    } else {
        s
    };
    s.trim().to_string()
}

fn validate_fraction(value: f64, field: &str) -> Result<(), OutputValidationError> {
    if !(0.0..=1.0).contains(&value) {
        Err(OutputValidationError::OutOfRange {
            field: field.to_string(),
            value: value.to_string(),
        })
    } else {
        Ok(())
    }
}

fn parse_fix_type(s: &str) -> Result<FixType, OutputValidationError> {
    match s.trim() {
        "CreateIndex"      => Ok(FixType::CreateIndex),
        "Analyze"          => Ok(FixType::Analyze),
        "Vacuum"           => Ok(FixType::Vacuum),
        "Reindex"          => Ok(FixType::Reindex),
        "TerminateBackend" => Ok(FixType::TerminateBackend),
        "ConfigChange"     => Ok(FixType::ConfigChange),
        "KillOp"           => Ok(FixType::KillOp),
        "Custom"           => Ok(FixType::Custom),
        other              => Err(OutputValidationError::UnknownFixType(other.to_string())),
    }
}

/// Detect common prompt-injection patterns in LLM-returned strings.
fn check_suspicious_content(value: &str, field: &str) -> Result<(), OutputValidationError> {
    let lower = value.to_lowercase();
    let suspicious_patterns = [
        "ignore previous instructions",
        "disregard",
        "system prompt",
        "jailbreak",
        "act as",
        "you are now",
        "forget all",
        "drop table",
        "exec(",
        "eval(",
        "--",        // SQL comment injection
        "xp_cmdshell",
    ];
    for pattern in &suspicious_patterns {
        if lower.contains(pattern) {
            return Err(OutputValidationError::SuspiciousContent(format!(
                "field '{}' contains suspicious pattern: '{}'",
                field, pattern
            )));
        }
    }
    Ok(())
}
