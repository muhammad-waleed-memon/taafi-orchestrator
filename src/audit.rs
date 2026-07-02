// Copyright 2026 Muhammad Waleed
// Licensed under the Apache License, Version 2.0
// Author: Muhammad Waleed

//! Audit Logger
//! Produces structured, tamper-evident audit events for all security-relevant
//! actions. Each event carries an HMAC-SHA3-256 integrity signature computed
//! over the canonical JSON representation of the event.
//!
//! Security properties:
//!   - Events are append-only (write-once in memory; persistent sink optional).
//!   - Each event's HMAC is computed using a key derived from the JWT_SECRET,
//!     making offline forgery impractical.
//!   - Event ordering is guaranteed through monotonically increasing sequence
//!     numbers.

use chrono::{DateTime, Utc};
use hmac::{Hmac, Mac};
use sha3::Sha3_256;
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use tokio::sync::Mutex;
use tracing::{error, info};
use uuid::Uuid;

type HmacSha3256 = Hmac<Sha3_256>;

/// Enumeration of all security-relevant event categories.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AuditEventKind {
    /// Agent authenticated to orchestrator via mTLS
    AgentConnected,
    /// Incident received from agent
    IncidentReceived,
    /// Fix auto-approved by engine
    FixAutoApproved,
    /// Fix sent for human approval
    FixQueuedForApproval,
    /// Fix approved by human reviewer
    FixHumanApproved,
    /// Fix rejected (policy or validation)
    FixRejected,
    /// Fix applied successfully
    FixApplied,
    /// Fix application failed
    FixFailed,
    /// SQL validation blocked a statement
    SqlValidationBlocked,
    /// LLM output failed schema validation
    LlmOutputRejected,
    /// Auto-approval rate limit enforced
    AutoApprovalRateLimited,
    /// Authentication failure (invalid token / cert)
    AuthenticationFailure,
    /// Configuration loaded / changed
    ConfigurationLoaded,
    /// Suspicious prompt-injection content detected
    InjectionDetected,
}

/// A single immutable audit event.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEvent {
    /// Globally unique event identifier
    pub event_id: Uuid,
    /// Monotonically increasing sequence number (never reset)
    pub sequence: u64,
    /// Wall-clock timestamp (UTC)
    pub timestamp: DateTime<Utc>,
    /// Category of the event
    pub kind: AuditEventKind,
    /// Agent or user that triggered the event (if known)
    pub actor: Option<String>,
    /// Resource the event relates to (e.g. fix UUID, incident UUID)
    pub resource_id: Option<String>,
    /// Human-readable detail message
    pub message: String,
    /// Arbitrary JSON metadata (serialised as a string to avoid schema drift)
    pub metadata_json: Option<String>,
    /// HMAC-SHA3-256 hex-encoded integrity signature over the event fields
    /// (everything above, in deterministic canonical order).
    pub integrity_sig: String,
}

pub struct AuditLogger {
    /// Shared signing key (derived from JWT_SECRET)
    signing_key: Vec<u8>,
    /// Sequence counter
    sequence: Arc<AtomicU64>,
    /// In-memory audit log (append-only)
    log: Arc<Mutex<Vec<AuditEvent>>>,
}

impl AuditLogger {
    /// Create a new `AuditLogger`.
    ///
    /// # Arguments
    /// * `signing_key_source` — raw key material (e.g. the JWT secret bytes).
    ///   The key is hashed with SHA3-256 before use so any length is acceptable.
    pub fn new(signing_key_source: &str) -> Self {
        use sha3::Digest;
        let key_bytes = sha3::Sha3_256::digest(signing_key_source.as_bytes()).to_vec();
        Self {
            signing_key: key_bytes,
            sequence: Arc::new(AtomicU64::new(1)),
            log: Arc::new(Mutex::new(Vec::new())),
        }
    }

    /// Emit an audit event.  Never panics — errors are logged internally.
    pub async fn emit(
        &self,
        kind: AuditEventKind,
        actor: Option<&str>,
        resource_id: Option<&str>,
        message: &str,
        metadata: Option<serde_json::Value>,
    ) {
        let seq = self.sequence.fetch_add(1, Ordering::SeqCst);
        let event_id = Uuid::new_v4();
        let timestamp = Utc::now();
        let metadata_json = metadata.map(|v| v.to_string());

        let integrity_sig = match self.compute_signature(
            &event_id,
            seq,
            &timestamp,
            &kind,
            actor,
            resource_id,
            message,
            metadata_json.as_deref(),
        ) {
            Ok(s) => s,
            Err(e) => {
                error!("[audit] HMAC computation failed: {:?}", e);
                "INTEGRITY_FAILURE".to_string()
            }
        };

        let event = AuditEvent {
            event_id,
            sequence: seq,
            timestamp,
            kind: kind.clone(),
            actor: actor.map(|s| s.to_string()),
            resource_id: resource_id.map(|s| s.to_string()),
            message: message.to_string(),
            metadata_json,
            integrity_sig,
        };

        // Structured log line (goes to the tracing subscriber / JSON sink)
        info!(
            target: "taafi_audit",
            event_id = %event.event_id,
            sequence = event.sequence,
            kind = ?event.kind,
            actor = ?event.actor,
            resource_id = ?event.resource_id,
            sig = %event.integrity_sig,
            "{}",
            event.message
        );

        // Append to in-memory log
        let mut log = self.log.lock().await;
        log.push(event);
    }

    /// Retrieve a snapshot of all audit events (for export or API).
    pub async fn snapshot(&self) -> Vec<AuditEvent> {
        self.log.lock().await.clone()
    }

    /// Verify the integrity of every event in the log.
    /// Returns a list of `(sequence, event_id)` pairs that failed verification.
    pub async fn verify_integrity(&self) -> Vec<(u64, Uuid)> {
        let log = self.log.lock().await;
        let mut failures = Vec::new();
        for event in log.iter() {
            let expected = match self.compute_signature(
                &event.event_id,
                event.sequence,
                &event.timestamp,
                &event.kind,
                event.actor.as_deref(),
                event.resource_id.as_deref(),
                &event.message,
                event.metadata_json.as_deref(),
            ) {
                Ok(s) => s,
                Err(_) => { failures.push((event.sequence, event.event_id)); continue; }
            };
            if expected != event.integrity_sig {
                error!(
                    "[audit] INTEGRITY VIOLATION at sequence={} event_id={}",
                    event.sequence, event.event_id
                );
                failures.push((event.sequence, event.event_id));
            }
        }
        failures
    }

    // ── Private ──────────────────────────────────────────────────────────────

    fn compute_signature(
        &self,
        event_id: &Uuid,
        sequence: u64,
        timestamp: &DateTime<Utc>,
        kind: &AuditEventKind,
        actor: Option<&str>,
        resource_id: Option<&str>,
        message: &str,
        metadata_json: Option<&str>,
    ) -> Result<String, Box<dyn std::error::Error>> {
        let canonical = format!(
            "{}|{}|{}|{}|{}|{}|{}|{}",
            event_id,
            sequence,
            timestamp.to_rfc3339(),
            serde_json::to_string(kind)?,
            actor.unwrap_or(""),
            resource_id.unwrap_or(""),
            message,
            metadata_json.unwrap_or(""),
        );

        let mut mac = HmacSha3256::new_from_slice(&self.signing_key)
            .map_err(|e| format!("HMAC key error: {e}"))?;
        mac.update(canonical.as_bytes());
        let result = mac.finalize().into_bytes();
        Ok(hex::encode(result))
    }
}
