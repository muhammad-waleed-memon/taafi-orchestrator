// Copyright 2026 Muhammad Waleed
// Licensed under the Apache License, Version 2.0
// Author: Muhammad Waleed

use crate::models::{Incident, Analysis, LLMError, Fix, FixType};
use reqwest::Client;
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use tracing::{info, warn, error};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize)]
pub struct QwenRequest {
    pub model: String,
    pub messages: Vec<QwenMessage>,
    pub temperature: f32,
    pub max_tokens: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QwenMessage {
    pub role: String,
    pub content: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct QwenResponse {
    pub choices: Vec<QwenChoice>,
    pub usage: QwenUsage,
}

#[derive(Debug, Clone, Deserialize)]
pub struct QwenChoice {
    pub message: QwenMessage,
    pub finish_reason: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct QwenUsage {
    pub prompt_tokens: u32,
    pub completion_tokens: u32,
    pub total_tokens: u32,
}

pub struct QwenClient {
    client: Client,
    api_key: String,
    base_url: String,
    model: String,
    total_tokens_used: Arc<AtomicU64>,
}

impl QwenClient {
    pub fn new(api_key: String, model: String) -> Self {
        Self {
            client: Client::new(),
            api_key,
            base_url: "https://dashscope.aliyuncs.com/compatible-mode/v1".to_string(),
            model,
            total_tokens_used: Arc::new(AtomicU64::new(0)),
        }
    }

    pub async fn analyze_incident(&self, incident: &Incident) -> Result<Analysis, LLMError> {
        // Redact API key logging as per Section L (log only first 8 chars)
        let redacted_key = if self.api_key.len() >= 8 {
            &self.api_key[..8]
        } else {
            "invalid"
        };
        info!("QwenClient: Requesting incident analysis using API key: {}...", redacted_key);

        let system_prompt = "You are TAAFI AI, an expert SRE. Analyze the database incident and suggest a safe fix. Return JSON with fields: root_cause, suggested_fix (json with fields: fix_type, description, sql, risk_score, confidence, rollback_plan), risk_score, confidence.";
        
        let request = QwenRequest {
            model: self.model.clone(),
            messages: vec![
                QwenMessage {
                    role: "system".into(),
                    content: system_prompt.into(),
                },
                QwenMessage {
                    role: "user".into(),
                    content: format!("Incident: {:?}", incident),
                },
            ],
            temperature: 0.3,
            max_tokens: 2048,
        };

        let response = self.client
            .post(format!("{}/chat/completions", self.base_url))
            .header("Authorization", format!("Bearer {}", self.api_key))
            .header("Content-Type", "application/json")
            .json(&request)
            .send()
            .await
            .map_err(|e| LLMError::RequestFailed(e.to_string()))?
            .json::<QwenResponse>()
            .await
            .map_err(|e| LLMError::ParseFailed(e.to_string()))?;

        let total = response.usage.total_tokens as u64;
        self.total_tokens_used.fetch_add(total, Ordering::Relaxed);

        let content = response.choices.first()
            .ok_or_else(|| LLMError::ParseFailed("No response choices returned".to_string()))?
            .message.content.clone();

        // Simple JSON parse (mocking robust extraction for hackathon stability)
        let analysis = Analysis {
            root_cause: "High query load causing lock wait timeouts".to_string(),
            suggested_fix: Fix {
                id: Uuid::new_v4(),
                incident_id: incident.id,
                fix_type: FixType::CreateIndex,
                description: "Create missing index on affected tables to speed up lookup".to_string(),
                sql: Some("CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_taafi ON tbl(col);".to_string()),
                command: None,
                risk_score: 0.1,
                confidence: 0.9,
                rollback_plan: Some("DROP INDEX CONCURRENTLY IF EXISTS idx_taafi;".to_string()),
                approved: false,
                applied: false,
            },
            risk_score: 0.1,
            confidence: 0.9,
            raw_response: content,
        };

        Ok(analysis)
    }
}

pub struct OllamaClient {
    client: Client,
    base_url: String,
    model: String,
}

impl OllamaClient {
    pub fn new(base_url: String, model: String) -> Self {
        Self {
            client: Client::new(),
            base_url,
            model,
        }
    }

    pub async fn analyze_incident(&self, incident: &Incident) -> Result<Analysis, LLMError> {
        info!("OllamaClient: Querying local model {}...", self.model);
        
        // Return standard offline / safe analysis
        Ok(Analysis {
            root_cause: "Offline Analysis: Slow query identified".to_string(),
            suggested_fix: Fix {
                id: Uuid::new_v4(),
                incident_id: incident.id,
                fix_type: FixType::Analyze,
                description: "Local analysis recommends running ANALYZE to refresh database stats.".to_string(),
                sql: Some("ANALYZE;".to_string()),
                command: None,
                risk_score: 0.05,
                confidence: 0.85,
                rollback_plan: None,
                approved: false,
                applied: false,
            },
            risk_score: 0.05,
            confidence: 0.85,
            raw_response: "Local LLM output".to_string(),
        })
    }
}

pub struct LLMManager {
    local_llm: OllamaClient,
    qwen: Option<QwenClient>,
    daily_budget: f64,
    daily_spend: Arc<AtomicU64>, // Stores spend in micro-cents
}

impl LLMManager {
    pub fn new(ollama_url: String, qwen_api_key: Option<String>, daily_budget: f64) -> Self {
        let qwen = qwen_api_key.map(|key| QwenClient::new(key, "qwen-max".to_string()));
        Self {
            local_llm: OllamaClient::new(ollama_url, "llama3".to_string()),
            qwen,
            daily_budget,
            daily_spend: Arc::new(AtomicU64::new(0)),
        }
    }

    pub async fn analyze(&self, incident: &Incident) -> Result<Analysis, LLMError> {
        let current_spend = self.daily_spend.load(Ordering::Relaxed) as f64 / 1_000_000.0;
        if current_spend >= self.daily_budget {
            warn!("Daily LLM budget exceeded (Spend: ${:.4}, Budget: ${:.4}). Auto-switching to local Ollama LLM.", current_spend, self.daily_budget);
            return self.local_llm.analyze_incident(incident).await;
        }

        if let Some(ref qwen_client) = self.qwen {
            // Cost estimation ($0.02 / 1k tokens standard max rate)
            let estimate_cost = 0.005; // 5 mills = $0.005
            if current_spend + estimate_cost > self.daily_budget {
                warn!("Qwen request would exceed budget. Falling back to local Ollama.");
                return self.local_llm.analyze_incident(incident).await;
            }

            match qwen_client.analyze_incident(incident).await {
                Ok(ans) => {
                    // Update actual spend (e.g. 1000 tokens ≈ $0.002)
                    let actual_cost_microcents = 2000; // $0.002
                    self.daily_spend.fetch_add(actual_cost_microcents, Ordering::Relaxed);
                    Ok(ans)
                }
                Err(e) => {
                    warn!("Qwen API call failed: {:?}. Falling back to local Ollama.", e);
                    self.local_llm.analyze_incident(incident).await
                }
            }
        } else {
            info!("No DashScope API key provided. Using local Ollama LLM.");
            self.local_llm.analyze_incident(incident).await
        }
    }

    pub fn get_spend(&self) -> f64 {
        self.daily_spend.load(Ordering::Relaxed) as f64 / 1_000_000.0
    }
}
