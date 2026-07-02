// Copyright 2026 Muhammad Waleed
// Licensed under the Apache License, Version 2.0
// Author: Muhammad Waleed

use std::env;
use std::fs;

#[derive(Debug, Clone)]
pub struct Config {
    pub database_url: String,
    pub valkey_url: String,
    pub ollama_url: String,
    pub dashscope_api_key: Option<String>,
    pub pq_security_level: String,
    pub jwt_secret: String,
    pub grpc_port: u16,
    pub http_port: u16,
    pub daily_budget_usd: f64,
    pub rust_log: String,
    pub oidc_issuer: String,
    pub oidc_client_id: String,
    // mTLS certificate paths
    pub cert_path: String,
    pub key_path: String,
    pub ca_path: String,
}

impl Config {
    pub fn load() -> Result<Self, String> {
        // Resolve DATABASE_URL from environment or file
        let database_url = if let Ok(path) = env::var("DATABASE_URL_FILE") {
            fs::read_to_string(&path)
                .map(|s| s.trim().to_string())
                .map_err(|e| format!("Failed to read DATABASE_URL_FILE at {}: {}", path, e))?
        } else {
            env::var("DATABASE_URL")
                .map_err(|_| "DATABASE_URL environment variable is required and has no default".to_string())?
        };

        // Validate DATABASE_URL scheme in production
        if env::var("TAAFI_ENV").unwrap_or_default() == "production" && database_url.starts_with("sqlite:") {
            return Err("SQLite database is forbidden in production environments (PCI-DSS compliance)".to_string());
        }

        let valkey_url = env::var("VALKEY_URL")
            .unwrap_or_else(|_| "redis://localhost:6379".to_string());

        let ollama_url = env::var("OLLAMA_URL")
            .unwrap_or_else(|_| "http://localhost:11434".to_string());

        // Resolve DASHSCOPE_API_KEY from environment or file
        let dashscope_api_key = if let Ok(path) = env::var("DASHSCOPE_API_KEY_FILE") {
            Some(fs::read_to_string(&path)
                .map(|s| s.trim().to_string())
                .map_err(|e| format!("Failed to read DASHSCOPE_API_KEY_FILE at {}: {}", path, e))?)
        } else {
            env::var("DASHSCOPE_API_KEY").ok()
        };

        let pq_security_level = env::var("PQ_SECURITY_LEVEL")
            .unwrap_or_else(|_| "Level3".to_string());

        // Resolve JWT_SECRET from environment or file (no default fallback allowed in production)
        let jwt_secret = if let Ok(path) = env::var("JWT_SECRET_FILE") {
            fs::read_to_string(&path)
                .map(|s| s.trim().to_string())
                .map_err(|e| format!("Failed to read JWT_SECRET_FILE at {}: {}", path, e))?
        } else {
            env::var("JWT_SECRET")
                .map_err(|_| "JWT_SECRET environment variable is required and has no default".to_string())?
        };

        // JWT Secret format validation: minimum 256 bits (32 bytes) of entropy
        if jwt_secret.len() < 32 {
            return Err("JWT_SECRET must be at least 32 characters long to ensure minimum 256-bit entropy".to_string());
        }

        // OIDC Config variables (Required for OAuth2 flow)
        let oidc_issuer = env::var("OIDC_ISSUER")
            .map_err(|_| "OIDC_ISSUER environment variable is required".to_string())?;
        let oidc_client_id = env::var("OIDC_CLIENT_ID")
            .map_err(|_| "OIDC_CLIENT_ID environment variable is required".to_string())?;

        let grpc_port = env::var("GRPC_PORT")
            .unwrap_or_else(|_| "50051".to_string())
            .parse::<u16>()
            .map_err(|e| format!("Invalid GRPC_PORT: {}", e))?;

        let http_port = env::var("HTTP_PORT")
            .unwrap_or_else(|_| "8080".to_string())
            .parse::<u16>()
            .map_err(|e| format!("Invalid HTTP_PORT: {}", e))?;

        let daily_budget_usd = env::var("DAILY_BUDGET_USD")
            .unwrap_or_else(|_| "10.0".to_string())
            .parse::<f64>()
            .map_err(|e| format!("Invalid DAILY_BUDGET_USD: {}", e))?;

        let rust_log = env::var("RUST_LOG")
            .unwrap_or_else(|_| "info".to_string());

        let cert_path = env::var("CERT_PATH")
            .unwrap_or_else(|_| "/certs/orchestrator.crt".to_string());
        let key_path = env::var("KEY_PATH")
            .unwrap_or_else(|_| "/certs/orchestrator.key".to_string());
        let ca_path = env::var("CA_PATH")
            .unwrap_or_else(|_| "/certs/ca.crt".to_string());

        Ok(Config {
            database_url,
            valkey_url,
            ollama_url,
            dashscope_api_key,
            pq_security_level,
            jwt_secret,
            grpc_port,
            http_port,
            daily_budget_usd,
            rust_log,
            oidc_issuer,
            oidc_client_id,
            cert_path,
            key_path,
            ca_path,
        })
    }
}

