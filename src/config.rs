// Copyright 2026 Muhammad Waleed
// Licensed under the Apache License, Version 2.0
// Author: Muhammad Waleed

use std::env;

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
}

impl Config {
    pub fn load() -> Result<Self, String> {
        let database_url = env::var("DATABASE_URL")
            .map_err(|_| "DATABASE_URL environment variable is required".to_string())?;

        let valkey_url = env::var("VALKEY_URL")
            .unwrap_or_else(|_| "redis://localhost:6379".to_string());

        let ollama_url = env::var("OLLAMA_URL")
            .unwrap_or_else(|_| "http://localhost:11434".to_string());

        let dashscope_api_key = env::var("DASHSCOPE_API_KEY").ok();

        let pq_security_level = env::var("PQ_SECURITY_LEVEL")
            .unwrap_or_else(|_| "Level3".to_string());

        let jwt_secret = env::var("JWT_SECRET")
            .unwrap_or_else(|_| "taafi_super_secret_jwt_key_2026".to_string());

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
        })
    }
}
