// Copyright 2026 Muhammad Waleed
// Licensed under the Apache License, Version 2.0
// Author: Muhammad Waleed

use crate::models::MemoryMatch;
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::RwLock;
use tracing::info;

pub struct MemorySync {
    // Shared memory pattern cache
    patterns: Arc<RwLock<HashMap<String, MemoryMatch>>>,
}

impl MemorySync {
    pub fn new() -> Self {
        Self {
            patterns: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    pub async fn push_pattern(&self, hash: String, match_data: MemoryMatch) {
        let mut lock = self.patterns.write().await;
        lock.insert(hash, match_data);
    }

    pub async fn get_pattern(&self, hash: &str) -> Option<MemoryMatch> {
        let lock = self.patterns.read().await;
        lock.get(hash).cloned()
    }

    pub async fn get_all_patterns(&self) -> Vec<MemoryMatch> {
        let lock = self.patterns.read().await;
        lock.values().cloned().collect()
    }
}
