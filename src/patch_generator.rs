// Copyright 2026 Muhammad Waleed
// Licensed under the Apache License, Version 2.0
// Author: Muhammad Waleed

use crate::models::{Analysis, Incident, Fix};

pub struct PatchGenerator;

impl PatchGenerator {
    pub fn new() -> Self {
        Self
    }

    pub fn generate_fix(&self, analysis: &Analysis, incident: &Incident) -> Fix {
        let mut fix = analysis.suggested_fix.clone();
        fix.incident_id = incident.id;
        fix
    }
}
