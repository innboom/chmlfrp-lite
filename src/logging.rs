use chrono::Local;
use serde::Serialize;
use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

const MAX_LOG_ENTRIES: usize = 300;

#[derive(Debug, Clone, Serialize)]
pub struct LogEntry {
    pub timestamp: String,
    pub level: String,
    pub category: String,
    pub message: String,
}

#[derive(Clone)]
pub struct LogBuffer {
    inner: Arc<Mutex<VecDeque<LogEntry>>>,
}

impl Default for LogBuffer {
    fn default() -> Self {
        Self::new()
    }
}

impl LogBuffer {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(Mutex::new(VecDeque::with_capacity(MAX_LOG_ENTRIES))),
        }
    }

    /// Records a log entry into the bounded ring buffer and emits it via tracing.
    pub fn push(&self, level: &str, category: &str, message: impl Into<String>) {
        let msg = message.into();
        let entry = LogEntry {
            timestamp: Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
            level: level.to_string(),
            category: category.to_string(),
            message: msg.clone(),
        };

        match level {
            "ERROR" | "error" => tracing::error!(target: "chmlfrp_lite", category = %category, "{}", msg),
            "WARN" | "warn" => tracing::warn!(target: "chmlfrp_lite", category = %category, "{}", msg),
            "DEBUG" | "debug" => tracing::debug!(target: "chmlfrp_lite", category = %category, "{}", msg),
            _ => tracing::info!(target: "chmlfrp_lite", category = %category, "{}", msg),
        }

        if let Ok(mut guard) = self.inner.lock() {
            if guard.len() >= MAX_LOG_ENTRIES {
                guard.pop_front();
            }
            guard.push_back(entry);
        }
    }

    pub fn info(&self, category: &str, message: impl Into<String>) {
        self.push("INFO", category, message);
    }

    pub fn warn(&self, category: &str, message: impl Into<String>) {
        self.push("WARN", category, message);
    }

    pub fn error(&self, category: &str, message: impl Into<String>) {
        self.push("ERROR", category, message);
    }

    /// Returns up to `limit` most recent log entries (newest last).
    pub fn recent(&self, limit: usize) -> Vec<LogEntry> {
        let limit = limit.clamp(1, MAX_LOG_ENTRIES);
        match self.inner.lock() {
            Ok(guard) => {
                let skip = guard.len().saturating_sub(limit);
                guard.iter().skip(skip).cloned().collect()
            }
            Err(_) => Vec::new(),
        }
    }
}
