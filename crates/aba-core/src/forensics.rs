use crate::config::ResponseMode;
use crate::error::{AbaError, Result};
use crate::network::TcpConnectionInfo;
use crate::process::SignatureStatus;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

/// Форензик-снимок одного инцидента срабатывания приманки.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IncidentSnapshot {
    pub id: String,
    pub timestamp: DateTime<Utc>,
    pub mode: ResponseMode,
    pub canary_id: String,
    pub canary_path: String,
    pub access_mask: u32,
    pub subject_user: String,
    pub pid: u32,
    pub frozen_child_pids: Vec<u32>,
    pub image_path: Option<String>,
    pub image_sha256: Option<String>,
    pub signature: SignatureStatus,
    pub verdict_reason: String,
    pub process_suspended: bool,
    pub tcp_connections_killed: usize,
    pub wfp_filters_added: usize,
    pub killswitch_triggered: bool,
    pub reaction_latency_ms: f64,
    pub tcp_snapshot: Vec<TcpConnectionInfo>,
}

/// Сохраняет отчет об инциденте в JSON-файл внутри директории инцидентов.
pub fn save_incident(incidents_dir: &Path, snapshot: &IncidentSnapshot) -> Result<PathBuf> {
    fs::create_dir_all(incidents_dir).map_err(|source| AbaError::IoPath {
        path: incidents_dir.to_path_buf(),
        source,
    })?;
    let file_path = incidents_dir.join(format!("{}.json", snapshot.id));
    let json = serde_json::to_string_pretty(snapshot)?;
    fs::write(&file_path, json).map_err(|source| AbaError::IoPath {
        path: file_path.clone(),
        source,
    })?;
    Ok(file_path)
}

/// Загружает последние сохраненные инциденты (отсортированные по убыванию времени).
pub fn load_recent_incidents(incidents_dir: &Path, limit: usize) -> Result<Vec<IncidentSnapshot>> {
    if !incidents_dir.exists() {
        return Ok(Vec::new());
    }

    let mut list = Vec::new();
    for entry in fs::read_dir(incidents_dir)? {
        let entry = entry?;
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        if let Ok(raw) = fs::read_to_string(&path) {
            if let Ok(inc) = serde_json::from_str::<IncidentSnapshot>(&raw) {
                list.push(inc);
            }
        }
    }

    list.sort_by(|a, b| b.timestamp.cmp(&a.timestamp));
    list.truncate(limit);
    Ok(list)
}
