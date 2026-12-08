use crate::error::{AbaError, Result};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

/// Категория файла-приманки.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CanaryKind {
    BrowserLoginDb,
    BrowserLocalState,
    BrowserWebData,
    CryptoSeedPhrase,
    CryptoWalletConfig,
    DiscordTokenDb,
    TelegramSession,
    CloudCredentials,
    KubeConfig,
    EnvSecrets,
    RansomwareBait,
}

/// Запись об одном развернутом файле-приманке.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CanaryEntry {
    pub id: String,
    pub kind: CanaryKind,
    pub path: PathBuf,
    pub sha256: String,
    pub size_bytes: u64,
    pub sacl_applied: bool,
    pub created_at: DateTime<Utc>,
}

/// Манифест всех активных приманок, управляемых ABA.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CanaryManifest {
    pub version: u32,
    pub updated_at: DateTime<Utc>,
    pub entries: Vec<CanaryEntry>,
    /// Директории, созданные самим ABA (для чистого удаления при cleanup без риска задеть чужие папки).
    #[serde(default)]
    pub created_dirs: Vec<PathBuf>,
}

impl CanaryManifest {
    pub fn new() -> Self {
        Self {
            version: 1,
            updated_at: Utc::now(),
            entries: Vec::new(),
            created_dirs: Vec::new(),
        }
    }

    /// Загружает манифест с диска. Если файла нет — возвращает пустой манифест.
    pub fn load(path: &Path) -> Result<Self> {
        if !path.exists() {
            return Ok(Self::new());
        }
        let raw = fs::read_to_string(path).map_err(|source| AbaError::IoPath {
            path: path.to_path_buf(),
            source,
        })?;
        let manifest: Self = serde_json::from_str(&raw)?;
        Ok(manifest)
    }

    /// Атомарно сохраняет манифест на диск.
    pub fn save(&mut self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|source| AbaError::IoPath {
                path: parent.to_path_buf(),
                source,
            })?;
        }
        self.updated_at = Utc::now();
        let tmp = path.with_extension("json.tmp");
        let serialized = serde_json::to_string_pretty(self)?;
        fs::write(&tmp, serialized).map_err(|source| AbaError::IoPath {
            path: tmp.clone(),
            source,
        })?;
        fs::rename(&tmp, path).map_err(|source| AbaError::IoPath {
            path: path.to_path_buf(),
            source,
        })?;
        Ok(())
    }

    /// Строит быстрый индекс `нормализованный путь -> CanaryEntry` для O(1) проверки на горячем пути.
    pub fn build_lookup_index(&self) -> HashMap<String, CanaryEntry> {
        let mut map = HashMap::with_capacity(self.entries.len());
        for entry in &self.entries {
            map.insert(normalize_win_path(&entry.path), entry.clone());
        }
        map
    }
}

/// Нормализует путь Windows для надежного case-insensitive сравнения (убирает `\\?\` и слэши).
pub fn normalize_win_path(path: &Path) -> String {
    let raw = path.to_string_lossy();
    normalize_win_path_str(&raw)
}

pub fn normalize_win_path_str(raw: &str) -> String {
    let trimmed = raw
        .trim()
        .trim_start_matches(r"\\?\")
        .trim_start_matches(r"\??\");
    trimmed.replace('/', "\\").to_ascii_lowercase()
}

/// Вычисляет SHA-256 хеш байтов в hex-виде.
pub fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex::encode(hasher.finalize())
}

/// Вычисляет SHA-256 хеш файла на диске.
pub fn sha256_file(path: &Path) -> Result<String> {
    let bytes = fs::read(path).map_err(|source| AbaError::IoPath {
        path: path.to_path_buf(),
        source,
    })?;
    Ok(sha256_hex(&bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_normalize_win_path_handles_prefixes_and_case() {
        assert_eq!(
            normalize_win_path_str(r"\\?\C:\Users\Test/AppData\00_login.db"),
            r"c:\users\test\appdata\00_login.db"
        );
        assert_eq!(
            normalize_win_path_str(r"\??\C:\Sandbox\FILE.TXT"),
            r"c:\sandbox\file.txt"
        );
    }
}
