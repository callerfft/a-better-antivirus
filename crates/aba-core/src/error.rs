use std::path::PathBuf;
use thiserror::Error;

/// Единый тип ошибок ядра ABA.
#[derive(Debug, Error)]
pub enum AbaError {
    #[error("Ошибка ввода-вывода для '{path}': {source}")]
    IoPath {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("Ошибка ввода-вывода: {0}")]
    Io(#[from] std::io::Error),

    #[error("Ошибка сериализации JSON: {0}")]
    Json(#[from] serde_json::Error),

    #[error("Недостаточно прав: требуется запуск от имени Администратора (или NT AUTHORITY\\SYSTEM)")]
    NotElevated,

    #[error("Ошибка Win32 API ({api}): код {code:#010x} — {message}")]
    Win32 {
        api: &'static str,
        code: u32,
        message: String,
    },

    #[error("Ошибка WFP ({api}): код {code:#010x}")]
    Wfp { api: &'static str, code: u32 },

    #[error("Процесс PID {pid} защищен и не может быть заморожен или завершен ({reason})")]
    ProtectedProcess { pid: u32, reason: String },

    #[error("Ошибка конфигурации или состояния: {0}")]
    Config(String),
}

pub type Result<T> = std::result::Result<T, AbaError>;
