use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// Режим реакции системы при обнаружении обращения к файлу-приманке.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ResponseMode {
    /// Только аудит и логирование, без заморозки процессов и блокировки сети.
    DryRun,
    /// Заморозка процесса (и дочерних) + сброс его TCP-сессий + точечная блокировка через WFP.
    Isolate,
    /// Заморозка процесса + принудительный сброс всех внешних TCP-сессий и глобальный WFP Kill-Switch хоста.
    KillSwitch,
}

impl std::fmt::Display for ResponseMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ResponseMode::DryRun => write!(f, "dry-run"),
            ResponseMode::Isolate => write!(f, "isolate"),
            ResponseMode::KillSwitch => write!(f, "killswitch"),
        }
    }
}

impl std::str::FromStr for ResponseMode {
    type Err = String;

    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "dry-run" | "dryrun" | "audit" => Ok(ResponseMode::DryRun),
            "isolate" | "process" => Ok(ResponseMode::Isolate),
            "killswitch" | "kill-switch" | "lockdown" => Ok(ResponseMode::KillSwitch),
            other => Err(format!(
                "Неизвестный режим '{}'. Допустимые: dry-run, isolate, killswitch",
                other
            )),
        }
    }
}

/// Основная конфигурация ABA.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AbaConfig {
    /// Директория хранения данных состояния (манифест, инциденты, токен IPC).
    pub data_dir: PathBuf,
    /// Директория безопасной песочницы для приманок (по умолчанию внутри data_dir/sandbox).
    pub sandbox_dir: PathBuf,
    /// Текущая политика реакции.
    pub mode: ResponseMode,
    /// Адрес локального IPC-сервера управления.
    pub ipc_addr: String,
    /// Замораживать ли дочерние процессы нарушителя.
    pub freeze_children: bool,
    /// В режиме KillSwitch блокировать ли также loopback (для production рекомендуется false, чтобы работал локальный CLI).
    pub killswitch_block_loopback: bool,
    /// Пользовательские исключения (абсолютные пути к доверенным бинарникам).
    pub custom_allowed_binaries: Vec<String>,
}

impl AbaConfig {
    /// Создает конфигурацию с базовой директорией данных.
    pub fn with_data_dir(data_dir: PathBuf) -> Self {
        let sandbox_dir = data_dir.join("sandbox_canaries");
        Self {
            data_dir,
            sandbox_dir,
            mode: ResponseMode::Isolate,
            ipc_addr: "127.0.0.1:47921".to_string(),
            freeze_children: true,
            killswitch_block_loopback: false,
            custom_allowed_binaries: Vec::new(),
        }
    }

    pub fn manifest_path(&self) -> PathBuf {
        self.data_dir.join("canaries.json")
    }

    pub fn incidents_dir(&self) -> PathBuf {
        self.data_dir.join("incidents")
    }

    pub fn token_path(&self) -> PathBuf {
        self.data_dir.join("control.token")
    }
}
