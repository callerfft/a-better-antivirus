use crate::config::ResponseMode;
use crate::engine::{EngineStatus, ProtectionEngine};
use crate::error::{AbaError, Result};
use crate::forensics::IncidentSnapshot;
use rand::Rng;
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tracing::{info, warn};

/// Запрос от `aba-cli` к работающему `aba-daemon`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpcRequest {
    pub token: String,
    pub command: IpcCommand,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum IpcCommand {
    Status,
    Incidents,
    ResumeProcess { pid: u32 },
    KillProcess { pid: u32 },
    RestoreNetwork,
    SetMode { mode: ResponseMode },
    Shutdown,
}

/// Ответ от `aba-daemon`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum IpcResponse {
    OkStatus { data: EngineStatus },
    OkIncidents { data: Vec<IncidentSnapshot> },
    OkMessage { message: String },
    Error { message: String },
}

/// Генерирует и сохраняет локальный токен авторизации IPC.
pub fn generate_and_save_token(token_path: &Path) -> Result<String> {
    if let Some(parent) = token_path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut rng = rand::thread_rng();
    let bytes: [u8; 24] = rng.gen();
    let token = hex::encode(bytes);
    fs::write(token_path, &token)?;
    Ok(token)
}

/// Читает сохраненный IPC-токен.
pub fn read_token(token_path: &Path) -> Result<String> {
    let raw = fs::read_to_string(token_path).map_err(|source| AbaError::IoPath {
        path: token_path.to_path_buf(),
        source,
    })?;
    Ok(raw.trim().to_string())
}

/// Запускает локальный IPC-сервер управления в блокирующем event-driven режиме
/// (0 пробуждений CPU в простое — минимальное энергопотребление).
/// Для немедленного выхода при установке `shutdown` достаточно выполнить self-connect на `addr`.
pub fn serve_ipc(
    addr: &str,
    expected_token: String,
    engine: Arc<ProtectionEngine>,
    shutdown: Arc<AtomicBool>,
) -> Result<()> {
    let listener = TcpListener::bind(addr)?;
    info!(addr, "Локальный IPC-сервер управления запущен (event-driven, 0 wakeups)");

    while !shutdown.load(Ordering::Relaxed) {
        match listener.accept() {
            Ok((stream, _peer)) => {
                if shutdown.load(Ordering::Relaxed) {
                    break;
                }
                let _ = handle_client(stream, &expected_token, &engine, &shutdown);
            }
            Err(err) => {
                if shutdown.load(Ordering::Relaxed) {
                    break;
                }
                warn!(%err, "Ошибка accept на IPC-сокете");
                std::thread::sleep(Duration::from_millis(100));
            }
        }
    }

    Ok(())
}

fn handle_client(
    mut stream: TcpStream,
    expected_token: &str,
    engine: &ProtectionEngine,
    shutdown: &AtomicBool,
) -> Result<()> {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut line = String::new();
    reader.read_line(&mut line)?;

    let response = match serde_json::from_str::<IpcRequest>(&line) {
        Ok(req) if req.token != expected_token => IpcResponse::Error {
            message: "Неверный токен авторизации IPC".into(),
        },
        Ok(req) => match req.command {
            IpcCommand::Status => IpcResponse::OkStatus {
                data: engine.status(),
            },
            IpcCommand::Incidents => IpcResponse::OkIncidents {
                data: engine.recent_incidents(),
            },
            IpcCommand::ResumeProcess { pid } => match engine.resume_frozen_pid(pid) {
                Ok(()) => IpcResponse::OkMessage {
                    message: format!("Процесс PID {} разморожен", pid),
                },
                Err(e) => IpcResponse::Error {
                    message: e.to_string(),
                },
            },
            IpcCommand::KillProcess { pid } => match engine.kill_frozen_pid(pid) {
                Ok(()) => IpcResponse::OkMessage {
                    message: format!("Процесс PID {} завершен", pid),
                },
                Err(e) => IpcResponse::Error {
                    message: e.to_string(),
                },
            },
            IpcCommand::RestoreNetwork => {
                let count = engine.restore_network();
                IpcResponse::OkMessage {
                    message: format!("Сеть восстановлена (снято {} WFP-фильтров)", count),
                }
            }
            IpcCommand::SetMode { mode } => {
                engine.set_mode(mode);
                IpcResponse::OkMessage {
                    message: format!("Режим переключен на {}", mode),
                }
            }
            IpcCommand::Shutdown => {
                shutdown.store(true, Ordering::SeqCst);
                IpcResponse::OkMessage {
                    message: "Остановка демона инициирована (WFP-фильтры будут сняты)".into(),
                }
            }
        },
        Err(e) => IpcResponse::Error {
            message: format!("Некорректный JSON-запрос: {}", e),
        },
    };

    let mut payload = serde_json::to_string(&response)?;
    payload.push('\n');
    stream.write_all(payload.as_bytes())?;
    stream.flush()?;
    Ok(())
}

/// Отправляет команду IPC работающему демону и возвращает ответ.
pub fn send_ipc_command(addr: &str, token: &str, command: IpcCommand) -> Result<IpcResponse> {
    let mut stream = TcpStream::connect(addr)?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let req = IpcRequest {
        token: token.to_string(),
        command,
    };
    let mut line = serde_json::to_string(&req)?;
    line.push('\n');
    stream.write_all(line.as_bytes())?;
    stream.flush()?;

    let mut reader = BufReader::new(stream);
    let mut resp_line = String::new();
    reader.read_line(&mut resp_line)?;
    let resp: IpcResponse = serde_json::from_str(&resp_line)?;
    Ok(resp)
}
