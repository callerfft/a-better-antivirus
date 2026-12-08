use aba_core::canary::{self, DeployProfile, UserProfileDirs};
use aba_core::config::{AbaConfig, ResponseMode};
use aba_core::engine::ProtectionEngine;
use aba_core::ipc::{generate_and_save_token, serve_ipc};
use aba_core::manifest::CanaryManifest;
use aba_core::sacl;
use clap::Parser;
use std::fs::OpenOptions;
use std::net::TcpStream;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use tracing::{error, info, warn};
use tracing_subscriber::EnvFilter;
use windows_sys::Win32::System::Console::{FreeConsole, SetConsoleCtrlHandler};

static SHUTDOWN_FLAG: OnceLock<Arc<AtomicBool>> = OnceLock::new();
static IPC_WAKE_ADDR: OnceLock<String> = OnceLock::new();

unsafe extern "system" fn console_ctrl_handler(_ctrl_type: u32) -> i32 {
    if let Some(flag) = SHUTDOWN_FLAG.get() {
        flag.store(true, Ordering::SeqCst);
        if let Some(addr) = IPC_WAKE_ADDR.get() {
            let _ = TcpStream::connect(addr);
        }
        return 1;
    }
    0
}

#[derive(Debug, Parser)]
#[command(name = "aba-daemon", about = "A Better Antivirus — фоновый движок honeypot/tripwire защиты")]
struct Args {
    /// Директория состояния (манифест, песочница приманок, отчеты инцидентов, токен IPC).
    #[arg(long, default_value = "data")]
    data_dir: PathBuf,

    /// Режим реакции: dry-run, isolate (по умолчанию) или killswitch.
    #[arg(long, default_value = "isolate")]
    mode: ResponseMode,

    /// Профиль приманок: sandbox, real (неустановленные браузеры/кошельки) или all (по умолчанию).
    #[arg(long, default_value = "all")]
    profile: DeployProfile,

    /// Опциональный путь к профилю пользователя (если запускается от другого админ-аккаунта).
    #[arg(long)]
    user_profile: Option<PathBuf>,

    /// Автоматически развернуть приманки с SACL при старте.
    #[arg(long, default_value_t = true)]
    deploy: bool,

    /// В режиме killswitch блокировать также loopback (осторожно: отключит локальный aba-cli).
    #[arg(long, default_value_t = false)]
    killswitch_block_loopback: bool,

    /// Адрес локального IPC-сервера.
    #[arg(long, default_value = "127.0.0.1:47921")]
    ipc_addr: String,

    /// Скрытый фоновый режим (скрывает консоль и пишет логи в <data_dir>\aba-daemon.log).
    #[arg(long, default_value_t = false)]
    hidden: bool,
}

fn main() {
    let args = Args::parse();

    let abs_data_dir = if args.data_dir.is_absolute() {
        args.data_dir
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join(args.data_dir)
    };

    if args.hidden {
        unsafe {
            FreeConsole();
        }
        let _ = std::fs::create_dir_all(&abs_data_dir);
        let log_path = abs_data_dir.join("aba-daemon.log");
        if let Ok(file) = OpenOptions::new().create(true).append(true).open(&log_path) {
            tracing_subscriber::fmt()
                .with_ansi(false)
                .with_writer(Mutex::new(file))
                .with_env_filter(
                    EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
                )
                .init();
        } else {
            tracing_subscriber::fmt()
                .with_env_filter(
                    EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
                )
                .init();
        }
    } else {
        tracing_subscriber::fmt()
            .with_env_filter(
                EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
            )
            .init();
    }

    if !sacl::is_elevated() {
        error!(
            "Недостаточно прав: для настройки SACL, подписки на Security Event Log (4663) и WFP \
             необходимо запустить терминал от имени Администратора."
        );
        std::process::exit(1);
    }

    let mut config = AbaConfig::with_data_dir(abs_data_dir);
    config.mode = args.mode;
    config.ipc_addr = args.ipc_addr;
    config.killswitch_block_loopback = args.killswitch_block_loopback;

    let custom_user_dirs = args.user_profile.map(UserProfileDirs::from_user_profile);

    let manifest = if args.deploy {
        match canary::deploy_with_profile(
            args.profile,
            &config.sandbox_dir,
            custom_user_dirs,
            &config.manifest_path(),
            true,
        ) {
            Ok(m) => m,
            Err(err) => {
                error!(%err, "Не удалось развернуть приманки и применить SACL");
                std::process::exit(1);
            }
        }
    } else {
        match CanaryManifest::load(&config.manifest_path()) {
            Ok(m) if !m.entries.is_empty() => m,
            Ok(_) => {
                warn!("Манифест приманок пуст — запустите с --deploy или через aba-cli deploy");
                CanaryManifest::new()
            }
            Err(err) => {
                error!(%err, "Не удалось загрузить манифест приманок");
                std::process::exit(1);
            }
        }
    };

    let enable_wfp = true;
    let engine = match ProtectionEngine::new(config.clone(), &manifest, enable_wfp) {
        Ok(e) => e,
        Err(err) => {
            error!(%err, "Не удалось инициализировать ProtectionEngine / WFP");
            std::process::exit(1);
        }
    };

    let _detector = match engine.start_detector() {
        Ok(d) => d,
        Err(err) => {
            error!(%err, "Не удалось запустить подписку на Event ID 4663");
            std::process::exit(1);
        }
    };

    let token = match generate_and_save_token(&config.token_path()) {
        Ok(t) => t,
        Err(err) => {
            error!(%err, "Не удалось сгенерировать IPC-токен");
            std::process::exit(1);
        }
    };

    let shutdown = Arc::new(AtomicBool::new(false));
    let _ = SHUTDOWN_FLAG.set(Arc::clone(&shutdown));
    let _ = IPC_WAKE_ADDR.set(config.ipc_addr.clone());
    unsafe {
        SetConsoleCtrlHandler(Some(console_ctrl_handler), 1);
    }

    info!(
        mode = %config.mode,
        canaries = manifest.entries.len(),
        sandbox = %config.sandbox_dir.display(),
        ipc = %config.ipc_addr,
        "ABA Daemon запущен и охраняет приманки. Нажмите Ctrl+C для безопасного выхода."
    );

    if let Err(err) = serve_ipc(&config.ipc_addr, token, Arc::clone(&engine), shutdown) {
        error!(%err, "IPC-сервер завершился с ошибкой");
    }

    info!("Завершение работы ABA Daemon: снятие динамических WFP-фильтров...");
    engine.restore_network();
}
