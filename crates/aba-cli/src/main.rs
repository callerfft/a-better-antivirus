use aba_core::autostart;
use aba_core::canary::{self, DeployProfile, UserProfileDirs};
use aba_core::config::{AbaConfig, ResponseMode};
use aba_core::forensics::load_recent_incidents;
use aba_core::ipc::{read_token, send_ipc_command, IpcCommand, IpcResponse};
use aba_core::manifest::CanaryManifest;
use clap::{Parser, Subcommand};
use std::path::PathBuf;

#[derive(Debug, Parser)]
#[command(name = "aba-cli", about = "CLI-управление системой A Better Antivirus")]
struct Cli {
    /// Директория состояния (должна совпадать с --data-dir у aba-daemon).
    #[arg(long, default_value = "data")]
    data_dir: PathBuf,

    /// Адрес IPC-сервера демона.
    #[arg(long, default_value = "127.0.0.1:47921")]
    ipc_addr: String,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Развернуть файлы-приманки (sandbox | real | all).
    Deploy {
        /// Профиль: sandbox, real (боевые приманки в неустановленных программах) или all.
        #[arg(long, default_value = "all")]
        profile: DeployProfile,

        /// Пропустить установку SACL аудита (для безопасной проверки генерации файлов без прав админа).
        #[arg(long, default_value_t = false)]
        no_sacl: bool,

        /// Опциональный путь к профилю пользователя.
        #[arg(long)]
        user_profile: Option<PathBuf>,
    },
    /// Показать список всех активных приманок из манифеста.
    List,
    /// Проверить целостность (SHA-256) всех развернутых приманок.
    Verify,
    /// Удалить все приманки, созданные системой.
    Cleanup,
    /// Показать текущий статус работающего демона.
    Status,
    /// Показать последние инциденты (с диска).
    Incidents {
        #[arg(long, default_value_t = 10)]
        limit: usize,
    },
    /// Переключить режим реакции работающего демона (dry-run | isolate | killswitch).
    Mode { mode: ResponseMode },
    /// Разморозить и разблокировать процесс по PID.
    Resume { pid: u32 },
    /// Принудительно завершить замороженный процесс по PID.
    Kill { pid: u32 },
    /// Экстренно снять все WFP-фильтры и восстановить сеть.
    NetworkRestore,
    /// Остановить работающий демон.
    Shutdown,
    /// Отправить тестовое системное уведомление Windows.
    TestNotify,
    /// Управление автозагрузкой демона через Планировщик заданий Windows.
    Autostart {
        #[command(subcommand)]
        action: AutostartAction,
    },
}

#[derive(Debug, Subcommand)]
enum AutostartAction {
    /// Установить автозагрузку при входе в Windows (требует прав Администратора).
    Install {
        #[arg(long, default_value = "isolate")]
        mode: ResponseMode,
        #[arg(long, default_value = "all")]
        profile: DeployProfile,
        /// Сразу запустить демон в фоне после установки задачи.
        #[arg(long, default_value_t = true)]
        start_now: bool,
    },
    /// Удалить автозагрузку и остановить фоновую задачу (требует прав Администратора).
    Uninstall,
    /// Проверить, установлена ли автозагрузка.
    Status,
}

fn main() {
    let cli = Cli::parse();

    let abs_data_dir = if cli.data_dir.is_absolute() {
        cli.data_dir
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join(cli.data_dir)
    };

    let config = AbaConfig::with_data_dir(abs_data_dir);

    match cli.command {
        Commands::Deploy {
            profile,
            no_sacl,
            user_profile,
        } => {
            let custom_user_dirs = user_profile.map(UserProfileDirs::from_user_profile);
            match canary::deploy_with_profile(
                profile,
                &config.sandbox_dir,
                custom_user_dirs,
                &config.manifest_path(),
                !no_sacl,
            ) {
                Ok(m) => {
                    println!(
                        "Развернуто приманок (профиль {}): {}",
                        profile,
                        m.entries.len()
                    );
                    for e in &m.entries {
                        println!(
                            "  - [{}] {} (sacl={})",
                            e.id,
                            e.path.display(),
                            e.sacl_applied
                        );
                    }
                }
                Err(e) => {
                    eprintln!("Ошибка развертывания: {}", e);
                    std::process::exit(1);
                }
            }
        }
        Commands::List => match CanaryManifest::load(&config.manifest_path()) {
            Ok(m) => {
                if m.entries.is_empty() {
                    println!("Приманок в манифесте нет.");
                } else {
                    println!("Активные приманки ({}):", m.entries.len());
                    for e in &m.entries {
                        println!(
                            "  - [{}] {} (sacl={})",
                            e.id,
                            e.path.display(),
                            e.sacl_applied
                        );
                    }
                }
            }
            Err(e) => {
                eprintln!("Ошибка чтения манифеста: {}", e);
                std::process::exit(1);
            }
        },
        Commands::Verify => match CanaryManifest::load(&config.manifest_path()) {
            Ok(manifest) => {
                let issues = canary::verify_canaries(&manifest);
                if issues.is_empty() {
                    println!("OK: все {} приманок целы.", manifest.entries.len());
                } else {
                    println!("Обнаружены нарушения целостности ({}):", issues.len());
                    for (path, msg) in issues {
                        println!("  - {}: {}", path.display(), msg);
                    }
                    std::process::exit(2);
                }
            }
            Err(e) => {
                eprintln!("Ошибка чтения манифеста: {}", e);
                std::process::exit(1);
            }
        },
        Commands::Cleanup => match canary::cleanup_canaries(&config.manifest_path()) {
            Ok(n) => println!("Удалено файлов-приманок: {}", n),
            Err(e) => {
                eprintln!("Ошибка очистки: {}", e);
                std::process::exit(1);
            }
        },
        Commands::Incidents { limit } => {
            match load_recent_incidents(&config.incidents_dir(), limit) {
                Ok(list) => {
                    if list.is_empty() {
                        println!("Инцидентов не зафиксировано.");
                    } else {
                        for inc in list {
                            println!(
                                "[{}] {} | PID={} | canary={} | suspended={} | tcp_killed={} | wfp={} | killswitch={} | latency={:.2}ms | exe={}",
                                inc.timestamp.format("%Y-%m-%d %H:%M:%S"),
                                inc.id,
                                inc.pid,
                                inc.canary_id,
                                inc.process_suspended,
                                inc.tcp_connections_killed,
                                inc.wfp_filters_added,
                                inc.killswitch_triggered,
                                inc.reaction_latency_ms,
                                inc.image_path.as_deref().unwrap_or("<unknown>")
                            );
                        }
                    }
                }
                Err(e) => {
                    eprintln!("Ошибка загрузки инцидентов: {}", e);
                    std::process::exit(1);
                }
            }
        }
        Commands::Status => run_ipc(&cli.ipc_addr, &config, IpcCommand::Status),
        Commands::Mode { mode } => run_ipc(&cli.ipc_addr, &config, IpcCommand::SetMode { mode }),
        Commands::Resume { pid } => {
            run_ipc(&cli.ipc_addr, &config, IpcCommand::ResumeProcess { pid })
        }
        Commands::Kill { pid } => run_ipc(&cli.ipc_addr, &config, IpcCommand::KillProcess { pid }),
        Commands::NetworkRestore => run_ipc(&cli.ipc_addr, &config, IpcCommand::RestoreNetwork),
        Commands::Shutdown => run_ipc(&cli.ipc_addr, &config, IpcCommand::Shutdown),
        Commands::TestNotify => {
            println!("Открываю окно тревоги поверх всех окон...");
            let action = aba_core::notify::show_topmost_alert(
                "A Better Antivirus — Приманка сработала (real_exodus_seed)",
                "Обнаружен доступ к медовой приманке!\n\n\
                 Приманка: real_exodus_seed\n\
                 Процесс: fake_stealer.exe (PID 17048)\n\
                 Статус: Процесс заморожен, сеть изолирована (WFP)\n\
                 Время реакции: 1.40 мс\n\n\
                 Завершить (убить) процесс?\n\
                 [Да] — убить процесс\n\
                 [Нет] — разморозить и вернуть сеть\n\
                 [Отмена] — оставить замороженным",
            );
            println!("Выбрано действие: {:?}", action);
        }
        Commands::Autostart { action } => match action {
            AutostartAction::Install {
                mode,
                profile,
                start_now,
            } => {
                let cli_exe = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("."));
                let daemon_exe = cli_exe
                    .parent()
                    .map(|p| p.join("aba-daemon.exe"))
                    .unwrap_or_else(|| PathBuf::from("aba-daemon.exe"));
                if !daemon_exe.exists() {
                    eprintln!(
                        "Не найден бинарник демона рядом с aba-cli: {}",
                        daemon_exe.display()
                    );
                    std::process::exit(1);
                }
                match autostart::install_autostart(
                    &daemon_exe,
                    &config.data_dir,
                    mode,
                    profile,
                    start_now,
                ) {
                    Ok(msg) => println!("OK: {}", msg),
                    Err(e) => {
                        eprintln!("Ошибка установки автозагрузки: {}", e);
                        std::process::exit(1);
                    }
                }
            }
            AutostartAction::Uninstall => match autostart::uninstall_autostart() {
                Ok(msg) => println!("OK: {}", msg),
                Err(e) => {
                    eprintln!("Ошибка удаления автозагрузки: {}", e);
                    std::process::exit(1);
                }
            },
            AutostartAction::Status => match autostart::autostart_status() {
                Ok(msg) => println!("{}", msg),
                Err(e) => {
                    eprintln!("Ошибка проверки автозагрузки: {}", e);
                    std::process::exit(1);
                }
            },
        },
    }
}

fn run_ipc(addr: &str, config: &AbaConfig, cmd: IpcCommand) {
    let token = match read_token(&config.token_path()) {
        Ok(t) => t,
        Err(e) => {
            eprintln!(
                "Не удалось прочитать IPC-токен ({}). Убедитесь, что aba-daemon запущен.\nДетали: {}",
                config.token_path().display(),
                e
            );
            std::process::exit(1);
        }
    };

    match send_ipc_command(addr, &token, cmd) {
        Ok(IpcResponse::OkStatus { data }) => {
            println!("{}", serde_json::to_string_pretty(&data).unwrap_or_default());
        }
        Ok(IpcResponse::OkIncidents { data }) => {
            println!("{}", serde_json::to_string_pretty(&data).unwrap_or_default());
        }
        Ok(IpcResponse::OkMessage { message }) => {
            println!("OK: {}", message);
        }
        Ok(IpcResponse::Error { message }) => {
            eprintln!("Ошибка демона: {}", message);
            std::process::exit(1);
        }
        Err(e) => {
            eprintln!("Не удалось связаться с aba-daemon по {}: {}", addr, e);
            std::process::exit(1);
        }
    }
}
