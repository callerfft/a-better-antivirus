use crate::error::{AbaError, Result};
use crate::manifest::{normalize_win_path, sha256_hex, CanaryEntry, CanaryKind, CanaryManifest};
use crate::sacl;
use chrono::Utc;
use rand::Rng;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use tracing::{info, warn};
use windows_sys::Win32::Foundation::{CloseHandle, FILETIME, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, SetFileTime, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ, FILE_SHARE_WRITE,
    FILE_WRITE_ATTRIBUTES, OPEN_EXISTING,
};

/// Определение шаблона файла-приманки.
struct CanaryBlueprint {
    id: &'static str,
    kind: CanaryKind,
    relative_path: &'static str,
}

/// Корневая базовая папка профиля Windows для боевых приманок.
#[derive(Debug, Clone, Copy)]
enum UserBaseDir {
    LocalAppData,
    RoamingAppData,
    UserProfile,
    ProgramFiles,
}

/// Шаблон боевой цели стилера: разворачивается ТОЛЬКО если корневая папка программы отсутствует
/// (или уже была создана нами ранее) и не обнаружен конфликтующий установленный софт.
struct RealAppBaitTarget {
    app_name: &'static str,
    base: UserBaseDir,
    /// Корневая директория приложения (проверяем её отсутствие перед развертыванием).
    app_root_rel: &'static str,
    /// Дополнительные маркеры конфликтующего софта (например, Docker Desktop для `.kube`).
    conflict_indicators: &'static [(UserBaseDir, &'static str)],
    files: &'static [CanaryBlueprint],
}

/// Профиль развертывания приманок.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeployProfile {
    /// Только безопасная песочница (для локальных тестов с aba-sim).
    Sandbox,
    /// Только боевые приманки в стандартных путях неустановленных браузеров/кошельков/облаков.
    Real,
    /// И песочница, и боевые приманки одновременно.
    All,
}

impl std::fmt::Display for DeployProfile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DeployProfile::Sandbox => write!(f, "sandbox"),
            DeployProfile::Real => write!(f, "real"),
            DeployProfile::All => write!(f, "all"),
        }
    }
}

impl std::str::FromStr for DeployProfile {
    type Err = String;

    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "sandbox" => Ok(DeployProfile::Sandbox),
            "real" | "prod" | "live" => Ok(DeployProfile::Real),
            "all" | "both" => Ok(DeployProfile::All),
            other => Err(format!(
                "Неизвестный профиль '{}'. Допустимые: sandbox, real, all",
                other
            )),
        }
    }
}

/// Набор приманок для песочницы с лексикографическим приоритетом (`00_`, `_00_`).
const SANDBOX_BLUEPRINTS: &[CanaryBlueprint] = &[
    CanaryBlueprint {
        id: "sandbox_browser_login_data",
        kind: CanaryKind::BrowserLoginDb,
        relative_path: r"00_BrowserProfile\Default\Login Data",
    },
    CanaryBlueprint {
        id: "sandbox_browser_local_state",
        kind: CanaryKind::BrowserLocalState,
        relative_path: r"00_BrowserProfile\Local State",
    },
    CanaryBlueprint {
        id: "sandbox_crypto_seed_phrase",
        kind: CanaryKind::CryptoSeedPhrase,
        relative_path: r"00_Wallets\00_seed_backup_recovery.txt",
    },
    CanaryBlueprint {
        id: "sandbox_crypto_wallet_exodus",
        kind: CanaryKind::CryptoWalletConfig,
        relative_path: r"00_Wallets\Exodus\exodus.wallet\seed.seco",
    },
    CanaryBlueprint {
        id: "sandbox_discord_leveldb_token",
        kind: CanaryKind::DiscordTokenDb,
        relative_path: r"00_Discord\Local Storage\leveldb\000003.ldb",
    },
    CanaryBlueprint {
        id: "sandbox_aws_credentials",
        kind: CanaryKind::CloudCredentials,
        relative_path: r"00_Cloud\.aws\credentials",
    },
    CanaryBlueprint {
        id: "sandbox_dev_env_secrets",
        kind: CanaryKind::EnvSecrets,
        relative_path: r"00_Projects\.env",
    },
    CanaryBlueprint {
        id: "sandbox_ransomware_bait_doc",
        kind: CanaryKind::RansomwareBait,
        relative_path: r"_00_Important_Finance_2026.docx",
    },
];

/// Боевые цели, которые массовые инфостилеры (Lumma, RedLine, Vidar, Raccoon и др.)
/// сканируют в первую очередь. Разворачиваются ТОЛЬКО в отсутствующих на ПК приложениях.
const REAL_APP_TARGETS: &[RealAppBaitTarget] = &[
    // --- Криптокошельки ---
    RealAppBaitTarget {
        app_name: "Exodus",
        base: UserBaseDir::RoamingAppData,
        app_root_rel: "Exodus",
        conflict_indicators: &[],
        files: &[
            CanaryBlueprint {
                id: "real_exodus_seed",
                kind: CanaryKind::CryptoWalletConfig,
                relative_path: r"exodus.wallet\seed.seco",
            },
            CanaryBlueprint {
                id: "real_exodus_passphrase",
                kind: CanaryKind::CryptoSeedPhrase,
                relative_path: r"exodus.wallet\passphrase.json",
            },
        ],
    },
    RealAppBaitTarget {
        app_name: "Electrum",
        base: UserBaseDir::RoamingAppData,
        app_root_rel: "Electrum",
        conflict_indicators: &[],
        files: &[CanaryBlueprint {
            id: "real_electrum_wallet",
            kind: CanaryKind::CryptoSeedPhrase,
            relative_path: r"wallets\default_wallet",
        }],
    },
    RealAppBaitTarget {
        app_name: "Atomic Wallet",
        base: UserBaseDir::RoamingAppData,
        app_root_rel: "atomic",
        conflict_indicators: &[],
        files: &[CanaryBlueprint {
            id: "real_atomic_leveldb",
            kind: CanaryKind::CryptoWalletConfig,
            relative_path: r"Local Storage\leveldb\000003.ldb",
        }],
    },
    RealAppBaitTarget {
        app_name: "Coinomi",
        base: UserBaseDir::RoamingAppData,
        app_root_rel: "Coinomi",
        conflict_indicators: &[],
        files: &[CanaryBlueprint {
            id: "real_coinomi_wallet",
            kind: CanaryKind::CryptoWalletConfig,
            relative_path: r"Coinomi\wallets\00_main.wallet",
        }],
    },
    RealAppBaitTarget {
        app_name: "Jaxx",
        base: UserBaseDir::RoamingAppData,
        app_root_rel: "Jaxx",
        conflict_indicators: &[],
        files: &[CanaryBlueprint {
            id: "real_jaxx_leveldb",
            kind: CanaryKind::CryptoWalletConfig,
            relative_path: r"Local Storage\leveldb\000003.ldb",
        }],
    },
    // --- Браузеры (Chromium-базы паролей и карт) ---
    RealAppBaitTarget {
        app_name: "Vivaldi",
        base: UserBaseDir::LocalAppData,
        app_root_rel: r"Vivaldi\User Data",
        conflict_indicators: &[],
        files: &[
            CanaryBlueprint {
                id: "real_vivaldi_local_state",
                kind: CanaryKind::BrowserLocalState,
                relative_path: "Local State",
            },
            CanaryBlueprint {
                id: "real_vivaldi_login_data",
                kind: CanaryKind::BrowserLoginDb,
                relative_path: r"Default\Login Data",
            },
            CanaryBlueprint {
                id: "real_vivaldi_web_data",
                kind: CanaryKind::BrowserWebData,
                relative_path: r"Default\Web Data",
            },
        ],
    },
    RealAppBaitTarget {
        app_name: "Opera Stable",
        base: UserBaseDir::RoamingAppData,
        app_root_rel: r"Opera Software\Opera Stable",
        conflict_indicators: &[],
        files: &[
            CanaryBlueprint {
                id: "real_opera_local_state",
                kind: CanaryKind::BrowserLocalState,
                relative_path: "Local State",
            },
            CanaryBlueprint {
                id: "real_opera_login_data",
                kind: CanaryKind::BrowserLoginDb,
                relative_path: "Login Data",
            },
        ],
    },
    RealAppBaitTarget {
        app_name: "Opera GX",
        base: UserBaseDir::RoamingAppData,
        app_root_rel: r"Opera Software\Opera GX Stable",
        conflict_indicators: &[],
        files: &[
            CanaryBlueprint {
                id: "real_operagx_local_state",
                kind: CanaryKind::BrowserLocalState,
                relative_path: "Local State",
            },
            CanaryBlueprint {
                id: "real_operagx_login_data",
                kind: CanaryKind::BrowserLoginDb,
                relative_path: "Login Data",
            },
        ],
    },
    RealAppBaitTarget {
        app_name: "Yandex Browser",
        base: UserBaseDir::LocalAppData,
        app_root_rel: r"Yandex\YandexBrowser\User Data",
        conflict_indicators: &[],
        files: &[
            CanaryBlueprint {
                id: "real_yandex_local_state",
                kind: CanaryKind::BrowserLocalState,
                relative_path: "Local State",
            },
            CanaryBlueprint {
                id: "real_yandex_login_data",
                kind: CanaryKind::BrowserLoginDb,
                relative_path: r"Default\Login Data",
            },
        ],
    },
    // --- Мессенджеры ---
    RealAppBaitTarget {
        app_name: "Telegram Desktop",
        base: UserBaseDir::RoamingAppData,
        app_root_rel: "Telegram Desktop",
        conflict_indicators: &[],
        files: &[CanaryBlueprint {
            id: "real_telegram_key_datas",
            kind: CanaryKind::TelegramSession,
            relative_path: r"tdata\key_datas",
        }],
    },
    RealAppBaitTarget {
        app_name: "Discord Canary",
        base: UserBaseDir::RoamingAppData,
        app_root_rel: "discordcanary",
        conflict_indicators: &[],
        files: &[CanaryBlueprint {
            id: "real_discordcanary_token",
            kind: CanaryKind::DiscordTokenDb,
            relative_path: r"Local Storage\leveldb\000003.ldb",
        }],
    },
    // --- Облако и DevOps ---
    RealAppBaitTarget {
        app_name: "AWS CLI",
        base: UserBaseDir::UserProfile,
        app_root_rel: ".aws",
        conflict_indicators: &[(UserBaseDir::ProgramFiles, r"Amazon\AWSCLIV2")],
        files: &[CanaryBlueprint {
            id: "real_aws_credentials",
            kind: CanaryKind::CloudCredentials,
            relative_path: "credentials",
        }],
    },
    RealAppBaitTarget {
        app_name: "Kubernetes",
        base: UserBaseDir::UserProfile,
        app_root_rel: ".kube",
        // Docker Desktop регулярно обращается к ~/.kube/config (kubectl, com.docker.build)
        conflict_indicators: &[
            (UserBaseDir::ProgramFiles, r"Docker\Docker"),
            (UserBaseDir::RoamingAppData, "Docker"),
            (UserBaseDir::LocalAppData, "Docker"),
        ],
        files: &[CanaryBlueprint {
            id: "real_kube_config",
            kind: CanaryKind::KubeConfig,
            relative_path: "config",
        }],
    },
];

/// Корневые пути профиля пользователя Windows (позволяет переопределять для тестов или запуска от другого аккаунта).
#[derive(Debug, Clone)]
pub struct UserProfileDirs {
    pub user_profile: PathBuf,
    pub local_app_data: PathBuf,
    pub roaming_app_data: PathBuf,
    pub program_files: PathBuf,
}

impl UserProfileDirs {
    pub fn from_env() -> Result<Self> {
        let user_profile = std::env::var_os("USERPROFILE")
            .map(PathBuf::from)
            .ok_or_else(|| AbaError::Config("Не найдена переменная окружения USERPROFILE".into()))?;
        let local_app_data = std::env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(|| user_profile.join("AppData").join("Local"));
        let roaming_app_data = std::env::var_os("APPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(|| user_profile.join("AppData").join("Roaming"));
        let program_files = std::env::var_os("ProgramFiles")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\Program Files"));

        Ok(Self {
            user_profile,
            local_app_data,
            roaming_app_data,
            program_files,
        })
    }

    pub fn from_user_profile(user_profile: PathBuf) -> Self {
        let local_app_data = user_profile.join("AppData").join("Local");
        let roaming_app_data = user_profile.join("AppData").join("Roaming");
        let program_files = user_profile.join("Program Files");
        Self {
            user_profile,
            local_app_data,
            roaming_app_data,
            program_files,
        }
    }

    fn resolve(&self, base: UserBaseDir) -> &Path {
        match base {
            UserBaseDir::LocalAppData => &self.local_app_data,
            UserBaseDir::RoamingAppData => &self.roaming_app_data,
            UserBaseDir::UserProfile => &self.user_profile,
            UserBaseDir::ProgramFiles => &self.program_files,
        }
    }
}

/// Упрощенная обертка для обратной совместимости (разворачивает песочницу).
pub fn deploy_canaries(
    root_dir: &Path,
    manifest_path: &Path,
    apply_sacl: bool,
) -> Result<CanaryManifest> {
    deploy_with_profile(
        DeployProfile::Sandbox,
        root_dir,
        None,
        manifest_path,
        apply_sacl,
    )
}

/// Разворачивает приманки в соответствии с выбранным профилем (`Sandbox`, `Real`, `All`).
pub fn deploy_with_profile(
    profile: DeployProfile,
    sandbox_root: &Path,
    custom_user_dirs: Option<UserProfileDirs>,
    manifest_path: &Path,
    apply_sacl: bool,
) -> Result<CanaryManifest> {
    if apply_sacl {
        sacl::ensure_file_system_audit_enabled()?;
    }

    let mut manifest = CanaryManifest::load(manifest_path)?;

    if matches!(profile, DeployProfile::Sandbox | DeployProfile::All) {
        create_dir_tracked(sandbox_root, &mut manifest)?;
        for bp in SANDBOX_BLUEPRINTS {
            let full_path = sandbox_root.join(bp.relative_path);
            deploy_single_file(&full_path, bp.id, bp.kind, apply_sacl, &mut manifest)?;
        }
    }

    if matches!(profile, DeployProfile::Real | DeployProfile::All) {
        let user_dirs = match custom_user_dirs {
            Some(d) => d,
            None => UserProfileDirs::from_env()?,
        };

        for target in REAL_APP_TARGETS {
            let app_root = user_dirs.resolve(target.base).join(target.app_root_rel);
            let norm_root = normalize_win_path(&app_root);
            let managed_by_us = manifest
                .created_dirs
                .iter()
                .any(|d| normalize_win_path(d) == norm_root);

            // Проверяем наличие конфликтующего софта (например, Docker Desktop для ~/.kube)
            let has_conflict = target
                .conflict_indicators
                .iter()
                .any(|(base, rel)| user_dirs.resolve(*base).join(rel).exists());
            if has_conflict {
                info!(
                    app = target.app_name,
                    "Обнаружен конфликтующий установленный софт (например Docker Desktop) — приманка отключена"
                );
                // Если ранее была развернута — аккуратно удаляем из системы и манифеста
                for bp in target.files {
                    let p = app_root.join(bp.relative_path);
                    let norm_p = normalize_win_path(&p);
                    if manifest
                        .entries
                        .iter()
                        .any(|e| normalize_win_path(&e.path) == norm_p)
                    {
                        let _ = fs::remove_file(&p);
                        manifest
                            .entries
                            .retain(|e| normalize_win_path(&e.path) != norm_p);
                    }
                }
                if managed_by_us {
                    let _ = fs::remove_dir(&app_root);
                    manifest
                        .created_dirs
                        .retain(|d| normalize_win_path(d) != norm_root);
                }
                continue;
            }

            // КРИТИЧНО: если папка приложения уже существует и НЕ была создана нами,
            // значит программа реально установлена у пользователя — пропускаем без касания!
            if app_root.exists() && !managed_by_us {
                info!(
                    app = target.app_name,
                    path = %app_root.display(),
                    "Приложение уже установлено — пропуск (0 риска ложных срабатываний)"
                );
                continue;
            }

            create_dir_tracked(&app_root, &mut manifest)?;
            for bp in target.files {
                let full_path = app_root.join(bp.relative_path);
                deploy_single_file(&full_path, bp.id, bp.kind, apply_sacl, &mut manifest)?;
            }
        }
    }

    // Убираем из манифеста удаленные вручную записи
    manifest.entries.retain(|e| e.path.exists());

    manifest.save(manifest_path)?;
    Ok(manifest)
}

/// Создает директорию и записывает в `manifest.created_dirs` все вновь созданные звенья пути
/// (чтобы `cleanup` удалил только то, что создал сам ABA).
fn create_dir_tracked(dir: &Path, manifest: &mut CanaryManifest) -> Result<()> {
    let mut missing_chain = Vec::new();
    let mut cursor = dir;
    while !cursor.exists() {
        missing_chain.push(cursor.to_path_buf());
        match cursor.parent() {
            Some(p) if !p.as_os_str().is_empty() => cursor = p,
            _ => break,
        }
    }

    if !missing_chain.is_empty() {
        fs::create_dir_all(dir).map_err(|source| AbaError::IoPath {
            path: dir.to_path_buf(),
            source,
        })?;
        // Сохраняем от корня к листу, чтобы при cleanup удалять в обратном порядке
        for created in missing_chain.into_iter().rev() {
            let norm = normalize_win_path(&created);
            if !manifest
                .created_dirs
                .iter()
                .any(|d| normalize_win_path(d) == norm)
            {
                manifest.created_dirs.push(created);
            }
        }
    }
    Ok(())
}

fn deploy_single_file(
    full_path: &Path,
    id: &str,
    kind: CanaryKind,
    apply_sacl: bool,
    manifest: &mut CanaryManifest,
) -> Result<()> {
    if let Some(parent) = full_path.parent() {
        create_dir_tracked(parent, manifest)?;
    }

    let norm_full = normalize_win_path(full_path);
    let already_tracked = manifest
        .entries
        .iter()
        .any(|e| normalize_win_path(&e.path) == norm_full);

    // Жесткое правило безопасности: никогда не перезаписывать чужие существующие файлы.
    if full_path.exists() && !already_tracked {
        warn!(
            path = %full_path.display(),
            "Файл уже существует и не числится в манифесте — пропуск ради безопасности"
        );
        return Ok(());
    }

    let (sha, size) = if !full_path.exists() {
        let content = generate_realistic_content(kind);
        let sha = sha256_hex(&content);
        let size = content.len() as u64;

        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(full_path)
            .map_err(|source| AbaError::IoPath {
                path: full_path.to_path_buf(),
                source,
            })?;
        file.write_all(&content).map_err(|source| AbaError::IoPath {
            path: full_path.to_path_buf(),
            source,
        })?;
        file.sync_all().map_err(|source| AbaError::IoPath {
            path: full_path.to_path_buf(),
            source,
        })?;
        drop(file);

        if let Err(err) = randomize_file_timestamps(full_path) {
            warn!(path = %full_path.display(), %err, "Не удалось обновить временные метки приманки");
        }
        (sha, size)
    } else {
        let existing_sha = crate::manifest::sha256_file(full_path)?;
        let existing_size = fs::metadata(full_path)?.len();
        (existing_sha, existing_size)
    };

    let sacl_ok = if apply_sacl {
        sacl::apply_audit_sacl(full_path)?;
        true
    } else {
        false
    };

    if let Some(existing) = manifest
        .entries
        .iter_mut()
        .find(|e| normalize_win_path(&e.path) == norm_full)
    {
        existing.sacl_applied = sacl_ok;
    } else {
        manifest.entries.push(CanaryEntry {
            id: id.to_string(),
            kind,
            path: full_path.to_path_buf(),
            sha256: sha,
            size_bytes: size,
            sacl_applied: sacl_ok,
            created_at: Utc::now(),
        });
        info!(id, path = %full_path.display(), sacl = sacl_ok, "Приманка развернута");
    }

    Ok(())
}

/// Проверяет целостность всех приманок из манифеста (существование + совпадение SHA-256).
pub fn verify_canaries(manifest: &CanaryManifest) -> Vec<(PathBuf, String)> {
    let mut issues = Vec::new();
    for entry in &manifest.entries {
        if !entry.path.exists() {
            issues.push((entry.path.clone(), "Файл приманки отсутствует".to_string()));
            continue;
        }
        match crate::manifest::sha256_file(&entry.path) {
            Ok(actual) if actual != entry.sha256 => {
                issues.push((
                    entry.path.clone(),
                    format!("Хеш изменен (ожидался {}, получен {})", entry.sha256, actual),
                ));
            }
            Err(e) => {
                issues.push((entry.path.clone(), format!("Ошибка чтения: {}", e)));
            }
            Ok(_) => {}
        }
    }
    issues
}

/// Бесследно удаляет все приманки из манифеста и пустые папки-ловушки, созданные ABA.
pub fn cleanup_canaries(manifest_path: &Path) -> Result<usize> {
    let mut manifest = CanaryManifest::load(manifest_path)?;
    let mut removed = 0usize;

    for entry in &manifest.entries {
        if entry.path.exists() {
            if let Err(err) = fs::remove_file(&entry.path) {
                warn!(path = %entry.path.display(), %err, "Не удалось удалить приманку");
            } else {
                removed += 1;
            }
        }
    }

    // Удаляем созданные нами директории от самых глубоких к корневым (только если пустые!)
    manifest
        .created_dirs
        .sort_by(|a, b| b.components().count().cmp(&a.components().count()));
    for dir in &manifest.created_dirs {
        if dir.exists() {
            // fs::remove_dir безопасно удаляет ТОЛЬКО пустую папку
            let _ = fs::remove_dir(dir);
        }
    }

    manifest.entries.clear();
    manifest.created_dirs.clear();
    manifest.save(manifest_path)?;
    Ok(removed)
}

/// Генерирует правдоподобное (но полностью синтетическое) содержимое для выбранного типа приманки.
pub fn generate_realistic_content(kind: CanaryKind) -> Vec<u8> {
    let mut rng = rand::thread_rng();
    match kind {
        CanaryKind::BrowserLoginDb => {
            let mut buf = vec![0u8; 4096];
            let magic = b"SQLite format 3\0";
            buf[..magic.len()].copy_from_slice(magic);
            buf[16] = 0x10;
            buf[17] = 0x00;
            buf[18] = 1;
            buf[19] = 1;
            buf[21] = 64;
            buf[22] = 32;
            buf[23] = 32;
            let schema = b"CREATE TABLE logins (origin_url VARCHAR NOT NULL, username_value VARCHAR, password_value BLOB)";
            buf[128..128 + schema.len()].copy_from_slice(schema);
            buf
        }
        CanaryKind::BrowserWebData => {
            let mut buf = vec![0u8; 4096];
            let magic = b"SQLite format 3\0";
            buf[..magic.len()].copy_from_slice(magic);
            buf[16] = 0x10;
            buf[17] = 0x00;
            buf[18] = 1;
            buf[19] = 1;
            let schema = b"CREATE TABLE credit_cards (guid VARCHAR, name_on_card VARCHAR, card_number_encrypted BLOB)";
            buf[128..128 + schema.len()].copy_from_slice(schema);
            buf
        }
        CanaryKind::BrowserLocalState => {
            let fake_key: String = (0..44)
                .map(|_| {
                    let chars = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
                    chars[rng.gen_range(0..chars.len())] as char
                })
                .collect();
            format!(
                "{{\n  \"os_crypt\": {{\n    \"encrypted_key\": \"RFBBUEk={}\"\n  }},\n  \"profile\": {{\n    \"info_cache\": {{\n      \"Default\": {{ \"name\": \"Primary\" }}\n    }}\n  }}\n}}\n",
                fake_key
            )
            .into_bytes()
        }
        CanaryKind::CryptoSeedPhrase => {
            let words = [
                "abandon", "ability", "able", "about", "above", "absent", "absorb", "abstract",
                "absurd", "abuse", "access", "accident", "account", "accuse", "achieve", "acid",
                "acoustic", "acquire", "across", "act", "action", "actor", "actress", "actual",
            ];
            let phrase: Vec<&str> = (0..12)
                .map(|_| words[rng.gen_range(0..words.len())])
                .collect();
            format!(
                "# Hardware Wallet Backup (DO NOT SHARE)\nMnemonic (12 words): {}\nDerivation: m/44'/60'/0'/0/0\n",
                phrase.join(" ")
            )
            .into_bytes()
        }
        CanaryKind::CryptoWalletConfig => {
            let mut buf = b"SECO\x00\x00\x00\x01".to_vec();
            let mut noise = vec![0u8; 512];
            rng.fill(&mut noise[..]);
            buf.extend_from_slice(&noise);
            buf
        }
        CanaryKind::DiscordTokenDb => {
            let part1: String = (0..24)
                .map(|_| b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"[rng.gen_range(0..62)] as char)
                .collect();
            let part2: String = (0..6)
                .map(|_| b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"[rng.gen_range(0..62)] as char)
                .collect();
            let part3: String = (0..27)
                .map(|_| b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-"[rng.gen_range(0..64)] as char)
                .collect();
            format!(
                "dQw4w9WgXcQ:canary_bait_record\n\"token\":\"{}.{}.{}\"\n",
                part1, part2, part3
            )
            .into_bytes()
        }
        CanaryKind::TelegramSession => {
            // Заголовок Telegram Desktop Data File ("TDF$") + реалистичная бинарная нагрузка
            let mut buf = b"TDF$\x01\x04\x00\x00".to_vec();
            let mut noise = vec![0u8; 256];
            rng.fill(&mut noise[..]);
            buf.extend_from_slice(&noise);
            buf
        }
        CanaryKind::CloudCredentials => {
            let key_suffix: String = (0..16)
                .map(|_| b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"[rng.gen_range(0..32)] as char)
                .collect();
            let secret: String = (0..40)
                .map(|_| b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"[rng.gen_range(0..64)] as char)
                .collect();
            format!(
                "[default]\naws_access_key_id = AKIA{}\naws_secret_access_key = {}\nregion = eu-central-1\n",
                key_suffix, secret
            )
            .into_bytes()
        }
        CanaryKind::KubeConfig => {
            let token: String = (0..32)
                .map(|_| b"0123456789abcdef"[rng.gen_range(0..16)] as char)
                .collect();
            format!(
                "apiVersion: v1\nkind: Config\nclusters:\n- name: prod-eu\n  cluster:\n    server: https://10.24.0.10:6443\nusers:\n- name: ops-admin\n  user:\n    token: kube_canary_{}\n",
                token
            )
            .into_bytes()
        }
        CanaryKind::EnvSecrets => {
            let token: String = (0..32)
                .map(|_| b"0123456789abcdef"[rng.gen_range(0..16)] as char)
                .collect();
            format!(
                "DATABASE_URL=postgres://admin:canary_{}@10.0.0.15:5432/prod\nSTRIPE_SECRET_KEY=sk_live_canary_{}\n",
                &token[..12],
                token
            )
            .into_bytes()
        }
        CanaryKind::RansomwareBait => {
            let mut buf = b"PK\x03\x04\x14\x00\x06\x00".to_vec();
            let mut payload = vec![0u8; 2048];
            rng.fill(&mut payload[..]);
            buf.extend_from_slice(&payload);
            buf
        }
    }
}

/// Устанавливает правдоподобные случайные временные метки файла в прошлом (от 14 до 180 дней назад).
fn randomize_file_timestamps(path: &Path) -> Result<()> {
    let wide: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            FILE_WRITE_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            std::ptr::null_mut(),
        )
    };

    if handle == INVALID_HANDLE_VALUE {
        return Err(AbaError::Io(std::io::Error::last_os_error()));
    }

    let mut rng = rand::thread_rng();
    let days_ago: i64 = rng.gen_range(14..180);
    let secs_offset: i64 = rng.gen_range(0..86400);
    let target_unix = Utc::now().timestamp() - days_ago * 86400 - secs_offset;

    const UNIX_TO_WIN_EPOCH_SECS: u64 = 11_644_473_600;
    let ticks = (target_unix.max(0) as u64 + UNIX_TO_WIN_EPOCH_SECS) * 10_000_000;
    let ft = FILETIME {
        dwLowDateTime: (ticks & 0xFFFF_FFFF) as u32,
        dwHighDateTime: (ticks >> 32) as u32,
    };

    let ok = unsafe { SetFileTime(handle, &ft, &ft, &ft) };
    unsafe { CloseHandle(handle) };

    if ok == 0 {
        return Err(AbaError::Io(std::io::Error::last_os_error()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_deploy_verify_and_cleanup_without_sacl() {
        let tmp = std::env::temp_dir().join(format!("aba_canary_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let sandbox = tmp.join("sandbox");
        let manifest_path = tmp.join("canaries.json");

        let manifest = deploy_canaries(&sandbox, &manifest_path, false).expect("deploy failed");
        assert_eq!(manifest.entries.len(), SANDBOX_BLUEPRINTS.len());

        let issues = verify_canaries(&manifest);
        assert!(issues.is_empty(), "Unexpected integrity issues: {:?}", issues);

        let removed = cleanup_canaries(&manifest_path).expect("cleanup failed");
        assert_eq!(removed, SANDBOX_BLUEPRINTS.len());

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_real_profile_skips_installed_apps_and_cleans_up_created_dirs() {
        let tmp = std::env::temp_dir().join(format!("aba_real_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let fake_profile = tmp.join("User");
        let user_dirs = UserProfileDirs::from_user_profile(fake_profile.clone());
        let manifest_path = tmp.join("canaries.json");

        // Имитируем, что Exodus уже установлен у пользователя — ABA не должен его трогать!
        let existing_exodus = user_dirs.roaming_app_data.join("Exodus");
        fs::create_dir_all(&existing_exodus).unwrap();
        let existing_marker = existing_exodus.join("real_user_data.txt");
        fs::write(&existing_marker, b"keep-me").unwrap();

        let manifest = deploy_with_profile(
            DeployProfile::Real,
            &tmp.join("sandbox"),
            Some(user_dirs.clone()),
            &manifest_path,
            false,
        )
        .expect("real deploy failed");

        // Exodus пропущен, а Electrum (отсутствующий) развернут
        assert!(!manifest.entries.iter().any(|e| e.id.starts_with("real_exodus")));
        assert!(manifest.entries.iter().any(|e| e.id == "real_electrum_wallet"));
        assert!(existing_marker.exists());

        // Cleanup удаляет созданные нами папки (Electrum), но не трогает реальный Exodus
        let removed = cleanup_canaries(&manifest_path).expect("cleanup failed");
        assert!(removed > 0);
        assert!(!user_dirs.roaming_app_data.join("Electrum").exists());
        assert!(existing_marker.exists());

        let _ = fs::remove_dir_all(&tmp);
    }
}
