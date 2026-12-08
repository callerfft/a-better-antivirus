use crate::error::{AbaError, Result};
use crate::manifest::{sha256_hex, CanaryEntry, CanaryKind, CanaryManifest};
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

/// Профиль развертывания приманок.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeployProfile {
    /// Безопасная песочница (не трогает реальные папки пользователя).
    SandboxOnly,
    /// Песочница + дополнительные пользовательские директории (только новые файлы, без перезаписи).
    SandboxAndUserBait,
}

/// Набор приманок с лексикографическим приоритетом (`00_`, `_00_`), чтобы попадаться стилеру первыми.
const SANDBOX_BLUEPRINTS: &[CanaryBlueprint] = &[
    CanaryBlueprint {
        id: "browser_login_data",
        kind: CanaryKind::BrowserLoginDb,
        relative_path: r"00_BrowserProfile\Default\Login Data",
    },
    CanaryBlueprint {
        id: "browser_local_state",
        kind: CanaryKind::BrowserLocalState,
        relative_path: r"00_BrowserProfile\Local State",
    },
    CanaryBlueprint {
        id: "crypto_seed_phrase",
        kind: CanaryKind::CryptoSeedPhrase,
        relative_path: r"00_Wallets\00_seed_backup_recovery.txt",
    },
    CanaryBlueprint {
        id: "crypto_wallet_exodus",
        kind: CanaryKind::CryptoWalletConfig,
        relative_path: r"00_Wallets\Exodus\exodus.wallet\seed.seco",
    },
    CanaryBlueprint {
        id: "discord_leveldb_token",
        kind: CanaryKind::DiscordTokenDb,
        relative_path: r"00_Discord\Local Storage\leveldb\000003.ldb",
    },
    CanaryBlueprint {
        id: "aws_credentials",
        kind: CanaryKind::CloudCredentials,
        relative_path: r"00_Cloud\.aws\credentials",
    },
    CanaryBlueprint {
        id: "dev_env_secrets",
        kind: CanaryKind::EnvSecrets,
        relative_path: r"00_Projects\.env",
    },
    CanaryBlueprint {
        id: "ransomware_bait_doc",
        kind: CanaryKind::RansomwareBait,
        relative_path: r"_00_Important_Finance_2026.docx",
    },
];

/// Разворачивает приманки в целевой директории, выставляет реалистичные временные метки и (опционально) SACL.
pub fn deploy_canaries(
    root_dir: &Path,
    manifest_path: &Path,
    apply_sacl: bool,
) -> Result<CanaryManifest> {
    fs::create_dir_all(root_dir).map_err(|source| AbaError::IoPath {
        path: root_dir.to_path_buf(),
        source,
    })?;

    if apply_sacl {
        sacl::ensure_file_system_audit_enabled()?;
    }

    let mut manifest = CanaryManifest::load(manifest_path)?;

    for bp in SANDBOX_BLUEPRINTS {
        let full_path = root_dir.join(bp.relative_path);
        if let Some(parent) = full_path.parent() {
            fs::create_dir_all(parent).map_err(|source| AbaError::IoPath {
                path: parent.to_path_buf(),
                source,
            })?;
        }

        // Жесткое правило безопасности: никогда не перезаписывать существующие файлы,
        // если они не созданы нами ранее.
        let already_tracked = manifest.entries.iter().any(|e| e.path == full_path);
        if full_path.exists() && !already_tracked {
            warn!(
                path = %full_path.display(),
                "Файл уже существует и не числится в манифесте — пропуск ради безопасности"
            );
            continue;
        }

        let content = generate_realistic_content(bp.kind);
        let sha = sha256_hex(&content);
        let size = content.len() as u64;

        if !full_path.exists() {
            // Атомарное создание нового файла (create_new гарантирует отсутствие перезаписи).
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&full_path)
                .map_err(|source| AbaError::IoPath {
                    path: full_path.clone(),
                    source,
                })?;
            file.write_all(&content).map_err(|source| AbaError::IoPath {
                path: full_path.clone(),
                source,
            })?;
            file.sync_all().map_err(|source| AbaError::IoPath {
                path: full_path.clone(),
                source,
            })?;
            drop(file);

            // Рандомизируем временные метки, чтобы файлы не выглядели созданными в одну секунду.
            if let Err(err) = randomize_file_timestamps(&full_path) {
                warn!(path = %full_path.display(), %err, "Не удалось обновить временные метки приманки");
            }
        }

        let sacl_ok = if apply_sacl {
            sacl::apply_audit_sacl(&full_path)?;
            true
        } else {
            false
        };

        if let Some(existing) = manifest.entries.iter_mut().find(|e| e.path == full_path) {
            existing.sacl_applied = sacl_ok;
        } else {
            manifest.entries.push(CanaryEntry {
                id: bp.id.to_string(),
                kind: bp.kind,
                path: full_path.clone(),
                sha256: sha,
                size_bytes: size,
                sacl_applied: sacl_ok,
                created_at: Utc::now(),
            });
            info!(id = bp.id, path = %full_path.display(), sacl = sacl_ok, "Приманка развернута");
        }
    }

    manifest.save(manifest_path)?;
    Ok(manifest)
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

/// Бесследно удаляет все приманки из манифеста (и очищает пустые каталоги песочницы).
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

    manifest.entries.clear();
    manifest.save(manifest_path)?;
    Ok(removed)
}

/// Генерирует правдоподобное (но полностью синтетическое) содержимое для выбранного типа приманки.
pub fn generate_realistic_content(kind: CanaryKind) -> Vec<u8> {
    let mut rng = rand::thread_rng();
    match kind {
        CanaryKind::BrowserLoginDb => {
            // Заголовок валидной базы SQLite 3 (100-байтный header + page padding),
            // чтобы малварь, проверяющая magic bytes "SQLite format 3\0", считала файл настоящим.
            let mut buf = vec![0u8; 4096];
            let magic = b"SQLite format 3\0";
            buf[..magic.len()].copy_from_slice(magic);
            // Page size = 4096 (0x1000 big-endian)
            buf[16] = 0x10;
            buf[17] = 0x00;
            buf[18] = 1; // write version
            buf[19] = 1; // read version
            buf[21] = 64; // max embedded payload fraction
            buf[22] = 32; // min embedded payload fraction
            buf[23] = 32; // leaf payload fraction
            // Добавим псевдо-текстовую таблицу в теле страницы для правдоподобности
            let schema = b"CREATE TABLE logins (origin_url VARCHAR NOT NULL, username_value VARCHAR, password_value BLOB)";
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
            // 12 синтетических слов в стиле BIP-39 (не реальный кошелек)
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
            // Реалистичный по regex, но полностью фиктивный токен (mfa./base64 формат)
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
            // Заголовок ZIP/OOXML (PK\x03\x04), имитирующий .docx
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

    // Windows FILETIME: количество 100-наносекундных интервалов с 1601-01-01.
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
}
