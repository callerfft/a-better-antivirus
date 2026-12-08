use crate::manifest::normalize_win_path_str;
use crate::process::{verify_authenticode_signature, SignatureStatus};
use std::collections::HashMap;
use std::path::Path;
use std::sync::RwLock;

/// Итог проверки процесса политикой доверия.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrustVerdict {
    /// Неприкосновенный процесс (собственный демон или критический системный процесс ОС).
    /// Заморозка СТРОГО запрещена (во избежание BSOD/Self-DoS).
    ProtectedSystem(String),
    /// Доверенный процесс (валидная подпись + разрешенный системный путь / пользовательское исключение).
    Trusted(String),
    /// Потенциальная угроза (неизвестный процесс, LOLBin или невалидная подпись).
    Suspicious {
        reason: String,
        signature: SignatureStatus,
    },
}

/// Критические системные процессы, заморозка которых приведет к BSOD или зависанию оболочки.
const PROTECTED_SYSTEM_EXES: &[&str] = &[
    "smss.exe",
    "csrss.exe",
    "wininit.exe",
    "services.exe",
    "lsass.exe",
    "winlogon.exe",
    "dwm.exe",
    "svchost.exe",
    "fontdrvhost.exe",
    "sihost.exe",
    "taskhostw.exe",
    "explorer.exe",
];

/// Доверенные системные индексаторы / встроенный AV (пропускаются ТОЛЬКО при валидной подписи и системном пути).
const TRUSTED_SYSTEM_SCANNERS: &[&str] = &[
    "msmpeng.exe",
    "mpdefendercoreservice.exe",
    "searchindexer.exe",
    "searchprotocolhost.exe",
    "searchfilterhost.exe",
];

/// Интерпретаторы и LOLBins, которым НИКОГДА не выдается автоматический белый список,
/// даже если они имеют цифровую подпись Microsoft.
const NEVER_AUTO_TRUST_LOLBINS: &[&str] = &[
    "powershell.exe",
    "pwsh.exe",
    "cmd.exe",
    "python.exe",
    "python3.exe",
    "wscript.exe",
    "cscript.exe",
    "mshta.exe",
    "rundll32.exe",
    "regsvr32.exe",
    "curl.exe",
    "bitsadmin.exe",
    "certutil.exe",
    "node.exe",
    "wmic.exe",
    "aba-sim.exe",
];

/// Менеджер белого списка с fast-path кешем по `(PID, CreationTime)`.
pub struct WhitelistManager {
    own_pid: u32,
    custom_allowed_paths: Vec<String>,
    /// Кеш проверенных процессов: `(pid, creation_time) -> bool (true = trusted/protected)`.
    fast_cache: RwLock<HashMap<(u32, u64), TrustVerdict>>,
}

impl WhitelistManager {
    pub fn new(custom_allowed_binaries: &[String]) -> Self {
        let custom_allowed_paths = custom_allowed_binaries
            .iter()
            .map(|p| normalize_win_path_str(p))
            .collect();

        Self {
            own_pid: std::process::id(),
            custom_allowed_paths,
            fast_cache: RwLock::new(HashMap::new()),
        }
    }

    /// Быстрая проверка ДО заморозки процесса (< 0.05 мс):
    /// гарантирует, что мы никогда не заморозим сам демон, ядро ОС, критические системные процессы
    /// или уже проверенный процесс из кеша.
    pub fn fast_precheck(
        &self,
        pid: u32,
        creation_time: Option<u64>,
        image_path: Option<&str>,
    ) -> Option<TrustVerdict> {
        if pid == 0 || pid == 4 {
            return Some(TrustVerdict::ProtectedSystem("Системное ядро Windows".into()));
        }
        if pid == self.own_pid {
            return Some(TrustVerdict::ProtectedSystem("Собственный процесс ABA".into()));
        }

        if let Some(ct) = creation_time {
            if let Ok(cache) = self.fast_cache.read() {
                if let Some(verdict) = cache.get(&(pid, ct)) {
                    return Some(verdict.clone());
                }
            }
        }

        // Предварительная защита критических процессов из System32/Windows еще до вызова NtSuspendProcess
        if let Some(raw_path) = image_path {
            let norm = normalize_win_path_str(raw_path);
            if let Some(file_name) = file_name_lower(&norm) {
                if PROTECTED_SYSTEM_EXES.contains(&file_name.as_str())
                    && is_windows_core_dir(&norm)
                {
                    return Some(TrustVerdict::ProtectedSystem(format!(
                        "Критический системный процесс ({})",
                        file_name
                    )));
                }
            }
        }

        None
    }

    /// Полная проверка (вызывается ПОСЛЕ мгновенной заморозки в паттерне Suspend-First -> Verify-Later).
    pub fn deep_verify(
        &self,
        pid: u32,
        creation_time: Option<u64>,
        image_path: Option<&str>,
    ) -> TrustVerdict {
        let verdict = self.evaluate_deep(image_path);

        if let Some(ct) = creation_time {
            if let Ok(mut cache) = self.fast_cache.write() {
                // Ограничиваем размер кеша, чтобы не рос бесконечно
                if cache.len() > 2048 {
                    cache.clear();
                }
                cache.insert((pid, ct), verdict.clone());
            }
        }

        verdict
    }

    fn evaluate_deep(&self, image_path: Option<&str>) -> TrustVerdict {
        let Some(raw_path) = image_path else {
            return TrustVerdict::Suspicious {
                reason: "Не удалось определить путь к исполняемому файлу процесса".into(),
                signature: SignatureStatus::Unavailable,
            };
        };

        let norm = normalize_win_path_str(raw_path);
        let file_name = file_name_lower(&norm).unwrap_or_default();

        // 1. LOLBins и симулятор никогда не получают автоматическое доверие
        if NEVER_AUTO_TRUST_LOLBINS.contains(&file_name.as_str()) {
            let sig = verify_authenticode_signature(Path::new(raw_path));
            return TrustVerdict::Suspicious {
                reason: format!(
                    "Интерпретатор/LOLBin '{}' не допускается к файлам-приманкам",
                    file_name
                ),
                signature: sig,
            };
        }

        // 2. Явные пользовательские исключения
        if self.custom_allowed_paths.iter().any(|p| p == &norm) {
            return TrustVerdict::Trusted("Явное пользовательское исключение в конфиге".into());
        }

        // 3. Проверка цифровой подписи Authenticode
        let sig = verify_authenticode_signature(Path::new(raw_path));
        if sig != SignatureStatus::Valid {
            return TrustVerdict::Suspicious {
                reason: "Отсутствует валидная доверенная цифровая подпись".into(),
                signature: sig,
            };
        }

        // 4. Подписанные системные сканеры (Defender, SearchIndexer) в строго системных путях
        if TRUSTED_SYSTEM_SCANNERS.contains(&file_name.as_str())
            && (is_windows_core_dir(&norm) || is_defender_dir(&norm))
        {
            return TrustVerdict::Trusted(format!(
                "Подписанный системный сервис ({})",
                file_name
            ));
        }

        // 5. Подписанный, но сторонний процесс не имеет причин открывать файл-приманку
        TrustVerdict::Suspicious {
            reason: format!(
                "Неавторизованный доступ к файлу-приманке (процесс '{}' не входит в белый список)",
                file_name
            ),
            signature: sig,
        }
    }
}

fn file_name_lower(norm_path: &str) -> Option<String> {
    norm_path
        .rsplit('\\')
        .next()
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string())
}

fn is_windows_core_dir(norm_path: &str) -> bool {
    norm_path.starts_with(r"c:\windows\system32\")
        || norm_path.starts_with(r"c:\windows\syswow64\")
        || norm_path == r"c:\windows\explorer.exe"
}

fn is_defender_dir(norm_path: &str) -> bool {
    norm_path.starts_with(r"c:\programdata\microsoft\windows defender\platform\")
        || norm_path.starts_with(r"c:\program files\windows defender\")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_protected_system_and_lolbins() {
        let wl = WhitelistManager::new(&[]);
        assert!(matches!(
            wl.fast_precheck(4, None, None),
            Some(TrustVerdict::ProtectedSystem(_))
        ));
        assert!(matches!(
            wl.fast_precheck(1234, None, Some(r"C:\Windows\System32\csrss.exe")),
            Some(TrustVerdict::ProtectedSystem(_))
        ));
        // Поддельный csrss.exe из AppData НЕ защищен!
        assert!(wl
            .fast_precheck(1234, None, Some(r"C:\Users\Victim\AppData\Local\csrss.exe"))
            .is_none());

        // PowerShell всегда подозрителен при чтении приманки
        let verdict = wl.deep_verify(5555, Some(100), Some(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"));
        assert!(matches!(verdict, TrustVerdict::Suspicious { .. }));
    }
}
