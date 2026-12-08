use crate::error::{AbaError, Result};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet, VecDeque};
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::sync::OnceLock;
use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, FILETIME, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Security::WinTrust::{
    WinVerifyTrust, WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_DATA, WINTRUST_DATA_0,
    WINTRUST_FILE_INFO, WTD_CHOICE_FILE, WTD_REVOKE_NONE, WTD_STATEACTION_CLOSE,
    WTD_STATEACTION_VERIFY, WTD_UI_NONE,
};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
use windows_sys::Win32::System::Threading::{
    GetProcessTimes, OpenProcess, QueryFullProcessImageNameW, TerminateProcess,
    PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SUSPEND_RESUME, PROCESS_TERMINATE,
};

type NtSuspendResumeFn = unsafe extern "system" fn(HANDLE) -> i32;

struct NtProcessFns {
    suspend: NtSuspendResumeFn,
    resume: NtSuspendResumeFn,
}

static NT_FNS: OnceLock<Option<NtProcessFns>> = OnceLock::new();

/// Статус цифровой подписи Authenticode исполняемого файла.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignatureStatus {
    /// Валидная доверенная подпись Authenticode.
    Valid,
    /// Подпись отсутствует, повреждена или не проходит проверку цепочки доверия.
    Untrusted { error_code: i32 },
    /// Файл недоступен или путь не определен.
    Unavailable,
}

fn load_nt_fns() -> Result<&'static NtProcessFns> {
    let opt = NT_FNS.get_or_init(|| unsafe {
        let name: Vec<u16> = "ntdll.dll".encode_utf16().chain(std::iter::once(0)).collect();
        let module = GetModuleHandleW(name.as_ptr());
        if module.is_null() {
            return None;
        }
        let s_ptr = GetProcAddress(module, b"NtSuspendProcess\0".as_ptr())?;
        let r_ptr = GetProcAddress(module, b"NtResumeProcess\0".as_ptr())?;
        Some(NtProcessFns {
            suspend: std::mem::transmute(s_ptr),
            resume: std::mem::transmute(r_ptr),
        })
    });

    opt.as_ref().ok_or_else(|| AbaError::Win32 {
        api: "GetProcAddress(NtSuspendProcess/NtResumeProcess)",
        code: 0,
        message: "Не удалось загрузить функции NtSuspendProcess/NtResumeProcess из ntdll.dll".into(),
    })
}

/// Мгновенно замораживает все потоки процесса через `NtSuspendProcess`.
pub fn suspend_process(pid: u32) -> Result<()> {
    let fns = load_nt_fns()?;
    unsafe {
        let handle = OpenProcess(PROCESS_SUSPEND_RESUME, 0, pid);
        if handle.is_null() {
            return Err(AbaError::Win32 {
                api: "OpenProcess(PROCESS_SUSPEND_RESUME)",
                code: GetLastError(),
                message: format!("Не удалось открыть процесс PID {}", pid),
            });
        }
        let status = (fns.suspend)(handle);
        CloseHandle(handle);
        if status < 0 {
            return Err(AbaError::Win32 {
                api: "NtSuspendProcess",
                code: status as u32,
                message: format!("NTSTATUS {:#010x} при заморозке PID {}", status, pid),
            });
        }
    }
    Ok(())
}

/// Размораживает ранее замороженный процесс через `NtResumeProcess`.
pub fn resume_process(pid: u32) -> Result<()> {
    let fns = load_nt_fns()?;
    unsafe {
        let handle = OpenProcess(PROCESS_SUSPEND_RESUME, 0, pid);
        if handle.is_null() {
            return Err(AbaError::Win32 {
                api: "OpenProcess(PROCESS_SUSPEND_RESUME)",
                code: GetLastError(),
                message: format!("Не удалось открыть процесс PID {} для разморозки", pid),
            });
        }
        let status = (fns.resume)(handle);
        CloseHandle(handle);
        if status < 0 {
            return Err(AbaError::Win32 {
                api: "NtResumeProcess",
                code: status as u32,
                message: format!("NTSTATUS {:#010x} при разморозке PID {}", status, pid),
            });
        }
    }
    Ok(())
}

/// Принудительно завершает процесс через `TerminateProcess`.
pub fn terminate_process(pid: u32) -> Result<()> {
    unsafe {
        let handle = OpenProcess(PROCESS_TERMINATE, 0, pid);
        if handle.is_null() {
            return Err(AbaError::Win32 {
                api: "OpenProcess(PROCESS_TERMINATE)",
                code: GetLastError(),
                message: format!("Не удалось открыть процесс PID {} для завершения", pid),
            });
        }
        let ok = TerminateProcess(handle, 1);
        let err = GetLastError();
        CloseHandle(handle);
        if ok == 0 {
            return Err(AbaError::Win32 {
                api: "TerminateProcess",
                code: err,
                message: format!("Не удалось завершить процесс PID {}", pid),
            });
        }
    }
    Ok(())
}

/// Возвращает полный путь к исполняемому файлу процесса (Win32 формат `C:\...`).
pub fn query_process_image_path(pid: u32) -> Option<String> {
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() {
            return None;
        }
        let mut buf = [0u16; 1024];
        let mut size = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut size);
        CloseHandle(handle);
        if ok == 0 || size == 0 {
            return None;
        }
        Some(String::from_utf16_lossy(&buf[..size as usize]))
    }
}

/// Возвращает время создания процесса (64-битный FILETIME) для защиты кеша от PID reuse.
pub fn query_process_creation_time(pid: u32) -> Option<u64> {
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() {
            return None;
        }
        let mut create = FILETIME { dwLowDateTime: 0, dwHighDateTime: 0 };
        let mut exit = FILETIME { dwLowDateTime: 0, dwHighDateTime: 0 };
        let mut kernel = FILETIME { dwLowDateTime: 0, dwHighDateTime: 0 };
        let mut user = FILETIME { dwLowDateTime: 0, dwHighDateTime: 0 };
        let ok = GetProcessTimes(handle, &mut create, &mut exit, &mut kernel, &mut user);
        CloseHandle(handle);
        if ok == 0 {
            return None;
        }
        Some(((create.dwHighDateTime as u64) << 32) | (create.dwLowDateTime as u64))
    }
}

/// Снимок связей родитель-потомок всех процессов системы.
pub struct ProcessSnapshot {
    pub parent_of: HashMap<u32, u32>,
    pub children_of: HashMap<u32, Vec<u32>>,
}

impl ProcessSnapshot {
    pub fn capture() -> Self {
        let mut parent_of = HashMap::new();
        let mut children_of: HashMap<u32, Vec<u32>> = HashMap::new();

        unsafe {
            let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            if snap == INVALID_HANDLE_VALUE {
                return Self {
                    parent_of,
                    children_of,
                };
            }

            let mut entry: PROCESSENTRY32W = std::mem::zeroed();
            entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;

            if Process32FirstW(snap, &mut entry) != 0 {
                loop {
                    let pid = entry.th32ProcessID;
                    let ppid = entry.th32ParentProcessID;
                    parent_of.insert(pid, ppid);
                    children_of.entry(ppid).or_default().push(pid);

                    if Process32NextW(snap, &mut entry) == 0 {
                        break;
                    }
                }
            }
            CloseHandle(snap);
        }

        Self {
            parent_of,
            children_of,
        }
    }

    /// Возвращает все дочерние PID (на всю глубину дерева), исключая сам `root_pid`.
    pub fn descendants(&self, root_pid: u32) -> Vec<u32> {
        let mut result = Vec::new();
        let mut visited = HashSet::new();
        let mut queue = VecDeque::new();
        visited.insert(root_pid);
        queue.push_back(root_pid);

        while let Some(curr) = queue.pop_front() {
            if let Some(kids) = self.children_of.get(&curr) {
                for &kid in kids {
                    if visited.insert(kid) {
                        result.push(kid);
                        queue.push_back(kid);
                    }
                }
            }
        }
        result
    }
}

/// Проверяет цифровую подпись Authenticode локально (без сетевого OCSP-таймаута).
pub fn verify_authenticode_signature(path: &Path) -> SignatureStatus {
    if !path.exists() {
        return SignatureStatus::Unavailable;
    }

    let wide_path: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    unsafe {
        let mut file_info: WINTRUST_FILE_INFO = std::mem::zeroed();
        file_info.cbStruct = std::mem::size_of::<WINTRUST_FILE_INFO>() as u32;
        file_info.pcwszFilePath = wide_path.as_ptr();

        let mut trust_data: WINTRUST_DATA = std::mem::zeroed();
        trust_data.cbStruct = std::mem::size_of::<WINTRUST_DATA>() as u32;
        trust_data.dwUIChoice = WTD_UI_NONE;
        trust_data.fdwRevocationChecks = WTD_REVOKE_NONE;
        trust_data.dwUnionChoice = WTD_CHOICE_FILE;
        trust_data.Anonymous = WINTRUST_DATA_0 {
            pFile: &mut file_info,
        };
        trust_data.dwStateAction = WTD_STATEACTION_VERIFY;

        let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        let status = WinVerifyTrust(
            INVALID_HANDLE_VALUE,
            &mut action,
            &mut trust_data as *mut _ as *mut _,
        );

        // Обязательно освобождаем внутреннее состояние WinVerifyTrust
        trust_data.dwStateAction = WTD_STATEACTION_CLOSE;
        WinVerifyTrust(
            INVALID_HANDLE_VALUE,
            &mut action,
            &mut trust_data as *mut _ as *mut _,
        );

        if status == 0 {
            SignatureStatus::Valid
        } else {
            SignatureStatus::Untrusted { error_code: status }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_query_own_process_info() {
        let pid = std::process::id();
        let path = query_process_image_path(pid).expect("should query current exe path");
        assert!(!path.is_empty());
        let ct = query_process_creation_time(pid).expect("should query creation time");
        assert!(ct > 0);
    }

    #[test]
    fn test_process_snapshot_contains_self() {
        let snap = ProcessSnapshot::capture();
        assert!(snap.parent_of.contains_key(&std::process::id()));
    }
}
