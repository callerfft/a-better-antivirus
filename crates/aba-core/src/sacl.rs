use crate::error::{AbaError, Result};
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::process::Command;
use tracing::info;
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, LocalFree, ERROR_SUCCESS, HANDLE, LUID,
};
use windows_sys::Win32::Security::Authorization::{
    SetEntriesInAclW, SetNamedSecurityInfoW, EXPLICIT_ACCESS_W, SET_AUDIT_SUCCESS, SE_FILE_OBJECT,
    TRUSTEE_IS_SID, TRUSTEE_IS_WELL_KNOWN_GROUP, TRUSTEE_W,
};
use windows_sys::Win32::Security::{
    AdjustTokenPrivileges, CreateWellKnownSid, GetTokenInformation, LookupPrivilegeValueW,
    TokenElevation, WinWorldSid, ACL, LUID_AND_ATTRIBUTES, NO_INHERITANCE,
    SACL_SECURITY_INFORMATION, SE_PRIVILEGE_ENABLED, TOKEN_ADJUST_PRIVILEGES, TOKEN_ELEVATION,
    TOKEN_PRIVILEGES, TOKEN_QUERY,
};
use windows_sys::Win32::Storage::FileSystem::{
    DELETE, FILE_APPEND_DATA, FILE_READ_DATA, FILE_WRITE_DATA,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

/// Локализационно-независимый GUID сабкатегории "Object Access -> File System" в Windows.
/// Работает одинаково на русской, английской и любой другой версии Windows.
const AUDIT_SUBCATEGORY_FILE_SYSTEM_GUID: &str = "{0cce921d-69ae-11d9-bed3-505050505030}";

/// Проверяет, запущен ли текущий процесс с правами администратора (Elevated).
pub fn is_elevated() -> bool {
    unsafe {
        let mut token: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut returned: u32 = 0;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            &mut elevation as *mut _ as *mut _,
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut returned,
        );
        CloseHandle(token);
        ok != 0 && elevation.TokenIsElevated != 0
    }
}

/// Включает привилегию `SeSecurityPrivilege` в токене текущего процесса (необходимо для изменения SACL).
pub fn enable_security_privilege() -> Result<()> {
    if !is_elevated() {
        return Err(AbaError::NotElevated);
    }

    let priv_name: Vec<u16> = "SeSecurityPrivilege"
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();

    unsafe {
        let mut token: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
            &mut token,
        ) == 0
        {
            return Err(AbaError::Win32 {
                api: "OpenProcessToken",
                code: GetLastError(),
                message: "Не удалось открыть токен процесса".into(),
            });
        }

        let mut luid = LUID {
            LowPart: 0,
            HighPart: 0,
        };
        if LookupPrivilegeValueW(std::ptr::null(), priv_name.as_ptr(), &mut luid) == 0 {
            let code = GetLastError();
            CloseHandle(token);
            return Err(AbaError::Win32 {
                api: "LookupPrivilegeValueW(SeSecurityPrivilege)",
                code,
                message: "Не удалось найти LUID привилегии SeSecurityPrivilege".into(),
            });
        }

        let tp = TOKEN_PRIVILEGES {
            PrivilegeCount: 1,
            Privileges: [LUID_AND_ATTRIBUTES {
                Luid: luid,
                Attributes: SE_PRIVILEGE_ENABLED,
            }],
        };

        let ok = AdjustTokenPrivileges(
            token,
            0,
            &tp,
            0,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        );
        let last_err = GetLastError();
        CloseHandle(token);

        if ok == 0 || last_err != ERROR_SUCCESS {
            return Err(AbaError::Win32 {
                api: "AdjustTokenPrivileges(SeSecurityPrivilege)",
                code: last_err,
                message: "Не удалось активировать SeSecurityPrivilege".into(),
            });
        }
    }

    Ok(())
}

/// Включает системный аудит файловой системы (только Success) через `auditpol` по GUID.
/// Так как SACL вешается только на конкретные файлы-приманки, глобальный шум в Security Log отсутствует.
pub fn ensure_file_system_audit_enabled() -> Result<()> {
    if !is_elevated() {
        return Err(AbaError::NotElevated);
    }

    let output = Command::new("auditpol.exe")
        .args([
            "/set",
            &format!("/subcategory:{}", AUDIT_SUBCATEGORY_FILE_SYSTEM_GUID),
            "/success:enable",
        ])
        .output()?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        return Err(AbaError::Config(format!(
            "auditpol завершился с ошибкой ({}): {} {}",
            output.status, stdout, stderr
        )));
    }

    info!("Политика аудита Object Access -> File System (Success) активирована");
    Ok(())
}

/// Вешает точечный SACL-аудит (Event ID 4663) на файл-приманку для Everyone (S-1-1-0)
/// на операции чтения, записи, дозаписи и удаления.
pub fn apply_audit_sacl(path: &Path) -> Result<()> {
    enable_security_privilege()?;

    let mut path_wide: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    unsafe {
        // Создаем Well-Known SID для Everyone (S-1-1-0)
        let mut sid_size: u32 = 68;
        let mut sid_buf = vec![0u8; sid_size as usize];
        if CreateWellKnownSid(
            WinWorldSid,
            std::ptr::null_mut(),
            sid_buf.as_mut_ptr() as *mut _,
            &mut sid_size,
        ) == 0
        {
            return Err(AbaError::Win32 {
                api: "CreateWellKnownSid(WinWorldSid)",
                code: GetLastError(),
                message: "Не удалось создать SID Everyone".into(),
            });
        }

        let ea = EXPLICIT_ACCESS_W {
            grfAccessPermissions: FILE_READ_DATA | FILE_WRITE_DATA | FILE_APPEND_DATA | DELETE,
            grfAccessMode: SET_AUDIT_SUCCESS,
            grfInheritance: NO_INHERITANCE,
            Trustee: TRUSTEE_W {
                pMultipleTrustee: std::ptr::null_mut(),
                MultipleTrusteeOperation: 0,
                TrusteeForm: TRUSTEE_IS_SID,
                TrusteeType: TRUSTEE_IS_WELL_KNOWN_GROUP,
                ptstrName: sid_buf.as_mut_ptr() as *mut u16,
            },
        };

        let mut new_sacl: *mut ACL = std::ptr::null_mut();
        let acl_err = SetEntriesInAclW(1, &ea, std::ptr::null(), &mut new_sacl);
        if acl_err != ERROR_SUCCESS {
            return Err(AbaError::Win32 {
                api: "SetEntriesInAclW",
                code: acl_err,
                message: "Не удалось собрать SACL".into(),
            });
        }

        let sec_err = SetNamedSecurityInfoW(
            path_wide.as_mut_ptr(),
            SE_FILE_OBJECT,
            SACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null(),
            new_sacl,
        );

        if !new_sacl.is_null() {
            LocalFree(new_sacl as *mut _);
        }

        if sec_err != ERROR_SUCCESS {
            return Err(AbaError::Win32 {
                api: "SetNamedSecurityInfoW(SACL)",
                code: sec_err,
                message: format!("Не удалось применить SACL к '{}'", path.display()),
            });
        }
    }

    Ok(())
}
