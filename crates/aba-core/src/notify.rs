use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::thread;
use std::time::Duration;
use tracing::debug;
use windows_sys::Win32::System::Diagnostics::Debug::MessageBeep;
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::Shell::{
    Shell_NotifyIconW, NIF_ICON, NIF_INFO, NIF_TIP, NIIF_ERROR, NIM_ADD, NIM_DELETE,
    NOTIFYICONDATAW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DestroyWindow, LoadIconW, IDI_SHIELD, MB_ICONEXCLAMATION, WS_OVERLAPPED,
};

/// Асинхронно отправляет нативное системное уведомление Windows (Центр уведомлений)
/// и короткий звуковой сигнал. Работает в отдельном потоке, не блокируя пайплайн изоляции.
pub fn notify_threat_async(title: String, message: String) {
    let _ = thread::Builder::new()
        .name("aba-notify".into())
        .spawn(move || {
            show_native_notification(&title, &message);
        });
}

/// Синхронно показывает нативное уведомление Windows через `Shell_NotifyIconW` (без сторонних процессов).
pub fn show_native_notification(title: &str, message: &str) {
    unsafe {
        // Короткий системный звук тревоги
        MessageBeep(MB_ICONEXCLAMATION);

        let hinstance = GetModuleHandleW(std::ptr::null());
        let class_name: Vec<u16> = OsStr::new("STATIC")
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let win_name: Vec<u16> = OsStr::new("ABA_Notify_Window")
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();

        // Невидимое окно-владелец на время показа системного уведомления
        let hwnd = CreateWindowExW(
            0,
            class_name.as_ptr(),
            win_name.as_ptr(),
            WS_OVERLAPPED,
            0,
            0,
            0,
            0,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            hinstance,
            std::ptr::null(),
        );
        if hwnd.is_null() {
            debug!("Не удалось создать скрытое окно для системного уведомления");
            return;
        }

        let mut nid: NOTIFYICONDATAW = std::mem::zeroed();
        nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
        nid.hWnd = hwnd;
        nid.uID = 0x4142_4131;
        nid.uFlags = NIF_ICON | NIF_TIP | NIF_INFO;
        nid.hIcon = LoadIconW(std::ptr::null_mut(), IDI_SHIELD);
        nid.dwInfoFlags = NIIF_ERROR;

        write_wide_fixed("A Better Antivirus", &mut nid.szTip);
        write_wide_fixed(title, &mut nid.szInfoTitle);
        write_wide_fixed(message, &mut nid.szInfo);

        let added = Shell_NotifyIconW(NIM_ADD, &nid);
        if added != 0 {
            // Даем Windows 7 секунд показать уведомление, затем убираем временную иконку из трея
            thread::sleep(Duration::from_secs(7));
            Shell_NotifyIconW(NIM_DELETE, &nid);
        } else {
            debug!("Shell_NotifyIconW(NIM_ADD) вернул 0");
        }

        DestroyWindow(hwnd);
    }
}

fn write_wide_fixed(text: &str, dest: &mut [u16]) {
    if dest.is_empty() {
        return;
    }
    let max_chars = dest.len() - 1;
    for (i, ch) in text.encode_utf16().take(max_chars).enumerate() {
        dest[i] = ch;
    }
    dest[max_chars] = 0;
}
