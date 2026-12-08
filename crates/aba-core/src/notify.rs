use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::thread;
use tracing::debug;
use windows_sys::Win32::System::Diagnostics::Debug::MessageBeep;
use windows_sys::Win32::UI::WindowsAndMessaging::{
    MessageBoxW, IDNO, IDYES, MB_DEFBUTTON3, MB_ICONERROR, MB_SETFOREGROUND, MB_SYSTEMMODAL,
    MB_TOPMOST, MB_YESNOCANCEL,
};

/// Решение пользователя в интерактивном окне тревоги.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AlertUserAction {
    /// Завершить (убить) замороженный процесс.
    KillProcess,
    /// Разморозить процесс и снять сетевой блок (ложное срабатывание).
    ResumeProcess,
    /// Оставить процесс замороженным для ручного анализа.
    KeepFrozen,
}

/// Асинхронно показывает нативное системное окно тревоги поверх всех окон
/// (работает даже при включенном режиме «Не беспокоить») и передает выбор пользователя в callback.
pub fn prompt_threat_alert_async<F>(title: String, message: String, on_decision: F)
where
    F: FnOnce(AlertUserAction) + Send + 'static,
{
    let _ = thread::Builder::new()
        .name("aba-alert".into())
        .spawn(move || {
            let decision = show_topmost_alert(&title, &message);
            on_decision(decision);
        });
}

/// Показывает нативное окно тревоги Windows поверх всех окон (`MB_TOPMOST | MB_SYSTEMMODAL`)
/// со звуковым сигналом и тремя вариантами действия (по умолчанию выбрана «Отмена» для защиты от случайного Enter).
pub fn show_topmost_alert(title: &str, message: &str) -> AlertUserAction {
    unsafe {
        MessageBeep(MB_ICONERROR);

        let title_w: Vec<u16> = OsStr::new(title)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let msg_w: Vec<u16> = OsStr::new(message)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();

        let flags = MB_YESNOCANCEL
            | MB_ICONERROR
            | MB_DEFBUTTON3
            | MB_TOPMOST
            | MB_SETFOREGROUND
            | MB_SYSTEMMODAL;

        let res = MessageBoxW(std::ptr::null_mut(), msg_w.as_ptr(), title_w.as_ptr(), flags);

        match res {
            IDYES => AlertUserAction::KillProcess,
            IDNO => AlertUserAction::ResumeProcess,
            other => {
                debug!(code = other, "Пользователь оставил процесс замороженным");
                AlertUserAction::KeepFrozen
            }
        }
    }
}
