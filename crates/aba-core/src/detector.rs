use crate::error::{AbaError, Result};
use crate::sacl;
use std::ffi::c_void;
use std::sync::Arc;
use std::time::Instant;
use tracing::{debug, error, info};
use windows_sys::Win32::Foundation::{GetLastError, ERROR_INSUFFICIENT_BUFFER};
use windows_sys::Win32::System::EventLog::{
    EvtClose, EvtCreateRenderContext, EvtRender, EvtSubscribe, EvtRenderContextValues,
    EvtRenderEventValues, EvtSubscribeActionDeliver, EvtSubscribeActionError,
    EvtSubscribeToFutureEvents, EvtVarTypeHexInt32, EvtVarTypeHexInt64, EvtVarTypeNull,
    EvtVarTypeString, EvtVarTypeUInt32, EvtVarTypeUInt64, EVT_HANDLE, EVT_SUBSCRIBE_NOTIFY_ACTION,
    EVT_VARIANT,
};

/// Событие доступа к файлу, полученное из Windows Security Event Log (Event ID 4663).
#[derive(Debug, Clone)]
pub struct FileAccessEvent {
    pub detected_at: Instant,
    pub object_name: String,
    pub process_id: u32,
    pub process_name: String,
    pub access_mask: u32,
    pub subject_user: String,
}

type EventCallback = Arc<dyn Fn(FileAccessEvent) + Send + Sync>;

struct SubscriptionContext {
    render_ctx: EVT_HANDLE,
    callback: EventCallback,
}

/// Движок реального времени на базе `EvtSubscribe` + бинарного `EvtRenderEventValues`.
pub struct EventLogDetector {
    subscription: EVT_HANDLE,
    /// Сырой указатель на boxed контекст, освобождается в Drop после закрытия подписки.
    ctx_ptr: *mut SubscriptionContext,
}

// Хендлы Win32 EventLog и Arc-коллбек безопасно передаются между потоками.
unsafe impl Send for EventLogDetector {}
unsafe impl Sync for EventLogDetector {}

impl EventLogDetector {
    /// Запускает подписку на события Event ID 4663 (Object Access) в журнале Security.
    pub fn start(callback: EventCallback) -> Result<Self> {
        if !sacl::is_elevated() {
            return Err(AbaError::NotElevated);
        }

        // Создаем контекст бинарного рендеринга нужных полей без медленного парсинга XML.
        let xpaths: [&str; 5] = [
            "Event/EventData/Data[@Name='ObjectName']",
            "Event/EventData/Data[@Name='ProcessId']",
            "Event/EventData/Data[@Name='ProcessName']",
            "Event/EventData/Data[@Name='AccessMask']",
            "Event/EventData/Data[@Name='SubjectUserName']",
        ];

        let wide_xpaths: Vec<Vec<u16>> = xpaths
            .iter()
            .map(|s| s.encode_utf16().chain(std::iter::once(0)).collect())
            .collect();
        let xpath_ptrs: Vec<*const u16> = wide_xpaths.iter().map(|v| v.as_ptr()).collect();

        let render_ctx = unsafe {
            EvtCreateRenderContext(
                xpath_ptrs.len() as u32,
                xpath_ptrs.as_ptr(),
                EvtRenderContextValues as u32,
            )
        };
        if render_ctx == 0 {
            return Err(AbaError::Win32 {
                api: "EvtCreateRenderContext",
                code: unsafe { GetLastError() },
                message: "Не удалось создать контекст рендеринга событий".into(),
            });
        }

        let ctx_box = Box::new(SubscriptionContext {
            render_ctx,
            callback,
        });
        let ctx_ptr = Box::into_raw(ctx_box);

        let channel: Vec<u16> = "Security".encode_utf16().chain(std::iter::once(0)).collect();
        let query: Vec<u16> = "*[System[(EventID=4663)]]"
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();

        let subscription = unsafe {
            EvtSubscribe(
                0,
                std::ptr::null_mut(),
                channel.as_ptr(),
                query.as_ptr(),
                0,
                ctx_ptr as *const c_void,
                Some(evt_subscribe_callback),
                EvtSubscribeToFutureEvents as u32,
            )
        };

        if subscription == 0 {
            let code = unsafe { GetLastError() };
            unsafe {
                let ctx = Box::from_raw(ctx_ptr);
                EvtClose(ctx.render_ctx);
            }
            return Err(AbaError::Win32 {
                api: "EvtSubscribe(Security, EventID=4663)",
                code,
                message: "Не удалось подписаться на журнал Security Event Log".into(),
            });
        }

        info!("Подписка на Security Event Log (Event ID 4663) активна");
        Ok(Self {
            subscription,
            ctx_ptr,
        })
    }
}

impl Drop for EventLogDetector {
    fn drop(&mut self) {
        unsafe {
            // Сначала закрываем подписку (гарантирует завершение всех активных callback'ов),
            // и только затем освобождаем контекст.
            if self.subscription != 0 {
                EvtClose(self.subscription);
                self.subscription = 0;
            }
            if !self.ctx_ptr.is_null() {
                let ctx = Box::from_raw(self.ctx_ptr);
                if ctx.render_ctx != 0 {
                    EvtClose(ctx.render_ctx);
                }
                self.ctx_ptr = std::ptr::null_mut();
            }
        }
    }
}

/// Callback, вызываемый Windows Event Log в реальном времени при каждом событии 4663.
unsafe extern "system" fn evt_subscribe_callback(
    action: EVT_SUBSCRIBE_NOTIFY_ACTION,
    user_context: *const c_void,
    event: EVT_HANDLE,
) -> u32 {
    if action == EvtSubscribeActionError {
        error!(
            error_code = event,
            "Ошибка в потоке подписки Windows Event Log"
        );
        return 0;
    }

    if action != EvtSubscribeActionDeliver || user_context.is_null() {
        return 0;
    }

    let detected_at = Instant::now();
    let ctx = &*(user_context as *const SubscriptionContext);

    if let Some(parsed) = render_event_values(ctx.render_ctx, event, detected_at) {
        (ctx.callback)(parsed);
    }

    0
}

/// Извлекает 5 полей события 4663 в бинарном виде через `EvtRenderEventValues`.
unsafe fn render_event_values(
    render_ctx: EVT_HANDLE,
    event: EVT_HANDLE,
    detected_at: Instant,
) -> Option<FileAccessEvent> {
    let mut stack_buf = [0u8; 4096];
    let mut buffer_used: u32 = 0;
    let mut prop_count: u32 = 0;

    let ok = EvtRender(
        render_ctx,
        event,
        EvtRenderEventValues as u32,
        stack_buf.len() as u32,
        stack_buf.as_mut_ptr() as *mut c_void,
        &mut buffer_used,
        &mut prop_count,
    );

    let mut heap_buf: Vec<u8>;
    let variants_ptr: *const EVT_VARIANT = if ok != 0 {
        stack_buf.as_ptr() as *const EVT_VARIANT
    } else if GetLastError() == ERROR_INSUFFICIENT_BUFFER && buffer_used > 0 {
        heap_buf = vec![0u8; buffer_used as usize];
        let ok2 = EvtRender(
            render_ctx,
            event,
            EvtRenderEventValues as u32,
            heap_buf.len() as u32,
            heap_buf.as_mut_ptr() as *mut c_void,
            &mut buffer_used,
            &mut prop_count,
        );
        if ok2 == 0 {
            debug!(code = GetLastError(), "EvtRender (retry) failed");
            return None;
        }
        heap_buf.as_ptr() as *const EVT_VARIANT
    } else {
        debug!(code = GetLastError(), "EvtRender failed");
        return None;
    };

    if prop_count < 5 {
        return None;
    }

    let variants = std::slice::from_raw_parts(variants_ptr, prop_count as usize);

    let object_name = variant_to_string(&variants[0])?;
    let process_id = variant_to_u32(&variants[1])?;
    let process_name = variant_to_string(&variants[2]).unwrap_or_default();
    let access_mask = variant_to_u32(&variants[3]).unwrap_or(0);
    let subject_user = variant_to_string(&variants[4]).unwrap_or_default();

    Some(FileAccessEvent {
        detected_at,
        object_name,
        process_id,
        process_name,
        access_mask,
        subject_user,
    })
}

unsafe fn variant_to_string(v: &EVT_VARIANT) -> Option<String> {
    let ty = v.Type as i32;
    if ty == EvtVarTypeNull {
        return None;
    }
    if ty == EvtVarTypeString {
        let ptr = v.Anonymous.StringVal;
        if ptr.is_null() {
            return None;
        }
        let mut len = 0usize;
        while *ptr.add(len) != 0 {
            len += 1;
        }
        let slice = std::slice::from_raw_parts(ptr, len);
        return Some(String::from_utf16_lossy(slice));
    }
    None
}

unsafe fn variant_to_u32(v: &EVT_VARIANT) -> Option<u32> {
    let ty = v.Type as i32;
    if ty == EvtVarTypeNull {
        return None;
    }
    if ty == EvtVarTypeUInt32 || ty == EvtVarTypeHexInt32 {
        return Some(v.Anonymous.UInt32Val);
    }
    if ty == EvtVarTypeUInt64 || ty == EvtVarTypeHexInt64 {
        return Some(v.Anonymous.UInt64Val as u32);
    }
    if ty == EvtVarTypeString {
        let s = variant_to_string(v)?;
        let trimmed = s.trim();
        if let Some(hex_str) = trimmed
            .strip_prefix("0x")
            .or_else(|| trimmed.strip_prefix("0X"))
        {
            return u32::from_str_radix(hex_str, 16).ok();
        }
        return trimmed.parse::<u32>().ok();
    }
    None
}
