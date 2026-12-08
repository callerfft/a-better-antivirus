use crate::error::{AbaError, Result};
use crate::manifest::normalize_win_path_str;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::ffi::c_void;
use std::net::Ipv4Addr;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use tracing::{info, warn};
use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, ERROR_SUCCESS, HANDLE};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, SetTcpEntry, MIB_TCPROW_LH, MIB_TCPROW_LH_0, MIB_TCPROW_OWNER_PID,
    MIB_TCPTABLE_OWNER_PID, MIB_TCP_STATE_DELETE_TCB, MIB_TCP_STATE_ESTAB,
    TCP_TABLE_OWNER_PID_ALL,
};
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FwpmEngineClose0, FwpmEngineOpen0, FwpmFilterAdd0, FwpmFilterDeleteById0, FwpmFreeMemory0,
    FwpmGetAppIdFromFileName0, FwpmSubLayerAdd0, FWPM_ACTION0, FWPM_CONDITION_ALE_APP_ID,
    FWPM_CONDITION_FLAGS, FWPM_DISPLAY_DATA0, FWPM_FILTER0, FWPM_FILTER_CONDITION0,
    FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6,
    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
    FWPM_LAYER_INBOUND_TRANSPORT_V4, FWPM_LAYER_INBOUND_TRANSPORT_V6,
    FWPM_LAYER_OUTBOUND_TRANSPORT_V4, FWPM_LAYER_OUTBOUND_TRANSPORT_V6, FWPM_SESSION0,
    FWPM_SESSION_FLAG_DYNAMIC, FWPM_SUBLAYER0, FWP_ACTION_BLOCK, FWP_ACTION_PERMIT,
    FWP_BYTE_BLOB, FWP_BYTE_BLOB_TYPE, FWP_CONDITION_FLAG_IS_LOOPBACK, FWP_CONDITION_VALUE0,
    FWP_CONDITION_VALUE0_0, FWP_MATCH_EQUAL, FWP_MATCH_FLAGS_ALL_SET, FWP_UINT32, FWP_UINT8,
    FWP_VALUE0, FWP_VALUE0_0,
};
use windows_sys::Win32::Networking::WinSock::AF_INET;

/// RPC_C_AUTHN_WINNT для FwpmEngineOpen0.
const RPC_C_AUTHN_WINNT: u32 = 10;

/// Уникальный GUID SubLayer для динамических фильтров ABA.
const ABA_SUBLAYER_GUID: GUID = GUID {
    data1: 0x4b9e7a12,
    data2: 0x83c1,
    data3: 0x4f09,
    data4: [0x9a, 0x31, 0x77, 0xe2, 0x5c, 0x10, 0xab, 0x42],
};

/// Информация об активном TCP-соединении (для форензики и сброса).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TcpConnectionInfo {
    pub pid: u32,
    pub local_addr: String,
    pub local_port: u16,
    pub remote_addr: String,
    pub remote_port: u16,
    pub state: u32,
}

/// Читает таблицу активных IPv4 TCP-соединений процесса (или всей системы, если `filter_pid == None`).
pub fn list_tcp_connections(filter_pid: Option<u32>) -> Vec<TcpConnectionInfo> {
    let rows = fetch_tcp_rows_v4();
    rows.into_iter()
        .filter(|r| filter_pid.map_or(true, |p| r.dwOwningPid == p))
        .map(|r| TcpConnectionInfo {
            pid: r.dwOwningPid,
            local_addr: Ipv4Addr::from(u32::from_be(r.dwLocalAddr)).to_string(),
            local_port: u16::from_be(r.dwLocalPort as u16),
            remote_addr: Ipv4Addr::from(u32::from_be(r.dwRemoteAddr)).to_string(),
            remote_port: u16::from_be(r.dwRemotePort as u16),
            state: r.dwState,
        })
        .collect()
}

/// Принудительно сбрасывает все активные TCP-соединения указанного PID через `SetTcpEntry`.
pub fn terminate_process_tcp_connections(pid: u32) -> usize {
    let rows = fetch_tcp_rows_v4();
    let mut closed = 0usize;
    for row in rows {
        if row.dwOwningPid == pid && row.dwState == MIB_TCP_STATE_ESTAB as u32 {
            if delete_tcp_row(&row) {
                closed += 1;
            }
        }
    }
    closed
}

/// Принудительно сбрасывает все активные внешние TCP-сессии хоста (для режима Kill-Switch).
/// При `block_loopback == false` сохраняет `127.0.0.0/8` для работы локального IPC.
pub fn terminate_all_tcp_connections(block_loopback: bool) -> usize {
    let rows = fetch_tcp_rows_v4();
    let mut closed = 0usize;
    for row in rows {
        if row.dwState != MIB_TCP_STATE_ESTAB as u32 {
            continue;
        }
        let remote_ip = Ipv4Addr::from(u32::from_be(row.dwRemoteAddr));
        if !block_loopback && remote_ip.is_loopback() {
            continue;
        }
        if delete_tcp_row(&row) {
            closed += 1;
        }
    }
    closed
}

fn delete_tcp_row(row: &MIB_TCPROW_OWNER_PID) -> bool {
    let mut del_row = MIB_TCPROW_LH {
        Anonymous: MIB_TCPROW_LH_0 {
            dwState: MIB_TCP_STATE_DELETE_TCB as u32,
        },
        dwLocalAddr: row.dwLocalAddr,
        dwLocalPort: row.dwLocalPort,
        dwRemoteAddr: row.dwRemoteAddr,
        dwRemotePort: row.dwRemotePort,
    };
    let res = unsafe { SetTcpEntry(&mut del_row) };
    res == ERROR_SUCCESS
}

fn fetch_tcp_rows_v4() -> Vec<MIB_TCPROW_OWNER_PID> {
    unsafe {
        let mut size: u32 = 0;
        let first = GetExtendedTcpTable(
            std::ptr::null_mut(),
            &mut size,
            0,
            AF_INET as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        );
        if first != ERROR_INSUFFICIENT_BUFFER || size == 0 {
            return Vec::new();
        }

        let mut buf = vec![0u8; size as usize];
        let res = GetExtendedTcpTable(
            buf.as_mut_ptr() as *mut c_void,
            &mut size,
            0,
            AF_INET as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        );
        if res != ERROR_SUCCESS {
            return Vec::new();
        }

        let table = &*(buf.as_ptr() as *const MIB_TCPTABLE_OWNER_PID);
        let count = table.dwNumEntries as usize;
        if count == 0 {
            return Vec::new();
        }

        let rows_ptr = table.table.as_ptr();
        std::slice::from_raw_parts(rows_ptr, count).to_vec()
    }
}

/// Управляющий слой динамических сетевых блокировок через Windows Filtering Platform (WFP).
///
/// КРИТИЧНО: сессия открывается с флагом `FWPM_SESSION_FLAG_DYNAMIC`.
/// Если процесс демона аварийно завершится или ПК перезагрузится, Windows автоматически
/// удалит все добавленные фильтры, исключая риск «вечной потери сети».
pub struct WfpGuard {
    engine: HANDLE,
    blocked_apps: HashMap<String, Vec<u64>>,
    killswitch_filter_ids: Vec<u64>,
}

unsafe impl Send for WfpGuard {}
unsafe impl Sync for WfpGuard {}

impl WfpGuard {
    /// Открывает динамическую WFP-сессию и регистрирует SubLayer ABA.
    pub fn open() -> Result<Self> {
        let mut session_name: Vec<u16> = "ABA Dynamic Tripwire Session"
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let mut session_desc: Vec<u16> = "Auto-expiring WFP isolation session for ABA"
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();

        let mut session: FWPM_SESSION0 = unsafe { std::mem::zeroed() };
        session.displayData = FWPM_DISPLAY_DATA0 {
            name: session_name.as_mut_ptr(),
            description: session_desc.as_mut_ptr(),
        };
        session.flags = FWPM_SESSION_FLAG_DYNAMIC;

        let mut engine: HANDLE = std::ptr::null_mut();
        let status = unsafe {
            FwpmEngineOpen0(
                std::ptr::null(),
                RPC_C_AUTHN_WINNT,
                std::ptr::null(),
                &session,
                &mut engine,
            )
        };
        if status != ERROR_SUCCESS {
            return Err(AbaError::Wfp {
                api: "FwpmEngineOpen0",
                code: status,
            });
        }

        // Регистрируем собственный SubLayer с максимальным весом внутри динамической сессии.
        let mut sl_name: Vec<u16> = "ABA Isolation SubLayer"
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let mut sl_desc: Vec<u16> = "High-priority sublayer for tripwire containment"
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();

        let mut sublayer: FWPM_SUBLAYER0 = unsafe { std::mem::zeroed() };
        sublayer.subLayerKey = ABA_SUBLAYER_GUID;
        sublayer.displayData = FWPM_DISPLAY_DATA0 {
            name: sl_name.as_mut_ptr(),
            description: sl_desc.as_mut_ptr(),
        };
        sublayer.weight = 0xFFFF;

        let sl_status = unsafe { FwpmSubLayerAdd0(engine, &sublayer, std::ptr::null_mut()) };
        if sl_status != ERROR_SUCCESS {
            unsafe { FwpmEngineClose0(engine) };
            return Err(AbaError::Wfp {
                api: "FwpmSubLayerAdd0",
                code: sl_status,
            });
        }

        info!("Динамическая WFP-сессия открыта (FWPM_SESSION_FLAG_DYNAMIC)");
        Ok(Self {
            engine,
            blocked_apps: HashMap::new(),
            killswitch_filter_ids: Vec::new(),
        })
    }

    pub fn is_killswitch_active(&self) -> bool {
        !self.killswitch_filter_ids.is_empty()
    }

    pub fn blocked_app_count(&self) -> usize {
        self.blocked_apps.len()
    }

    /// Блокирует весь исходящий и входящий сетевой трафик (TCP + UDP) для указанного exe-файла.
    pub fn block_process_image(&mut self, image_path: &str) -> Result<usize> {
        let norm = normalize_win_path_str(image_path);
        if self.blocked_apps.contains_key(&norm) {
            return Ok(0);
        }

        let wide_path: Vec<u16> = Path::new(image_path)
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();

        let mut app_id: *mut FWP_BYTE_BLOB = std::ptr::null_mut();
        let res = unsafe { FwpmGetAppIdFromFileName0(wide_path.as_ptr(), &mut app_id) };
        if res != ERROR_SUCCESS || app_id.is_null() {
            return Err(AbaError::Wfp {
                api: "FwpmGetAppIdFromFileName0",
                code: res,
            });
        }

        let layers = [
            FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            FWPM_LAYER_ALE_AUTH_CONNECT_V6,
            FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
            FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
        ];

        let mut created_ids = Vec::with_capacity(layers.len());

        for layer in layers {
            let cond = FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_ALE_APP_ID,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_BYTE_BLOB_TYPE,
                    Anonymous: FWP_CONDITION_VALUE0_0 { byteBlob: app_id },
                },
            };

            match self.add_filter(
                "ABA Process Block",
                layer,
                FWP_ACTION_BLOCK,
                12,
                &[cond],
            ) {
                Ok(id) => created_ids.push(id),
                Err(err) => {
                    warn!(%err, "Не удалось добавить WFP-фильтр процесса на слой");
                }
            }
        }

        unsafe {
            FwpmFreeMemory0(&mut app_id as *mut *mut FWP_BYTE_BLOB as *mut *mut c_void);
        }

        let added = created_ids.len();
        if added > 0 {
            self.blocked_apps.insert(norm, created_ids);
        }
        Ok(added)
    }

    /// Снимает сетевую блокировку с конкретного бинарника.
    pub fn unblock_process_image(&mut self, image_path: &str) -> usize {
        let norm = normalize_win_path_str(image_path);
        let Some(ids) = self.blocked_apps.remove(&norm) else {
            return 0;
        };
        let mut removed = 0usize;
        for id in ids {
            if unsafe { FwpmFilterDeleteById0(self.engine, id) } == ERROR_SUCCESS {
                removed += 1;
            }
        }
        removed
    }

    /// Активирует глобальный Kill-Switch хоста — рубит весь сетевой трафик (TCP + UDP).
    /// При `block_loopback == false` разрешает только loopback, чтобы оставался доступен CLI.
    pub fn activate_kill_switch(&mut self, block_loopback: bool) -> Result<usize> {
        if !self.killswitch_filter_ids.is_empty() {
            return Ok(0);
        }

        let layers = [
            FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            FWPM_LAYER_ALE_AUTH_CONNECT_V6,
            FWPM_LAYER_OUTBOUND_TRANSPORT_V4,
            FWPM_LAYER_OUTBOUND_TRANSPORT_V6,
            FWPM_LAYER_INBOUND_TRANSPORT_V4,
            FWPM_LAYER_INBOUND_TRANSPORT_V6,
        ];

        let mut ids = Vec::new();

        // 1. При необходимости разрешаем только Loopback более высоким весом (15 > 10)
        if !block_loopback {
            let loopback_cond = FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_FLAGS,
                matchType: FWP_MATCH_FLAGS_ALL_SET,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_UINT32,
                    Anonymous: FWP_CONDITION_VALUE0_0 {
                        uint32: FWP_CONDITION_FLAG_IS_LOOPBACK,
                    },
                },
            };

            for layer in layers {
                if let Ok(id) = self.add_filter(
                    "ABA KillSwitch Allow Loopback",
                    layer,
                    FWP_ACTION_PERMIT,
                    15,
                    &[loopback_cond],
                ) {
                    ids.push(id);
                }
            }
        }

        // 2. Глобальный блок всего остального трафика (вес 10)
        for layer in layers {
            let id = self.add_filter(
                "ABA KillSwitch Block All",
                layer,
                FWP_ACTION_BLOCK,
                10,
                &[],
            )?;
            ids.push(id);
        }

        let count = ids.len();
        self.killswitch_filter_ids = ids;
        warn!(filters = count, block_loopback, "Активирован глобальный WFP Kill-Switch!");
        Ok(count)
    }

    /// Полностью восстанавливает сеть: снимает Kill-Switch и все точечные блокировки процессов.
    pub fn restore_all(&mut self) -> usize {
        let mut removed = 0usize;

        for id in self.killswitch_filter_ids.drain(..) {
            if unsafe { FwpmFilterDeleteById0(self.engine, id) } == ERROR_SUCCESS {
                removed += 1;
            }
        }

        for (_, ids) in self.blocked_apps.drain() {
            for id in ids {
                if unsafe { FwpmFilterDeleteById0(self.engine, id) } == ERROR_SUCCESS {
                    removed += 1;
                }
            }
        }

        info!(removed, "Все динамические WFP-фильтры сняты, сеть восстановлена");
        removed
    }

    fn add_filter(
        &self,
        label: &str,
        layer_key: GUID,
        action_type: u32,
        weight_u8: u8,
        conditions: &[FWPM_FILTER_CONDITION0],
    ) -> Result<u64> {
        let mut name_w: Vec<u16> = label.encode_utf16().chain(std::iter::once(0)).collect();

        let mut filter: FWPM_FILTER0 = unsafe { std::mem::zeroed() };
        filter.displayData = FWPM_DISPLAY_DATA0 {
            name: name_w.as_mut_ptr(),
            description: name_w.as_mut_ptr(),
        };
        filter.layerKey = layer_key;
        filter.subLayerKey = ABA_SUBLAYER_GUID;
        filter.weight = FWP_VALUE0 {
            r#type: FWP_UINT8,
            Anonymous: FWP_VALUE0_0 { uint8: weight_u8 },
        };
        filter.action = FWPM_ACTION0 {
            r#type: action_type,
            Anonymous: unsafe { std::mem::zeroed() },
        };
        if !conditions.is_empty() {
            filter.numFilterConditions = conditions.len() as u32;
            filter.filterCondition = conditions.as_ptr() as *mut FWPM_FILTER_CONDITION0;
        }

        let mut filter_id: u64 = 0;
        let status = unsafe {
            FwpmFilterAdd0(self.engine, &filter, std::ptr::null_mut(), &mut filter_id)
        };
        if status != ERROR_SUCCESS {
            return Err(AbaError::Wfp {
                api: "FwpmFilterAdd0",
                code: status,
            });
        }
        Ok(filter_id)
    }
}

impl Drop for WfpGuard {
    fn drop(&mut self) {
        self.restore_all();
        if !self.engine.is_null() {
            unsafe {
                FwpmEngineClose0(self.engine);
            }
            self.engine = std::ptr::null_mut();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_list_tcp_connections_runs_without_elevation() {
        // GetExtendedTcpTable доступен даже без прав администратора
        let _conns = list_tcp_connections(None);
    }
}
