use crate::config::{AbaConfig, ResponseMode};
use crate::detector::{EventLogDetector, FileAccessEvent};
use crate::error::Result;
use crate::forensics::{save_incident, IncidentSnapshot};
use crate::manifest::{normalize_win_path_str, sha256_file, CanaryEntry, CanaryManifest};
use crate::network::{
    list_tcp_connections, terminate_all_tcp_connections, terminate_process_tcp_connections,
    WfpGuard,
};
use crate::notify::{prompt_threat_alert_async, AlertUserAction};
use crate::process::{
    query_process_creation_time, query_process_image_path, resume_process, suspend_process,
    terminate_process, ProcessSnapshot, SignatureStatus,
};
use crate::whitelist::{TrustVerdict, WhitelistManager};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};
use tracing::{error, info, warn};

/// Текущее состояние работающего движка (для CLI `status`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EngineStatus {
    pub mode: ResponseMode,
    pub canary_count: usize,
    pub frozen_pids: Vec<u32>,
    pub blocked_apps_count: usize,
    pub killswitch_active: bool,
    pub incidents_count: usize,
}

/// Главный координатор защиты: связывает детектор 4663, белый список, заморозку и WFP.
pub struct ProtectionEngine {
    config: RwLock<AbaConfig>,
    canary_index: RwLock<HashMap<String, CanaryEntry>>,
    whitelist: WhitelistManager,
    wfp: Mutex<Option<WfpGuard>>,
    frozen_pids: Mutex<HashSet<u32>>,
    incidents: Mutex<Vec<IncidentSnapshot>>,
    /// Защита от спама окнами тревоги: кулдаун 60 сек на один бинарник + не более 1 открытого окна одновременно.
    alert_cooldown: Mutex<HashMap<String, Instant>>,
    alert_window_open: Arc<AtomicBool>,
}

impl ProtectionEngine {
    pub fn new(config: AbaConfig, manifest: &CanaryManifest, enable_wfp: bool) -> Result<Arc<Self>> {
        let wfp_guard = if enable_wfp {
            Some(WfpGuard::open()?)
        } else {
            None
        };

        let whitelist = WhitelistManager::new(&config.custom_allowed_binaries);
        let canary_index = manifest.build_lookup_index();

        Ok(Arc::new(Self {
            config: RwLock::new(config),
            canary_index: RwLock::new(canary_index),
            whitelist,
            wfp: Mutex::new(wfp_guard),
            frozen_pids: Mutex::new(HashSet::new()),
            incidents: Mutex::new(Vec::new()),
            alert_cooldown: Mutex::new(HashMap::new()),
            alert_window_open: Arc::new(AtomicBool::new(false)),
        }))
    }

    /// Запускает живую подписку на Windows Security Event Log (Event ID 4663).
    pub fn start_detector(self: &Arc<Self>) -> Result<EventLogDetector> {
        let engine = Arc::clone(self);
        EventLogDetector::start(Arc::new(move |evt| {
            engine.handle_event(evt);
        }))
    }

    /// Горячий путь обработки события доступа к файлу.
    /// Реализует паттерн `Suspend-First -> Network Isolate -> Deep Verify -> Forensics`.
    pub fn handle_event(self: &Arc<Self>, event: FileAccessEvent) {
        let norm_obj = normalize_win_path_str(&event.object_name);

        // 1. O(1) проверка — является ли открытый файл нашей приманкой
        let canary = {
            let Ok(idx) = self.canary_index.read() else {
                return;
            };
            match idx.get(&norm_obj) {
                Some(entry) => entry.clone(),
                None => return,
            }
        };

        let pid = event.process_id;
        let creation_time = query_process_creation_time(pid);
        let image_path = query_process_image_path(pid).or_else(|| {
            if event.process_name.is_empty() {
                None
            } else {
                Some(event.process_name.clone())
            }
        });

        // 2. Быстрая проверка ДО заморозки (Protected System List + PID cache)
        if let Some(pre_verdict) =
            self.whitelist
                .fast_precheck(pid, creation_time, image_path.as_deref())
        {
            match pre_verdict {
                TrustVerdict::ProtectedSystem(reason) => {
                    warn!(
                        pid,
                        path = ?image_path,
                        canary = %canary.id,
                        %reason,
                        "Защищенный системный процесс коснулся приманки — заморозка пропущена"
                    );
                    return;
                }
                TrustVerdict::Trusted(_) => {
                    return;
                }
                TrustVerdict::Suspicious { .. } => {
                    // Попадание в кеш как уже известный подозрительный процесс — продолжаем изоляцию
                }
            }
        }

        // Если этот PID уже заморожен нами ранее (например, шквал событий от того же процесса) — не дублируем
        {
            if let Ok(frozen) = self.frozen_pids.lock() {
                if frozen.contains(&pid) {
                    return;
                }
            }
        }

        let cfg = match self.config.read() {
            Ok(c) => c.clone(),
            Err(_) => return,
        };

        // 3. Паттерн Suspend-First: в активных режимах мгновенно замораживаем процесс ДО проверки подписи!
        let mut suspended_now = false;
        let mut frozen_children = Vec::new();
        if cfg.mode != ResponseMode::DryRun {
            match suspend_process(pid) {
                Ok(()) => {
                    suspended_now = true;
                }
                Err(err) => {
                    warn!(pid, %err, "Не удалось заморозить процесс на этапе Suspend-First");
                }
            }
        }

        // 4. Глубокая верификация (WinVerifyTrust + LOLBins + контекст)
        let verdict = self
            .whitelist
            .deep_verify(pid, creation_time, image_path.as_deref());

        match verdict {
            TrustVerdict::ProtectedSystem(reason) | TrustVerdict::Trusted(reason) => {
                // Ложная тревога на доверенный процесс: мгновенно размораживаем!
                if suspended_now {
                    let _ = resume_process(pid);
                }
                info!(
                    pid,
                    path = ?image_path,
                    canary = %canary.id,
                    %reason,
                    "Процесс подтвержден как доверенный и пропущен"
                );
                return;
            }
            TrustVerdict::Suspicious { reason, signature } => {
                self.contain_threat(
                    &cfg,
                    &event,
                    &canary,
                    image_path,
                    signature,
                    reason,
                    suspended_now,
                    &mut frozen_children,
                );
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn contain_threat(
        self: &Arc<Self>,
        cfg: &AbaConfig,
        event: &FileAccessEvent,
        canary: &CanaryEntry,
        image_path: Option<String>,
        signature: SignatureStatus,
        reason: String,
        suspended_now: bool,
        frozen_children: &mut Vec<u32>,
    ) {
        let pid = event.process_id;
        let tcp_snapshot = list_tcp_connections(Some(pid));

        let mut tcp_killed = 0usize;
        let mut wfp_added = 0usize;
        let mut killswitch_triggered = false;

        if cfg.mode != ResponseMode::DryRun {
            // Заморозка дочерних процессов (защита от многопроцессной эксфильтрации)
            if cfg.freeze_children {
                let snap = ProcessSnapshot::capture();
                for child_pid in snap.descendants(pid) {
                    let child_path = query_process_image_path(child_pid);
                    let child_ct = query_process_creation_time(child_pid);
                    if matches!(
                        self.whitelist
                            .fast_precheck(child_pid, child_ct, child_path.as_deref()),
                        Some(TrustVerdict::ProtectedSystem(_))
                    ) {
                        continue;
                    }
                    if suspend_process(child_pid).is_ok() {
                        frozen_children.push(child_pid);
                    }
                }
            }

            if let Ok(mut frozen) = self.frozen_pids.lock() {
                if suspended_now {
                    frozen.insert(pid);
                }
                for &c in frozen_children.iter() {
                    frozen.insert(c);
                }
            }

            match cfg.mode {
                ResponseMode::DryRun => {}
                ResponseMode::Isolate => {
                    tcp_killed += terminate_process_tcp_connections(pid);
                    for &c in frozen_children.iter() {
                        tcp_killed += terminate_process_tcp_connections(c);
                    }
                    if let Ok(mut wfp_lock) = self.wfp.lock() {
                        if let Some(wfp) = wfp_lock.as_mut() {
                            if let Some(ref img) = image_path {
                                match wfp.block_process_image(img) {
                                    Ok(n) => wfp_added += n,
                                    Err(err) => error!(%err, path = %img, "Ошибка WFP-блока процесса"),
                                }
                            }
                            for &c in frozen_children.iter() {
                                if let Some(child_img) = query_process_image_path(c) {
                                    if let Ok(n) = wfp.block_process_image(&child_img) {
                                        wfp_added += n;
                                    }
                                }
                            }
                        }
                    }
                }
                ResponseMode::KillSwitch => {
                    tcp_killed = terminate_all_tcp_connections(cfg.killswitch_block_loopback);
                    if let Ok(mut wfp_lock) = self.wfp.lock() {
                        if let Some(wfp) = wfp_lock.as_mut() {
                            match wfp.activate_kill_switch(cfg.killswitch_block_loopback) {
                                Ok(n) => {
                                    wfp_added = n;
                                    killswitch_triggered = true;
                                }
                                Err(err) => error!(%err, "Ошибка активации WFP Kill-Switch"),
                            }
                        }
                    }
                }
            }
        }

        let reaction_latency_ms = event.detected_at.elapsed().as_secs_f64() * 1000.0;

        // Хешируем бинарник только если он <= 25 МБ (чтобы не блокировать поток Event Log на 100-МБ файлах)
        let image_sha256 = image_path.as_deref().and_then(|p| {
            let path = Path::new(p);
            let meta = std::fs::metadata(path).ok()?;
            if meta.len() <= 25 * 1024 * 1024 {
                sha256_file(path).ok()
            } else {
                None
            }
        });

        let now = Utc::now();
        let incident_id = format!("inc_{}_{}", now.format("%Y%m%d_%H%M%S_%3f"), pid);

        let snapshot = IncidentSnapshot {
            id: incident_id.clone(),
            timestamp: now,
            mode: cfg.mode,
            canary_id: canary.id.clone(),
            canary_path: canary.path.display().to_string(),
            access_mask: event.access_mask,
            subject_user: event.subject_user.clone(),
            pid,
            frozen_child_pids: frozen_children.clone(),
            image_path: image_path.clone(),
            image_sha256,
            signature,
            verdict_reason: reason,
            process_suspended: suspended_now,
            tcp_connections_killed: tcp_killed,
            wfp_filters_added: wfp_added,
            killswitch_triggered,
            reaction_latency_ms,
            tcp_snapshot,
        };

        error!(
            incident_id = %snapshot.id,
            mode = %cfg.mode,
            pid,
            image = ?image_path,
            canary = %canary.id,
            suspended = suspended_now,
            tcp_killed,
            wfp_added,
            killswitch = killswitch_triggered,
            latency_ms = format!("{:.2}", reaction_latency_ms),
            "ТРЕВОГА: обнаружен доступ к файлу-приманке!"
        );

        if let Err(err) = save_incident(&cfg.incidents_dir(), &snapshot) {
            error!(%err, "Не удалось сохранить форензик-снимок инцидента");
        }

        // Проверяем дедупликацию окон тревоги (не спамить несколькими модальными окнами сразу)
        let dedup_key = image_path
            .as_deref()
            .map(normalize_win_path_str)
            .unwrap_or_else(|| format!("pid:{}", pid));

        let should_show_alert = {
            let now_inst = Instant::now();
            let mut allow = true;
            if let Ok(mut map) = self.alert_cooldown.lock() {
                if let Some(prev) = map.get(&dedup_key) {
                    if now_inst.duration_since(*prev) < Duration::from_secs(60) {
                        allow = false;
                    }
                }
                if allow {
                    map.insert(dedup_key, now_inst);
                }
            }
            if allow {
                // Одновременно открыто не более одного окна тревоги
                self.alert_window_open
                    .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
                    .is_ok()
            } else {
                false
            }
        };

        if should_show_alert {
            let exe_name = image_path
                .as_deref()
                .and_then(|p| p.rsplit('\\').next())
                .unwrap_or("unknown");
            let title = format!("A Better Antivirus — Приманка сработала ({})", canary.id);
            let status_line = if cfg.mode == ResponseMode::DryRun {
                "Режим аудита (dry-run)"
            } else if killswitch_triggered {
                "Процесс заморожен + включен Kill-Switch сети"
            } else if suspended_now {
                "Процесс заморожен, сеть изолирована (WFP)"
            } else if wfp_added > 0 {
                "Процесс успел завершиться; сеть бинарника заблокирована (WFP)"
            } else {
                "Процесс успел завершиться до заморозки"
            };
            let msg = format!(
                "Обнаружен доступ к медовой приманке!\n\n\
                 Приманка: {}\n\
                 Файл: {}\n\
                 Процесс: {} (PID {})\n\
                 Путь: {}\n\
                 Статус: {}\n\
                 Время реакции: {:.2} мс\n\n\
                 Завершить (убить) процесс?\n\
                 [Да] — убить процесс\n\
                 [Нет] — разморозить и вернуть сеть\n\
                 [Отмена] — оставить замороженным",
                canary.id,
                canary.path.display(),
                exe_name,
                pid,
                image_path.as_deref().unwrap_or("<неизвестно>"),
                status_line,
                reaction_latency_ms
            );

            let engine_ref = Arc::clone(self);
            let frozen_children_clone = frozen_children.clone();
            let is_killswitch = killswitch_triggered;
            let open_flag = Arc::clone(&self.alert_window_open);
            prompt_threat_alert_async(title, msg, move |action| {
                open_flag.store(false, Ordering::SeqCst);
                match action {
                    AlertUserAction::KillProcess => {
                        let _ = engine_ref.kill_frozen_pid(pid);
                        for cpid in frozen_children_clone {
                            let _ = engine_ref.kill_frozen_pid(cpid);
                        }
                    }
                    AlertUserAction::ResumeProcess => {
                        let _ = engine_ref.resume_frozen_pid(pid);
                        for cpid in frozen_children_clone {
                            let _ = engine_ref.resume_frozen_pid(cpid);
                        }
                        if is_killswitch {
                            engine_ref.restore_network();
                        }
                    }
                    AlertUserAction::KeepFrozen => {}
                }
            });
        }

        if let Ok(mut list) = self.incidents.lock() {
            list.push(snapshot);
        }
    }

    pub fn set_mode(&self, mode: ResponseMode) {
        if let Ok(mut cfg) = self.config.write() {
            cfg.mode = mode;
            info!(%mode, "Режим реакции обновлен");
        }
    }

    pub fn resume_frozen_pid(&self, pid: u32) -> Result<()> {
        let res = resume_process(pid);
        if let Ok(mut frozen) = self.frozen_pids.lock() {
            frozen.remove(&pid);
        }
        if let Some(img) = query_process_image_path(pid) {
            if let Ok(mut wfp_lock) = self.wfp.lock() {
                if let Some(wfp) = wfp_lock.as_mut() {
                    wfp.unblock_process_image(&img);
                }
            }
        }
        res?;
        info!(pid, "Процесс разморожен и разблокирован по команде пользователя");
        Ok(())
    }

    pub fn kill_frozen_pid(&self, pid: u32) -> Result<()> {
        terminate_process(pid)?;
        if let Ok(mut frozen) = self.frozen_pids.lock() {
            frozen.remove(&pid);
        }
        info!(pid, "Замороженный процесс завершен по команде пользователя");
        Ok(())
    }

    pub fn restore_network(&self) -> usize {
        if let Ok(mut wfp_lock) = self.wfp.lock() {
            if let Some(wfp) = wfp_lock.as_mut() {
                return wfp.restore_all();
            }
        }
        0
    }

    pub fn status(&self) -> EngineStatus {
        let mode = self
            .config
            .read()
            .map(|c| c.mode)
            .unwrap_or(ResponseMode::DryRun);
        let canary_count = self.canary_index.read().map(|i| i.len()).unwrap_or(0);
        let frozen_pids = self
            .frozen_pids
            .lock()
            .map(|s| s.iter().copied().collect())
            .unwrap_or_default();
        let (blocked_apps_count, killswitch_active) = self
            .wfp
            .lock()
            .ok()
            .and_then(|g| g.as_ref().map(|w| (w.blocked_app_count(), w.is_killswitch_active())))
            .unwrap_or((0, false));
        let incidents_count = self.incidents.lock().map(|i| i.len()).unwrap_or(0);

        EngineStatus {
            mode,
            canary_count,
            frozen_pids,
            blocked_apps_count,
            killswitch_active,
            incidents_count,
        }
    }

    pub fn recent_incidents(&self) -> Vec<IncidentSnapshot> {
        self.incidents
            .lock()
            .map(|list| list.clone())
            .unwrap_or_default()
    }
}
