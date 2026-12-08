# A Better Antivirus (ABA) — Honeypot & Tripwire Engine

Легковесная user-space система активной защиты для Windows на Rust.
Подробное техническое задание и разбор рисков: [docs/SPEC.md](docs/SPEC.md).

## Компоненты

- `aba-core` — ядро: генератор приманок, SACL-аудит, real-time подписка на Event ID 4663 (`EvtRenderEventValues`), `NtSuspendProcess`, `WinVerifyTrust`, `SetTcpEntry` + динамический WFP (`FWPM_SESSION_FLAG_DYNAMIC`), форензика.
- `aba-daemon` — фоновый движок защиты (запускать от имени Администратора).
- `aba-cli` — управление приманками, инцидентами, замороженными процессами и восстановлением сети.
- `aba-sim` — безопасный полигон-симулятор инфостилера и локальный mock-сервер.

## Быстрый старт (тест в безопасной песочнице)

### 1. Сборка
```powershell
cargo build --release
```

### 2. Запуск демона (PowerShell от имени Администратора)
По умолчанию (`--profile all`) демон разворачивает **боевые приманки** в стандартных путях неустановленных браузеров, криптокошельков и облачных клиентов (не трогая реально установленные программы) + песочницу для тестов.

Режим точечной изоляции процесса (`isolate`, по умолчанию):
```powershell
.\target\release\aba-daemon.exe --mode isolate
```
Или режим глобального Kill-Switch (сброс всех внешних подключений и блок сети до `network-restore` / выхода):
```powershell
.\target\release\aba-daemon.exe --mode killswitch
```
*Профили:* `--profile real` (только боевые пути), `--profile sandbox` (только песочница), `--profile all` (оба).
*Безопасность:* WFP-сессия открывается с флагом `FWPM_SESSION_FLAG_DYNAMIC` — при выходе из демона (Ctrl+C), его падении или перезагрузке Windows все фильтры удаляются автоматически.

### 3. Проверка на симуляторе (в двух отдельных терминалах)
Терминал A (mock C2-сервер):
```powershell
.\target\release\aba-sim.exe mock-server
```
Терминал B (фейковый инфостилер, атакующий приманку в песочнице):
```powershell
.\target\release\aba-sim.exe stealer --target ".\data\sandbox_canaries\00_Wallets\00_seed_backup_recovery.txt"
```

### 4. Управление через CLI и автозагрузка
```powershell
.\target\release\aba-cli.exe list
.\target\release\aba-cli.exe status
.\target\release\aba-cli.exe incidents
.\target\release\aba-cli.exe kill <PID>
.\target\release\aba-cli.exe resume <PID>
.\target\release\aba-cli.exe network-restore
.\target\release\aba-cli.exe test-notify
.\target\release\aba-cli.exe cleanup

# Автозагрузка через Планировщик заданий Windows (запускать от Администратора):
.\target\release\aba-cli.exe autostart install --mode isolate
.\target\release\aba-cli.exe autostart status
.\target\release\aba-cli.exe autostart uninstall
```
