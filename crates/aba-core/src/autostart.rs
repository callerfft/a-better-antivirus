use crate::canary::DeployProfile;
use crate::config::ResponseMode;
use crate::error::{AbaError, Result};
use crate::sacl;
use std::path::Path;
use std::process::Command;

pub const SCHEDULED_TASK_NAME: &str = "ABetterAntivirusDaemon";

/// Устанавливает задачу в Планировщике заданий Windows (AtLogon, Highest privileges,
/// работа от батареи без ограничения по времени, авто-рестарт при сбое).
pub fn install_autostart(
    daemon_exe: &Path,
    data_dir: &Path,
    mode: ResponseMode,
    profile: DeployProfile,
    start_now: bool,
) -> Result<String> {
    if !sacl::is_elevated() {
        return Err(AbaError::NotElevated);
    }

    let exe_str = ps_escape(&daemon_exe.to_string_lossy());
    let data_str = ps_escape(&data_dir.to_string_lossy());
    let work_dir = daemon_exe
        .parent()
        .map(|p| ps_escape(&p.to_string_lossy()))
        .unwrap_or_else(|| ".".to_string());

    let args = format!(
        "--hidden --mode {} --profile {} --data-dir \"{}\"",
        mode, profile, data_str
    );
    let args_escaped = ps_escape(&args);

    let start_cmd = if start_now {
        format!("Start-ScheduledTask -TaskName '{}';", SCHEDULED_TASK_NAME)
    } else {
        String::new()
    };

    // Используем Register-ScheduledTask, чтобы гарантированно выставить AllowStartIfOnBatteries,
    // DontStopIfGoingOnBatteries и ExecutionTimeLimit = 0 (бесконечно).
    let ps_script = format!(
        "$ErrorActionPreference = 'Stop'; \
         $action = New-ScheduledTaskAction -Execute '{exe}' -Argument '{args}' -WorkingDirectory '{wd}'; \
         $trigger = New-ScheduledTaskTrigger -AtLogOn -User $env:USERNAME; \
         $principal = New-ScheduledTaskPrincipal -UserId \"$env:USERDOMAIN\\$env:USERNAME\" -LogonType Interactive -RunLevel Highest; \
         $settings = New-ScheduledTaskSettingsSet \
           -AllowStartIfOnBatteries \
           -DontStopIfGoingOnBatteries \
           -ExecutionTimeLimit ([TimeSpan]::Zero) \
           -RestartCount 3 \
           -RestartInterval (New-TimeSpan -Minutes 1) \
           -MultipleInstances IgnoreNew \
           -Hidden; \
         Register-ScheduledTask -TaskName '{name}' -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force | Out-Null; \
         {start_cmd} \
         Write-Output 'OK'",
        exe = exe_str,
        args = args_escaped,
        wd = work_dir,
        name = SCHEDULED_TASK_NAME,
        start_cmd = start_cmd
    );

    let output = Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", &ps_script])
        .output()?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        return Err(AbaError::Config(format!(
            "Не удалось зарегистрировать задачу автозагрузки: {} {}",
            stdout.trim(),
            stderr.trim()
        )));
    }

    Ok(format!(
        "Задача '{}' установлена (AtLogon, Highest, батарея разрешена, режим={}, профиль={})",
        SCHEDULED_TASK_NAME, mode, profile
    ))
}

/// Удаляет задачу автозагрузки из Планировщика заданий Windows (предварительно останавливая её).
pub fn uninstall_autostart() -> Result<String> {
    if !sacl::is_elevated() {
        return Err(AbaError::NotElevated);
    }

    let ps_script = format!(
        "$ErrorActionPreference = 'SilentlyContinue'; \
         Stop-ScheduledTask -TaskName '{name}'; \
         Unregister-ScheduledTask -TaskName '{name}' -Confirm:$false; \
         Write-Output 'OK'",
        name = SCHEDULED_TASK_NAME
    );

    let output = Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", &ps_script])
        .output()?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(AbaError::Config(format!(
            "Не удалось удалить задачу автозагрузки: {}",
            stderr.trim()
        )));
    }

    Ok(format!("Задача '{}' удалена из автозагрузки", SCHEDULED_TASK_NAME))
}

/// Проверяет статус задачи автозагрузки (работает даже без прав администратора).
pub fn autostart_status() -> Result<String> {
    let ps_script = format!(
        "$t = Get-ScheduledTask -TaskName '{name}' -ErrorAction SilentlyContinue; \
         if ($null -eq $t) {{ Write-Output 'NOT_INSTALLED' }} \
         else {{ Write-Output (\"INSTALLED | State=\" + $t.State + \" | Execute=\" + $t.Actions[0].Execute + \" \" + $t.Actions[0].Arguments) }}",
        name = SCHEDULED_TASK_NAME
    );

    let output = Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", &ps_script])
        .output()?;

    let out = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if out.is_empty() || out == "NOT_INSTALLED" {
        Ok("Автозагрузка НЕ установлена".to_string())
    } else {
        Ok(out)
    }
}

fn ps_escape(s: &str) -> String {
    s.replace('\'', "''")
}
