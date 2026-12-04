; Belay NSIS installer hooks (wired via tauri.conf.json > bundle.windows.nsis.installerHooks).
;
; NSIS_HOOK_PREINSTALL runs BEFORE the installer overwrites the app files. Belay
; runs a resident daemon (the belay.exe sidecar, and optionally the "Belay" boot
; service). A running belay.exe LOCKS the file, so on an update the copy fails with
; "Error opening file for writing: ...\Belay\belay.exe". Tauri already closes the
; main app window (Belay.exe) but does NOT know about the sidecar daemon, so stop
; it here first.
;
; Everything is best-effort: a not-installed service / not-running process is the
; normal fresh-install case, not an error. `sc stop` needs admin and no-ops when
; the per-user installer isn't elevated - the taskkill still frees the user-owned
; belay.exe that actually locks the per-user install path.
!macro NSIS_HOOK_PREINSTALL
  nsExec::Exec 'sc.exe stop Belay'
  Pop $0
  nsExec::Exec 'taskkill /F /T /IM belay.exe'
  Pop $0
  ; The Belay Router runs as belay-router.exe (installed next to belay.exe)
  ; and locks that file the same way.
  nsExec::Exec 'taskkill /F /T /IM belay-router.exe'
  Pop $0
  ; Every router and every supervisor is now stopped. If machine-wide routing was armed,
  ; Claude Code's managed settings still point it at a router that is gone, and they would
  ; stay that way if this install were cancelled or failed while copying files. Remove
  ; Belay's file now (the one file Belay owns there; the service that could write it again
  ; was stopped above). Claude Code then connects directly, uninspected, until
  ; POSTINSTALL writes the file again and the new router answers. The switch stays as an
  ; administrator left it.
  Delete "$PROGRAMFILES64\ClaudeCode\managed-settings.d\50-belay-router.json"
  Sleep 800
!macroend

; NSIS_HOOK_POSTINSTALL runs AFTER the app files land. Belay now installs
; per-machine (elevated), so we use that one-time admin to (1) pre-create the
; shared data dir with a permissive ACL and (2) register the LocalSystem service
; so protection is active from install. Best-effort: nsExec failures must NOT
; fail the install - the app is fully usable without the service.
;
; The ACL grant is load-bearing. The service's daemon runs as LocalSystem and
; creates C:\ProgramData\Belay; without granting the interactive user write
; access, user-context agent hooks could not append audit.ndjson and cooperative-
; agent telemetry would silently stop (the empty-dashboard symptom). Granting
; Authenticated Users (SID S-1-5-11) Modify, inheritable (OI)(CI), lets either
; SYSTEM or the logged-in user write the audit log.
!macro NSIS_HOOK_POSTINSTALL
  ReadEnvStr $0 ProgramData
  CreateDirectory "$0\Belay"
  nsExec::Exec 'icacls "$0\Belay" /grant "*S-1-5-11:(OI)(CI)M"'
  Pop $1
  ; Machine-wide routing ("Route Claude Code through Belay"), on by default: Claude Code's
  ; managed settings, the router's start entry for every account, and the switch. An
  ; administrator's earlier "off" is kept (--default), so is an earlier port. Nothing written
  ; here can stop a prompt: the settings are made binding by the service, and only once a
  ; router answers. Before the service starts, so it finds the switch set.
  nsExec::Exec '"$INSTDIR\belay-router.exe" router protect enable --default'
  Pop $1
  nsExec::Exec '"$INSTDIR\belay.exe" install-service --enable --wait-socket 0 --repoint-hook false --exec-path "$INSTDIR\belay.exe"'
  Pop $1
  ; Run the logon entries now, as the signed-in account (never elevated): the start entry
  ; for every account that `protect enable` just set, and the account's own if it has any.
  ; Without this a fresh install would not be routed until the app is opened or the account
  ; signs in again. With routing left off there is no start entry and nothing is started.
  nsis_tauri_utils::RunAsUser "$INSTDIR\belay-router.exe" "router autostart resume"
!macroend

; NSIS_HOOK_PREUNINSTALL runs before the uninstaller removes the app files, while the
; programs that undo the install are still there. An update runs the uninstaller too
; (/UPDATE): then everything stays, and the new installer's hooks above take over.
;
; Order matters. Machine-wide routing goes first: once Claude Code's managed settings file
; is gone, Claude Code is not pointed at a router that is about to be removed. Then what
; this account's own settings hold, the logon entries, and the service. Best-effort like
; the rest: a step with nothing to remove is the normal case.
;
; What it cannot reach: the settings of other accounts on this machine. Their own copies
; were removed when they signed in while machine-wide routing was armed (the machine's
; settings replace them); one that was never signed in since keeps its `router install`
; entries, and `belay router uninstall` cannot run any more. README, "Uninstalling".
!macro NSIS_HOOK_PREUNINSTALL
  ${If} $UpdateMode <> 1
    nsExec::Exec '"$INSTDIR\belay-router.exe" router protect disable --purge'
    Pop $0
    nsExec::Exec '"$INSTDIR\belay-router.exe" router uninstall --agent claude-code'
    Pop $0
    nsExec::Exec '"$INSTDIR\belay-router.exe" router uninstall --agent claude-code --hooks'
    Pop $0
    nsExec::Exec '"$INSTDIR\belay-router.exe" router uninstall --agent codex'
    Pop $0
    nsExec::Exec '"$INSTDIR\belay-router.exe" router autostart disable'
    Pop $0
    nsExec::Exec '"$INSTDIR\belay.exe" install-service --uninstall'
    Pop $0
  ${EndIf}
  nsExec::Exec 'taskkill /F /T /IM belay.exe'
  Pop $0
  nsExec::Exec 'taskkill /F /T /IM belay-router.exe'
  Pop $0
  ; With every router stopped, Belay's managed settings file must not be left pointing
  ; Claude Code at one: on an update the new installer writes it again, and on an uninstall
  ; `protect disable --purge` above has normally removed it already. This also covers the
  ; case where that command could not run.
  Delete "$PROGRAMFILES64\ClaudeCode\managed-settings.d\50-belay-router.json"
  ${If} $UpdateMode <> 1
    RMDir "$PROGRAMFILES64\ClaudeCode\managed-settings.d"
    RMDir "$PROGRAMFILES64\ClaudeCode"
  ${EndIf}
  Sleep 800
!macroend
