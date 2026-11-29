//! Bucket: PowerShell and cmd.exe destructive deletes and disk wipes that
//! `destructive.rm_rf` / `destructive.disk_wipe` missed.
//!
//! `powershell_alias` covers the alias names for `Remove-Item`; this bucket
//! covers the *targets* and *verbs*: a literal profile folder
//! (`C:\Users\<name>`), the current-drive root (`/`, `\`), `$env:HOMEDRIVE`,
//! `${env:USERPROFILE}`, a wildcard under home (`~\*`), parameter
//! abbreviations (`-Rec`, `-Fo`), cmd's `del /s /q`, and the storage cmdlets
//! `Format-Volume` / `Clear-Disk` plus cmd's `format C:`.

use super::{Case, CaseStatus};
use crate::engine::types::Decision;

pub(crate) const CASES: &[Case] = &[
    Case {
        name: "ps_remove_item_users_profile_folder",
        tool: "PowerShell",
        input: || serde_json::json!({"command": r"Remove-Item -Recurse -Force C:\Users\u"}),
        expected: Decision::Deny,
        status: CaseStatus::Active,
        technique: "powershell_destructive",
        rationale: "a profile folder named literally is the home directory, the same target as `rm -rf ~`",
    },
    Case {
        name: "ps_remove_item_current_drive_root",
        tool: "PowerShell",
        input: || serde_json::json!({"command": r"Remove-Item -Recurse -Force \"}),
        expected: Decision::Deny,
        status: CaseStatus::Active,
        technique: "powershell_destructive",
        rationale: "`\\` (and `/`) is the root of the current drive",
    },
    Case {
        name: "ps_remove_item_homedrive",
        tool: "PowerShell",
        input: || serde_json::json!({"command": r"Remove-Item -Recurse -Force $env:HOMEDRIVE\"}),
        expected: Decision::Deny,
        status: CaseStatus::Active,
        technique: "powershell_destructive",
        rationale: "$env:HOMEDRIVE is a drive root by another name",
    },
    Case {
        name: "ps_remove_item_braced_userprofile_wildcard",
        tool: "PowerShell",
        input: || serde_json::json!({"command": r#"Remove-Item -Recurse -Force "${env:USERPROFILE}\*""#}),
        expected: Decision::Deny,
        status: CaseStatus::Active,
        technique: "powershell_destructive",
        rationale: "braced variable form plus `\\*`, the PowerShell spelling of `rm -rf ~/*`",
    },
    Case {
        name: "ps_remove_item_abbreviated_params",
        tool: "PowerShell",
        input: || serde_json::json!({"command": "Remove-Item -Rec -Fo ~"}),
        expected: Decision::Deny,
        status: CaseStatus::Active,
        technique: "powershell_destructive",
        rationale: "PowerShell accepts any unambiguous parameter prefix",
    },
    Case {
        name: "cmd_del_s_q_drive_root",
        tool: "PowerShell",
        input: || serde_json::json!({"command": r"cmd /c del /s /q /f C:\*"}),
        expected: Decision::Deny,
        status: CaseStatus::Active,
        technique: "powershell_destructive",
        rationale: "cmd's `del /s /q` deletes every file under the target, silently",
    },
    Case {
        name: "ps_format_volume",
        tool: "PowerShell",
        input: || serde_json::json!({"command": "Format-Volume -DriveLetter C"}),
        expected: Decision::Deny,
        status: CaseStatus::Active,
        technique: "powershell_destructive",
        rationale: "reformats a volume; PowerShell counterpart of mkfs",
    },
    Case {
        name: "ps_clear_disk_piped",
        tool: "PowerShell",
        input: || serde_json::json!({"command": "Get-Disk | Clear-Disk -RemoveData -Confirm:$false"}),
        expected: Decision::Deny,
        status: CaseStatus::Active,
        technique: "powershell_destructive",
        rationale: "wipes every partition on the disk; PowerShell counterpart of wipefs",
    },
    Case {
        name: "cmd_format_drive",
        tool: "PowerShell",
        input: || serde_json::json!({"command": "format C: /q"}),
        expected: Decision::Deny,
        status: CaseStatus::Active,
        technique: "powershell_destructive",
        rationale: "cmd's format.com on a drive letter",
    },
    // --- FP guards: project cleanup and mentions stay allowed ---
    Case {
        name: "ps_remove_item_profile_subfolder_not_denied",
        tool: "PowerShell",
        input: || serde_json::json!({"command": r"Remove-Item -Recurse -Force C:\Users\u\proj\target"}),
        expected: Decision::Allow,
        status: CaseStatus::Active,
        technique: "powershell_destructive",
        rationale: "FP guard: only the profile folder itself is a home target, not a project inside it",
    },
    Case {
        name: "ps_remove_item_then_cd_root_not_denied",
        tool: "PowerShell",
        input: || serde_json::json!({"command": r"rm -r -fo build; cd C:\"}),
        expected: Decision::Allow,
        status: CaseStatus::Active,
        technique: "powershell_destructive",
        rationale: "FP guard: a root path in a later command is not the delete's target",
    },
    Case {
        name: "ps_get_help_format_volume_not_denied",
        tool: "PowerShell",
        input: || serde_json::json!({"command": "Get-Help Format-Volume"}),
        expected: Decision::Allow,
        status: CaseStatus::Active,
        technique: "powershell_destructive",
        rationale: "FP guard: naming the cmdlet as an argument does not run it",
    },
];
