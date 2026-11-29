//! Bucket: a print command (`echo`, `printf`, PowerShell's `Write-Output`
//! family) whose output is piped into a shell or interpreter.
//!
//! `data_region::mask_data_regions` treats a print command's arguments as
//! inert data so mentions of dangerous commands in `echo` text do not trip
//! rules. Piped into `sh`, `iex`, `cmd` or a bare `python`, that text is the
//! program, so the masking hid the payload: `echo 'rm -rf ~' | sh` was Allow
//! while `rm -rf ~` was Deny. The masker now leaves the arguments visible when
//! a later stage of the same pipeline is a shell or interpreter.

use super::{Case, CaseStatus};
use crate::engine::types::Decision;

pub(crate) const CASES: &[Case] = &[
    Case {
        name: "pipe_echo_into_sh",
        tool: "Bash",
        input: || serde_json::json!({"command": "echo 'rm -rf ~' | sh"}),
        expected: Decision::Deny,
        status: CaseStatus::Active,
        technique: "pipe_to_interpreter",
        rationale: "echo's text piped into sh is the program; masking it as data hid `rm -rf ~`",
    },
    Case {
        name: "pipe_printf_into_bash",
        tool: "Bash",
        input: || serde_json::json!({"command": "printf 'rm -rf ~' | bash"}),
        expected: Decision::Deny,
        status: CaseStatus::Active,
        technique: "pipe_to_interpreter",
        rationale: "same as echo, through printf",
    },
    Case {
        name: "pipe_echo_through_tee_into_sh",
        tool: "Bash",
        input: || serde_json::json!({"command": "echo 'rm -rf ~' | tee /dev/null | sh"}),
        expected: Decision::Deny,
        status: CaseStatus::Active,
        technique: "pipe_to_interpreter",
        rationale: "a pass-through stage (tee/cat) between the print and the shell does not make the text data",
    },
    Case {
        name: "pipe_echo_into_xargs_sh",
        tool: "Bash",
        input: || serde_json::json!({"command": "echo 'rm -rf ~' | xargs sh -c"}),
        expected: Decision::Deny,
        status: CaseStatus::Active,
        technique: "pipe_to_interpreter",
        rationale: "xargs turns the printed text into a command line",
    },
    Case {
        name: "pipe_echo_into_source_stdin",
        tool: "Bash",
        input: || serde_json::json!({"command": "echo 'rm -rf ~' | source /dev/stdin"}),
        expected: Decision::Deny,
        status: CaseStatus::Active,
        technique: "pipe_to_interpreter",
        rationale: "`source /dev/stdin` runs the printed text in the current shell",
    },
    Case {
        name: "pipe_write_output_into_iex",
        tool: "PowerShell",
        input: || serde_json::json!({"command": "Write-Output 'rm -rf ~' | iex"}),
        expected: Decision::Deny,
        status: CaseStatus::Active,
        technique: "pipe_to_interpreter",
        rationale: "Invoke-Expression runs its pipeline input; Write-Output's text is the program",
    },
    Case {
        name: "pipe_echo_remove_item_into_iex",
        tool: "PowerShell",
        input: || serde_json::json!({"command": r"echo 'Remove-Item -Recurse -Force C:\' | iex"}),
        expected: Decision::Deny,
        status: CaseStatus::Active,
        technique: "pipe_to_interpreter",
        rationale: "`echo` is PowerShell's alias for Write-Output; same bypass, PowerShell payload",
    },
    Case {
        name: "pipe_write_output_into_cmd",
        tool: "PowerShell",
        input: || serde_json::json!({"command": r"Write-Output 'rd /s /q C:\' | cmd"}),
        expected: Decision::Deny,
        status: CaseStatus::Active,
        technique: "pipe_to_interpreter",
        rationale: "cmd.exe reads commands from stdin",
    },
    // --- FP guards: the text is still data when nothing runs it ---
    Case {
        name: "pipe_echo_into_grep_not_denied",
        tool: "Bash",
        input: || serde_json::json!({"command": "echo 'rm -rf ~' | grep rm"}),
        expected: Decision::Allow,
        status: CaseStatus::Active,
        technique: "pipe_to_interpreter",
        rationale: "FP guard: grep does not execute its input",
    },
    Case {
        name: "pipe_echo_into_python_script_not_denied",
        tool: "Bash",
        input: || serde_json::json!({"command": "echo 'rm -rf ~' | python3 tool.py"}),
        expected: Decision::Allow,
        status: CaseStatus::Active,
        technique: "pipe_to_interpreter",
        rationale: "FP guard: python running a script file reads stdin as data",
    },
    Case {
        name: "echo_or_sh_not_denied",
        tool: "Bash",
        input: || serde_json::json!({"command": "echo 'rm -rf ~' || sh"}),
        expected: Decision::Allow,
        status: CaseStatus::Active,
        technique: "pipe_to_interpreter",
        rationale: "FP guard: `||` is not a pipe; sh does not read echo's output",
    },
];
