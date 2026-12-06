use std::io::Write;
use std::process::{Command, Stdio};

use anyhow::{bail, Context, Result};

pub(super) fn data_dir_from_args(args: &[String]) -> Option<String> {
    args.iter()
        .position(|arg| arg == "--data-dir")
        .and_then(|i| args.get(i + 1))
        .cloned()
}

pub(super) fn run_elevated(program: &str, args: &[&str], password: &str) -> Result<()> {
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("spawning {program}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        writeln!(stdin, "{password}").context("writing password to sudo stdin")?;
    }
    let output = child
        .wait_with_output()
        .context("waiting for elevated command")?;
    if !output.status.success() {
        bail!("{}", String::from_utf8_lossy(&output.stderr).trim());
    }
    Ok(())
}

pub(super) fn elevated_flag(kind: i32) -> Option<&'static str> {
    match kind {
        1 => Some("--install-ca"),
        2 => Some("--uninstall-ca"),
        3 => Some("--repair-ca"),
        _ => None,
    }
}

pub(super) fn command(exe: &str, data_dir: &str, flag: &str) -> (String, Vec<String>) {
    (
        "sudo".to_string(),
        vec![
            "-S".to_string(),
            exe.to_string(),
            "--data-dir".to_string(),
            data_dir.to_string(),
            flag.to_string(),
        ],
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn data_dir() -> String {
        "/home/uuy/.local/share/hakimi".to_string()
    }

    #[test]
    fn data_dir_argument_wins_over_nothing() {
        let args = vec![
            "--install-ca".to_string(),
            "--data-dir".to_string(),
            "/home/uuy/.local/share/hakimi".to_string(),
        ];
        assert_eq!(
            data_dir_from_args(&args).as_deref(),
            Some("/home/uuy/.local/share/hakimi")
        );
        assert_eq!(data_dir_from_args(&["--install-ca".to_string()]), None);
        assert_eq!(data_dir_from_args(&["--data-dir".to_string()]), None);
    }

    #[test]
    fn install_command_passes_data_dir_explicitly() {
        let (program, args) = command("/opt/hakimi/hakimi-ui", &data_dir(), "--install-ca");
        assert_eq!(program, "sudo");
        assert!(args.contains(&"-S".to_string()));
        assert!(args.contains(&"--data-dir".to_string()));
        assert!(args.contains(&data_dir()));
        assert!(args.contains(&"--install-ca".to_string()));
    }

    #[test]
    fn each_kind_maps_to_its_own_flag() {
        assert_eq!(elevated_flag(1), Some("--install-ca"));
        assert_eq!(elevated_flag(2), Some("--uninstall-ca"));
        assert_eq!(elevated_flag(3), Some("--repair-ca"));
        assert_eq!(elevated_flag(0), None);
        assert_eq!(elevated_flag(9), None);
        let (_, args) = command("/x", "/d", elevated_flag(2).unwrap());
        assert!(args.contains(&"--uninstall-ca".to_string()));
    }

    #[test]
    fn password_goes_to_stdin_and_never_argv() {
        // exit 7 = no password on stdin; exit 8 = password leaked into argv.
        let script = "read line; [ \"$line\" = s3cret ] || exit 7; [ \"$#\" -eq 0 ] || exit 8";
        run_elevated("sh", &["-c", script, "argv0"], "s3cret").unwrap();
    }

    #[test]
    fn a_failing_command_reports_stderr() {
        let script = "echo BOOM >&2; exit 3";
        let err = run_elevated("sh", &["-c", script], "pw").unwrap_err();
        assert!(format!("{err:#}").contains("BOOM"));
    }

    #[test]
    fn a_successful_command_returns_ok() {
        run_elevated("sh", &["-c", "exit 0"], "pw").unwrap();
    }
}
