use std::net::SocketAddr;

use anyhow::{bail, Result};
use clap::Subcommand;
use hakimi_core::pac;
use hakimi_core::runtime::HakimiRuntime;
use hakimi_core::system_proxy::{SystemProxyManager, SystemProxyStatus};

use crate::control;
use crate::output::Output;

#[derive(Subcommand)]
pub enum SystemProxyArgs {
    /// Take over GNOME's PAC setting (explicit opt-in, Linux only).
    Apply,
    /// Restore the GNOME proxy setting captured before apply.
    Restore,
    /// Show the current GNOME proxy setting.
    Status,
}

pub async fn run(runtime: &HakimiRuntime, args: SystemProxyArgs, out: Output) -> Result<()> {
    if !cfg!(target_os = "linux") {
        bail!("`system-proxy` 仅在 Linux/GNOME 上可用");
    }
    let manager = SystemProxyManager::new(runtime.paths().system_proxy_manual_state_file());
    match args {
        SystemProxyArgs::Apply => {
            let config = runtime.config().snapshot();
            if config.proxy.mode == hakimi_core::config::ProxyMode::Off {
                bail!("proxy.mode = off，没有本地代理可指向；先启用代理");
            }
            let addr = SocketAddr::new(config.proxy.bind, config.proxy.port);
            let script = control::live_pac(runtime)
                .await
                .unwrap_or_else(|| pac::generate(&config, addr, false));
            let url = pac::versioned_url(addr, &script);
            let status = manager.apply_pac(&url)?;
            report(out, &status)?;
            if !out.is_json() {
                if status.applied {
                    println!("浏览器与 GNOME 应用现在走 PAC；命令行程序仍用 `hakimi env`");
                } else {
                    eprintln!("提示：确认已启动 `hakimi serve`，且当前在 GNOME 图形会话中");
                }
            }
        }
        SystemProxyArgs::Restore => {
            let restored = manager.restore()?;
            if out.is_json() {
                out.json(&serde_json::json!({ "restored": restored }))?;
            } else if restored {
                println!("已恢复接管前的 GNOME 代理设置");
            } else {
                println!("没有需要恢复的系统代理快照");
            }
        }
        SystemProxyArgs::Status => {
            let status = manager.status(None, None)?;
            report(out, &status)?;
        }
    }
    Ok(())
}

fn report(out: Output, status: &SystemProxyStatus) -> Result<()> {
    if out.is_json() {
        return out.json(status);
    }
    if let Some(current) = &status.current {
        out.field("current", current);
    } else {
        out.field("current", "none");
    }
    if let Some(error) = &status.error {
        out.field("error", error);
    }
    Ok(())
}
