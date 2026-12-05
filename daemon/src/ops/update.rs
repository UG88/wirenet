use crate::net::sys::{resolve_bin, run_output};
use anyhow::{bail, Context, Result};
use std::process::Command;

pub struct UpdateManager;

impl UpdateManager {
    pub fn check_update() -> Result<()> {
        println!("==========================================================");
        println!(" Checking for WireNet Updates");
        println!("==========================================================");
        println!(" Installed Version : v{}", env!("CARGO_PKG_VERSION"));
        println!(" Upstream Repo     : https://github.com/UG88/wirenet");

        let out = run_output(
            "git",
            &["ls-remote", "https://github.com/UG88/wirenet.git", "HEAD"],
        )?;
        if out.status.success() {
            let s = String::from_utf8_lossy(&out.stdout);
            if let Some(hash) = s.split_whitespace().next() {
                println!(" Latest Remote SHA : {}", &hash[..8.min(hash.len())]);
            }
        } else {
            println!(
                " Remote lookup failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
        println!("==========================================================");
        Ok(())
    }

    pub fn self_update() -> Result<()> {
        println!("==========================================================");
        println!(" WireNet Safe Self-Updater");
        println!("==========================================================");

        let tmp_dir = std::env::temp_dir().join(format!(
            "wirenet_update_{}",
            crate::net::sys::random_hex(12)
        ));
        {
            let mut builder = std::fs::DirBuilder::new();
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            builder
                .create(&tmp_dir)
                .with_context(|| format!("creating private update dir {}", tmp_dir.display()))?;
        }

        println!("[1/4] Cloning upstream source...");
        let clone_out = Command::new(resolve_bin("git"))
            .args([
                "clone",
                "--depth",
                "1",
                "https://github.com/UG88/wirenet.git",
                &tmp_dir.to_string_lossy(),
            ])
            .output()
            .context("running git clone")?;

        if !clone_out.status.success() {
            let _ = std::fs::remove_dir_all(&tmp_dir);
            bail!(
                "git clone failed: {}",
                String::from_utf8_lossy(&clone_out.stderr).trim()
            );
        }

        println!("[2/4] Building and running unit tests...");
        let cargo_bin = cargo_bin_path();
        let daemon_dir = tmp_dir.join("daemon");
        let test_status = Command::new(&cargo_bin)
            .args(["test", "--locked"])
            .current_dir(&daemon_dir)
            .status()
            .context("running cargo test")?;
        if !test_status.success() {
            let _ = std::fs::remove_dir_all(&tmp_dir);
            bail!("cargo test failed; aborting binary replacement");
        }

        let build_status = Command::new(&cargo_bin)
            .args(["build", "--release", "--locked"])
            .current_dir(&daemon_dir)
            .status()
            .context("running cargo build --release")?;
        if !build_status.success() {
            let _ = std::fs::remove_dir_all(&tmp_dir);
            bail!("cargo build --release failed");
        }

        println!("[3/4] Installing binaries to /usr/local/bin...");
        let rel_dir = daemon_dir.join("target/release");
        install_bin(&rel_dir.join("wirenet"), "/usr/local/bin/wirenet")?;
        install_bin(&rel_dir.join("wirenet-node"), "/usr/local/bin/wirenet-node")?;

        println!("[4/4] Restarting active WireNet services...");
        for svc in [
            "wirenet-gateway.service",
            "wirenet-node.service",
            "wirenet-dashboard.service",
        ] {
            if run_output("systemctl", &["is-active", "--quiet", svc])
                .map(|o| o.status.success())
                .unwrap_or(false)
            {
                let _ = run_output("systemctl", &["restart", svc]);
            }
        }

        let _ = std::fs::remove_dir_all(&tmp_dir);
        println!(" [✓] WireNet updated cleanly.");
        println!("==========================================================");
        Ok(())
    }
}

fn install_bin(src: &std::path::Path, dst: &str) -> Result<()> {
    if src.exists() {
        std::fs::copy(src, dst).with_context(|| format!("copying {} to {dst}", src.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(dst, std::fs::Permissions::from_mode(0o755))?;
        }
    }
    Ok(())
}

fn cargo_bin_path() -> String {
    if let Ok(h) = std::env::var("HOME") {
        let p = format!("{h}/.cargo/bin/cargo");
        if std::path::Path::new(&p).is_file() {
            return p;
        }
    }
    resolve_bin("cargo").to_string_lossy().to_string()
}
