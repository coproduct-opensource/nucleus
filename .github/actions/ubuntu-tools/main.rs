//! Keep unrelated third-party repositories out of both apt invocations.
//! Never accept package names or apt options from workflow input.
use std::{env, path::Path, process::Command};

const ARCHIVE: &str = "/etc/apt/sources.list.d/ubuntu.sources";

fn packages(profile: &str) -> Option<&'static [&'static str]> {
    match profile {
        "musl" => Some(&["musl-tools"]),
        "podlist" => Some(&["musl-tools", "e2fsprogs"]),
        "boot" => Some(&["musl-tools", "e2fsprogs", "swtpm"]),
        "tpm" => Some(&["swtpm", "tpm2-tools", "xxd"]),
        _ => None,
    }
}

fn apt() -> Command {
    let mut cmd = Command::new("sudo");
    cmd.args([
        "apt-get",
        "-o",
        &format!("Dir::Etc::sourcelist={ARCHIVE}"),
        "-o",
        "Dir::Etc::sourceparts=-",
    ]);
    cmd
}

fn main() -> std::io::Result<()> {
    let profile = env::args().nth(1).expect("missing Ubuntu tool profile");
    let required = packages(&profile).expect("unknown Ubuntu tool profile");
    let installed = Command::new("dpkg-query")
        .args(["-W", "-f=${db:Status-Status}\\n"])
        .args(required)
        .output()?;
    if installed.status.success()
        && installed.stdout == "installed\n".repeat(required.len()).as_bytes()
    {
        println!("Ubuntu tools already installed for {profile}");
    } else {
        assert!(
            Path::new(ARCHIVE).is_file(),
            "missing Ubuntu archive configuration"
        );
        assert!(
            apt()
                .args(["update", "--error-on=any", "-qq"])
                .status()?
                .success(),
            "Ubuntu archive refresh failed"
        );
        let mut install = apt();
        if profile == "musl" {
            install.arg("--no-install-recommends");
        }
        assert!(
            install
                .args(["install", "-y", "-qq"])
                .args(required)
                .status()?
                .success(),
            "Ubuntu package installation failed"
        );
    }
    // A package database entry alone cannot prove the tool is usable.
    for package in required {
        let tool = match *package {
            "musl-tools" => "x86_64-linux-musl-gcc",
            "e2fsprogs" => "mke2fs",
            "tpm2-tools" => "tpm2_startup",
            other => other,
        };
        assert!(
            Command::new("which").arg(tool).status()?.success(),
            "missing {tool}"
        );
    }
    Ok(())
}
