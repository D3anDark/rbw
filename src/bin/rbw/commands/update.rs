use std::{io::IsTerminal as _, os::unix::process::CommandExt as _};

use anyhow::Context as _;
use sha2::Digest as _;

// "aarch64-apple-darwin" for rbw_1.17.0_aarch64-apple-darwin.tar.gz. Only
// build.yaml sets it, so local and cargo install builds never replace themselves.
const TARGET: Option<&str> = option_env!("RBW_UPDATE_TARGET");
const RELEASES: &str = "https://github.com/D3anDark/rbw/releases";
const CURRENT: &str = env!("CARGO_PKG_VERSION");
const CHECK_INTERVAL: std::time::Duration =
    std::time::Duration::from_secs(24 * 60 * 60);
const DOWNLOAD_TIMEOUT: std::time::Duration =
    std::time::Duration::from_secs(5 * 60);

pub fn run() -> anyhow::Result<()> {
    let target = TARGET.with_context(|| {
        format!(
            "this build cannot update itself, install the new version \
             the way you installed this one, or from {RELEASES}"
        )
    })?;
    let dir = install_dir()?;
    let http = reqwest::blocking::Client::builder()
        .https_only(true)
        .timeout(DOWNLOAD_TIMEOUT)
        .build()?;

    let sums = http
        .get(format!("{RELEASES}/latest/download/SHA256SUMS"))
        .send()?
        .error_for_status()?
        .text()?;
    let (version, sha256) = find_archive(&sums, target)?;
    if parse_version(version)? <= parse_version(CURRENT)? {
        println!("rbw {CURRENT} is up to date");
        return Ok(());
    }

    let archive = http
        .get(format!(
            "{RELEASES}/download/v{version}/rbw_{version}_{target}.tar.gz"
        ))
        .send()?
        .error_for_status()?
        .bytes()?;
    install(&archive, sha256, &dir)?;
    println!("updated rbw {CURRENT} to {version}");

    Ok(())
}

pub fn run_in_background() {
    if TARGET.is_none()
        || std::env::var_os("RBW_DISABLE_AUTOUPDATER").is_some()
        || !std::io::stderr().is_terminal()
    {
        return;
    }
    if let Err(e) = spawn_if_due() {
        log::debug!("failed to start the updater: {e:#}");
    }
}

fn spawn_if_due() -> anyhow::Result<()> {
    // every run writes its result here, so the mtime is the last check
    let log_file = rbw::dirs::update_log_file();
    let checked_recently = std::fs::metadata(&log_file)
        .and_then(|metadata| metadata.modified())
        .is_ok_and(|time| {
            time.elapsed().is_ok_and(|age| age < CHECK_INTERVAL)
        });
    if checked_recently {
        return Ok(());
    }

    rbw::dirs::make_all()?;
    let log = std::fs::File::create(log_file)?;
    std::process::Command::new(std::env::current_exe()?)
        .arg("update")
        .stdin(std::process::Stdio::null())
        .stdout(log.try_clone()?)
        .stderr(log)
        // Ctrl-C in the terminal must not stop it halfway
        .process_group(0)
        .spawn()?;

    Ok(())
}

fn install_dir() -> anyhow::Result<std::path::PathBuf> {
    let exe = std::env::current_exe()?.canonicalize()?;
    let dir = exe.parent().context("rbw has no parent directory")?;
    anyhow::ensure!(
        dir != std::path::Path::new("/usr/bin"),
        "rbw was installed as a system package, install the new package \
         from {RELEASES}"
    );
    anyhow::ensure!(
        dir.join("rbw-agent").exists(),
        "rbw-agent is not in {}, so both cannot be updated together",
        dir.display()
    );
    Ok(dir.to_path_buf())
}

fn find_archive<'a>(
    sums: &'a str,
    target: &str,
) -> anyhow::Result<(&'a str, &'a str)> {
    let suffix = format!("_{target}.tar.gz");
    for line in sums.lines() {
        let Some((sha256, name)) = line.split_once("  ") else {
            continue;
        };
        if let Some(version) = name
            .strip_prefix("rbw_")
            .and_then(|name| name.strip_suffix(&suffix))
        {
            return Ok((version, sha256));
        }
    }
    anyhow::bail!("the latest release has no archive for {target}")
}

fn parse_version(version: &str) -> anyhow::Result<Vec<u64>> {
    version
        .split('.')
        .map(str::parse)
        .collect::<Result<_, _>>()
        .with_context(|| format!("invalid version {version}"))
}

fn install(
    archive: &[u8],
    sha256: &str,
    dir: &std::path::Path,
) -> anyhow::Result<()> {
    let actual = format!("{:x}", sha2::Sha256::digest(archive));
    anyhow::ensure!(
        actual == sha256,
        "the download has checksum {actual}, expected {sha256}"
    );

    // inside dir, because a rename is atomic only within one filesystem
    let staging = tempfile::tempdir_in(dir)
        .with_context(|| format!("cannot write to {}", dir.display()))?;
    let archive_file = staging.path().join("rbw.tar.gz");
    std::fs::write(&archive_file, archive)?;
    let status = std::process::Command::new("tar")
        // o: under sudo, tar would give the files to the CI runner's uid
        .arg("-xozf")
        .arg(&archive_file)
        .arg("-C")
        .arg(staging.path())
        .args(["rbw", "rbw-agent"])
        .status()
        .context("failed to run tar")?;
    anyhow::ensure!(status.success(), "failed to unpack: tar {status}");

    for name in ["rbw-agent", "rbw"] {
        std::fs::rename(staging.path().join(name), dir.join(name))?;
    }
    Ok(())
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn finds_the_archive_for_the_target() {
        let sums = "aa  rbw_1.17.0-1_amd64.deb\n\
                    bb  rbw_1.17.0_aarch64-apple-darwin.tar.gz\n\
                    cc  rbw_1.17.0_linux_x86_64_static.tar.gz\n";
        assert_eq!(
            find_archive(sums, "linux_x86_64_static").unwrap(),
            ("1.17.0", "cc")
        );
        assert!(find_archive(sums, "x86_64-apple-darwin").is_err());
    }

    #[test]
    fn compares_versions_as_numbers() {
        let parse = |version| parse_version(version).unwrap();
        assert!(parse("1.16.10") > parse("1.16.9"));
        assert!(parse("1.16.0") < parse("1.17.0"));
        assert!(parse_version("1.17.0/../x").is_err());
    }

    #[test]
    fn installs_only_a_verified_archive() {
        let release = tempfile::tempdir().unwrap();
        let installed = tempfile::tempdir().unwrap();
        for name in ["rbw", "rbw-agent"] {
            std::fs::write(release.path().join(name), "new").unwrap();
            std::fs::write(installed.path().join(name), "old").unwrap();
        }
        let output = std::process::Command::new("tar")
            .arg("-czf")
            .arg("-")
            .arg("-C")
            .arg(release.path())
            .args(["rbw", "rbw-agent"])
            .output()
            .unwrap();
        assert!(output.status.success());
        let archive = output.stdout;
        let contents = || {
            ["rbw", "rbw-agent"].map(|name| {
                std::fs::read_to_string(installed.path().join(name)).unwrap()
            })
        };

        assert!(install(&archive, "00", installed.path()).is_err());
        assert_eq!(contents(), ["old", "old"]);

        let sha256 = format!("{:x}", sha2::Sha256::digest(&archive));
        install(&archive, &sha256, installed.path()).unwrap();
        assert_eq!(contents(), ["new", "new"]);
        assert_eq!(std::fs::read_dir(installed.path()).unwrap().count(), 2);
    }
}
