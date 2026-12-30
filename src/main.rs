mod account;
mod device;
mod engine;
mod ipa;
mod macho_entitlements;
mod managed;
mod profiles;
mod recovery;
mod session_cache;
mod storage;
mod web;

use std::{error::Error, path::PathBuf, process::ExitCode, time::Duration};
type Result<T> = std::result::Result<T, Box<dyn Error + Send + Sync>>;
const HELP: &str = "SideRescue — Pocket Distro signing manager\n\
Usage:\n  siderescue [serve] [--state-dir PATH]\n  siderescue refresh [--all | --app BUNDLE_ID ...] [--timeout SECONDS] [--state-dir PATH]\n  siderescue doctor\n  siderescue probe\n  siderescue device <pairing-file>\n  siderescue profiles <pairing-file>\n  siderescue apps <pairing-file>\n  siderescue extensions [pairing-file]\n\
GUI listens only on 127.0.0.1:8765; open the private URL printed by the server.\nDevice commands use LocalDevVPN 10.7.0.1:62078.";

// Use a single rustls/ring provider on the ARM64 Linux host.
#[allow(deprecated)]
fn crypto_provider() -> rustls::crypto::CryptoProvider {
    rustls::crypto::ring::default_provider()
}

// Public AES-GCM known-answer vectors. Refuse to use TLS if the host
// emulator or cross-compiler produces incorrect ciphertext or tags.
fn check_aes_gcm() -> Result<()> {
    use ring::aead::{AES_128_GCM, AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
    for (alg, expected) in [
        (
            &AES_128_GCM,
            "0388dace60b6a392f328c2b971b2fe78ab6e47d42cec13bdf53a67b21257bddf",
        ),
        (
            &AES_256_GCM,
            "cea7403d4d606b6e074ec5d3baf39d18d0d1c8a799996bf0265b98b5d48ab919",
        ),
    ] {
        let key = LessSafeKey::new(
            UnboundKey::new(alg, &vec![0; alg.key_len()])
                .map_err(|_| "AES-GCM self-test key error")?,
        );
        let mut data = vec![0; 16];
        key.seal_in_place_append_tag(
            Nonce::assume_unique_for_key([0; 12]),
            Aad::empty(),
            &mut data,
        )
        .map_err(|_| "AES-GCM self-test encryption error")?;
        let actual: String = data.iter().map(|b| format!("{b:02x}")).collect();
        if actual != expected {
            return Err("AES-GCM known-answer test failed: incompatible runtime".into());
        }
    }
    Ok(())
}

#[test]
fn aes_gcm_known_answers() {
    check_aes_gcm().unwrap();
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    // No tracing subscriber: upstream reports can contain account material.
    let _ = crypto_provider().install_default();
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("[FAIL] {e}");
            ExitCode::FAILURE
        }
    }
}
async fn run() -> Result<()> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let command = args.first().and_then(|s| s.to_str()).unwrap_or("serve");
    if !matches!(command, "--help" | "-h") {
        check_aes_gcm()?;
    }
    match (command, args.len()) {
        ("--help" | "-h", 1) => println!("{HELP}"),
        ("doctor", 1) => doctor().await?,
        ("probe", 1) => device::probe().await?,
        ("extensions", 1) => {
            device::inspect(
                storage::Workspace::default_path()?.join("pairing.plist"),
                command,
            )
            .await?
        }
        ("device" | "profiles" | "apps" | "extensions", 2) => {
            device::inspect(PathBuf::from(&args[1]), command).await?
        }
        ("refresh", _) => refresh_command(&args[1..]).await?,
        ("serve", 0 | 1) => web::serve(storage::Workspace::default_path()?).await?,
        ("serve", 3) if args[1] == "--state-dir" => web::serve(PathBuf::from(&args[2])).await?,
        _ => return Err(format!("Invalid arguments.\n{HELP}").into()),
    }
    Ok(())
}
async fn refresh_command(args: &[std::ffi::OsString]) -> Result<()> {
    let mut root = None;
    let mut options = engine::RefreshOptions::default();
    let mut timeout = None;
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        match arg.to_str() {
            Some("--all") if !options.all && options.app_ids.is_empty() => options.all = true,
            Some("--app") if !options.all => {
                let id = args
                    .next()
                    .and_then(|v| v.to_str())
                    .filter(|v| !v.is_empty() && !v.starts_with('-'))
                    .ok_or("--app requires a Bundle ID")?;
                options.app_ids.push(id.to_owned());
            }
            Some("--state-dir") if root.is_none() => {
                root = Some(PathBuf::from(
                    args.next().ok_or("--state-dir requires a path")?,
                ));
            }
            Some("--timeout") if timeout.is_none() => {
                let seconds: u64 = args
                    .next()
                    .and_then(|v| v.to_str())
                    .ok_or("--timeout requires seconds")?
                    .parse()?;
                if !(1..=3600).contains(&seconds) {
                    return Err("--timeout must be 1–3600 seconds".into());
                }
                timeout = Some(Duration::from_secs(seconds));
            }
            _ => return Err(format!("Invalid refresh arguments.\n{HELP}").into()),
        }
    }
    let root = match root {
        Some(path) => path,
        None => storage::Workspace::default_path()?,
    };
    let task = engine::refresh_cli(root, options);
    if let Some(limit) = timeout {
        tokio::time::timeout(limit, task)
            .await
            .map_err(|_| "续签超时；下次先读回核对，勿直接重复安装")?
    } else {
        task.await
    }
}

async fn doctor() -> Result<()> {
    println!("SideRescue {}", env!("CARGO_PKG_VERSION"));
    println!(
        "Platform: {} / {} / {}-bit",
        std::env::consts::OS,
        std::env::consts::ARCH,
        usize::BITS
    );
    let got = profiles::fingerprint(b"abc");
    if got != "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" {
        return Err("SHA-256 known-answer test failed".into());
    }
    println!("[PASS] ring SHA-256");
    println!("[PASS] ring AES-128/256-GCM known answers");
    storage::random_id()?;
    println!("[PASS] secure randomness");
    std::thread::spawn(|| 42)
        .join()
        .map_err(|_| "thread panicked")
        .and_then(|v| {
            if v == 42 {
                Ok(())
            } else {
                Err("thread result mismatch")
            }
        })?;
    println!("[PASS] thread");
    tokio::time::sleep(Duration::from_millis(50)).await;
    println!("[PASS] Tokio timer\nRESULT: DOCTOR_OK");
    Ok(())
}
