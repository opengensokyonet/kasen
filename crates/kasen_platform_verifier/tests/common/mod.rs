//! Linux verifier fixtures and per-process trust store overrides.

use kasen_handshake::{
    clock::ManualClock,
    verify::{NoRevocationCheck, SpkiDistrustList},
};
use kasen_platform_verifier::PlatformVerifier;
use nitori_crypto_aws_lc::AwsLcBackend;
use nitori_runtime::{SpawnBlocking, TaskJoinError};
use nitori_sync::MutexSynchronization;
use std::{
    env, fs,
    future::Ready,
    path::{Path, PathBuf},
    pin::pin,
    process::Command,
    sync::Arc,
    task::{Context, Poll, Waker},
};
use time::UtcDateTime;

// Reuse the handshake suite's deterministic Ed25519 test CA and signing key.
#[allow(dead_code)]
#[path = "../../../kasen_handshake/tests/common/pki.rs"]
pub mod pki;

/// Poll once and fail if the operation suspends.
pub fn ready<T>(future: impl Future<Output = T>) -> T {
    let Poll::Ready(value) = pin!(future).poll(&mut Context::from_waker(Waker::noop())) else {
        panic!("in-memory operation suspended")
    };
    value
}

/// A spawner that fails the test if Linux verification tries to offload work.
#[derive(Clone)]
pub struct NeverSpawn;
impl SpawnBlocking for NeverSpawn {
    type Blocking<T: Send + 'static> = Ready<Result<T, TaskJoinError>>;
    fn spawn_blocking<F, T>(&self, _: F) -> Self::Blocking<T>
    where
        F: FnOnce() -> T + Send + 'static,
        T: Send + 'static,
    {
        panic!("Linux verification must stay on the caller")
    }
}

/// A clock shared between the verifier and the test.
pub type TestClock = Arc<ManualClock<MutexSynchronization>>;
/// The Linux verifier with a controllable clock and no worker threads.
pub type Verifier = PlatformVerifier<AwsLcBackend, NeverSpawn, TestClock>;

/// Build a verifier from the current trust store and return its clock too.
pub fn verifier() -> (Verifier, TestClock) {
    let clock = Arc::new(ManualClock::new(
        UtcDateTime::from_unix_timestamp(1_800_000_000).unwrap(),
    ));
    let verifier = PlatformVerifier::from_parts(
        AwsLcBackend,
        NeverSpawn,
        clock.clone(),
        SpkiDistrustList::default(),
        NoRevocationCheck,
    )
    .unwrap();
    (verifier, clock)
}

/// Wrap a DER certificate in a PEM certificate block.
pub fn pem(der: &[u8]) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut pem = String::from("-----BEGIN CERTIFICATE-----\n");
    for chunk in der.chunks(3) {
        let mut group = [0; 4];
        group[1..=chunk.len()].copy_from_slice(chunk);
        let n = u32::from_be_bytes(group);
        for i in 0..4 {
            pem.push(if i > chunk.len() {
                '='
            } else {
                ALPHABET[((n >> (18 - i * 6)) & 63) as usize] as char
            });
        }
    }
    pem.push_str("\n-----END CERTIFICATE-----\n");
    pem
}

struct Directory(PathBuf);
impl Drop for Directory {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

/// Run the named test in a child with an isolated directory of trust anchors.
pub fn isolated(name: &str, test: impl FnOnce(&Path)) {
    run_child(name, false, test)
}

/// Run the named test in a child with a single PEM file as its trust store.
#[allow(dead_code)]
pub fn isolated_file(name: &str, test: impl FnOnce(&Path)) {
    run_child(name, true, test)
}

// Only the child observes the environment override. No process-global mutation
// races with another test, and the parent owns cleanup even on failure.
fn run_child(name: &str, file_only: bool, test: impl FnOnce(&Path)) {
    const CHILD: &str = "KASEN_TEST_CA_PARENT";
    let location = |pid: u32| {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target")
            .join(format!("ca-{pid}-{name}"))
    };
    if let Ok(parent) = env::var(CHILD) {
        let path = location(parent.parse().unwrap());
        assert_eq!(path.canonicalize().unwrap(), env::current_dir().unwrap());
        test(&path);
        fs::write(path.join("completed"), []).unwrap();
        return;
    }
    let dir = location(std::process::id());
    fs::create_dir_all(dir.parent().unwrap()).unwrap();
    fs::create_dir(&dir).unwrap();
    let dir = Directory(dir);
    let file = dir
        .0
        .join(if file_only { "root.pem" } else { "a1b2c3d4.0" });
    fs::write(&file, pem(&pki::root())).unwrap();
    let mut command = Command::new(env::current_exe().unwrap());
    command
        .current_dir(&dir.0)
        .args(["--exact", name, "--nocapture"])
        .env_remove("SSL_CERT_FILE")
        .env_remove("SSL_CERT_DIR")
        .env(CHILD, std::process::id().to_string());
    if file_only {
        command.env("SSL_CERT_FILE", file);
    } else {
        command.env("SSL_CERT_DIR", &dir.0);
    }
    let output = command.output().unwrap();
    assert!(
        output.status.success() && dir.0.join("completed").is_file(),
        "{output:?}"
    );
}
