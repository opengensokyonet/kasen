use super::*;
use kasen_handshake::verify::{AnchorStore, CertificateVerifier, TrustAnchors};
use nitori_sync::SharedState;
use rustls_pki_types::{CertificateDer, TrustAnchor, pem::PemObject};
use snafu::ResultExt;
use std::{
    collections::HashSet,
    env, fs,
    future::{Ready, ready},
    io::ErrorKind,
    path::Path,
    sync::Mutex,
};

type Snapshot = Arc<[TrustAnchor<'static>]>;

pub(super) struct Roots {
    current: Mutex<Snapshot>,
    reload_lock: Mutex<()>,
}

impl TrustAnchors for Roots {
    type Snapshot<'a> = Snapshot;
    fn snapshot(&self) -> Snapshot {
        self.current.with(|roots| Arc::clone(roots))
    }
}

impl Roots {
    pub(super) fn load() -> Result<Self, LoadRootsError> {
        Ok(Self {
            current: Mutex::new(load()?),
            reload_lock: Mutex::new(()),
        })
    }

    pub(super) fn reload(&self) -> Result<(), LoadRootsError> {
        // Serialize readers of the filesystem through publication. Handshakes
        // only take current, never the lock held across I/O.
        let old = self.reload_lock.with(|_| {
            let next = load()?;
            Ok::<_, LoadRootsError>(
                self.current
                    .with(|current| std::mem::replace(current, next)),
            )
        })?;
        drop(old);
        Ok(())
    }
}

fn load() -> Result<Snapshot, LoadRootsError> {
    let probed = openssl_probe::probe();
    // probe() appends system directories even for an explicit override and
    // ignores nonexistent paths. Never widen an explicitly chosen trust set.
    let file = env::var_os(openssl_probe::ENV_CERT_FILE);
    let dirs = env::var_os(openssl_probe::ENV_CERT_DIR);
    if file.is_none() && dirs.is_none() {
        read_roots(
            probed.cert_file.as_deref(),
            probed.cert_dir,
            Sources::Probed,
        )
    } else {
        read_roots(
            file.as_deref().map(Path::new),
            dirs.iter()
                .flat_map(env::split_paths)
                .filter(|p| !p.as_os_str().is_empty()),
            Sources::Explicit,
        )
    }
}

enum Sources {
    Probed,
    Explicit,
}

fn hashed_name(name: &std::ffi::OsStr) -> bool {
    let bytes = name.as_encoded_bytes();
    bytes.len() > 9
        && bytes[8] == b'.'
        && bytes[..8]
            .iter()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        && bytes[9..].iter().all(u8::is_ascii_digit)
}

fn read_roots(
    file: Option<&Path>,
    dirs: impl IntoIterator<Item = PathBuf>,
    sources: Sources,
) -> Result<Snapshot, LoadRootsError> {
    let mut roots = Vec::new();
    let mut rejected = None;
    let mut read = |path: &Path, pem: &[u8]| {
        let before = roots.len();
        match AnchorStore::<MutexSynchronization>::from_pem(pem) {
            Ok(store) => roots.extend_from_slice(store.snapshot().as_ref()),
            Err(RootsFromPemError::Empty) => (),
            Err(source) => {
                // A single broken section must not discard every usable
                // certificate in a concatenated system bundle.
                for cert in CertificateDer::pem_slice_iter(pem).flatten() {
                    if let Ok(store) =
                        AnchorStore::<MutexSynchronization>::from_certificates([cert.as_ref()])
                    {
                        roots.extend_from_slice(store.snapshot().as_ref());
                    }
                }
                rejected.get_or_insert_with(|| LoadRootsError::Pem {
                    path: path.to_owned(),
                    source,
                });
            }
        }
        roots.len() > before
    };
    if let Some(path) = file {
        match fs::read(path) {
            Ok(pem) => {
                if read(path, &pem) && matches!(sources, Sources::Probed) {
                    return Ok(snapshot(roots));
                }
            }
            Err(e) if matches!(sources, Sources::Probed) && e.kind() == ErrorKind::NotFound => (),
            Err(source) => {
                return Err(LoadRootsError::Read {
                    path: path.to_owned(),
                    source,
                });
            }
        }
    }
    for dir in dirs {
        let entries = fs::read_dir(&dir).context(ReadSnafu { path: &dir })?;
        for entry in entries {
            let entry = entry.context(ReadSnafu { path: &dir })?;
            if !hashed_name(&entry.file_name()) {
                continue;
            }
            let path = entry.path();
            // Links can dangle during a CA update, including between stat
            // and read. This exception applies only to individual entries.
            match fs::metadata(&path).and_then(|meta| {
                if meta.is_file() {
                    read(&path, &fs::read(&path)?);
                }
                Ok(())
            }) {
                Ok(()) => (),
                Err(error) if error.kind() == ErrorKind::NotFound => (),
                Err(source) => return Err(LoadRootsError::Read { path, source }),
            }
        }
    }
    if roots.is_empty() {
        return Err(rejected.unwrap_or(LoadRootsError::NoRoots));
    }
    Ok(snapshot(roots))
}

fn snapshot(mut roots: Vec<TrustAnchor<'static>>) -> Snapshot {
    // A bundle and its hashed links often contain the same anchors.
    let mut seen = HashSet::new();
    roots.retain(|root| seen.insert(root.clone()));
    roots.into()
}

impl<C: Hash + SignatureVerify + Sync, B, K: Clock, D: Distrust, R: Revocation>
    PlatformVerifier<C, B, K, D, R>
{
    /// Checks a leaf-first certificate list in memory on the calling thread.
    ///
    /// # Errors
    /// Returns [`VerifyError`] if the server cannot be authenticated.
    pub fn verify_now(
        &self,
        target: &ServerTarget,
        entries: &[CertificateEntry<Bytes>],
    ) -> Result<SubjectPublicKey, VerifyError<R::Error>> {
        check_input(entries)?;
        self.inner.verify_now(target, entries).context(WebPkiSnafu)
    }
}

impl<
    C: Hash + SignatureVerify + Sync,
    B: SpawnBlocking,
    K: Clock,
    D: Distrust + Send + Sync + 'static,
    R: Revocation,
> CertificateVerifier for PlatformVerifier<C, B, K, D, R>
{
    type Error = VerifyError<R::Error>;
    type Verifying<'a>
        = Ready<Result<SubjectPublicKey, Self::Error>>
    where
        Self: 'a;

    fn support(&self) -> VerifierSupport {
        self.inner.support()
    }

    fn allow_resumption(&self, target: &ServerTarget, identity: &SubjectPublicKey) -> bool {
        self.inner.allow_resumption(target, identity)
    }

    fn verify<'a>(
        &'a self,
        target: &'a ServerTarget,
        entries: &'a [CertificateEntry<Bytes>],
    ) -> Self::Verifying<'a> {
        ready(self.verify_now(target, entries))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probed_bundle_takes_precedence() {
        let bundle = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../kasen_handshake/testdata/docsrs/docsrs-com-chain.pem");
        let dirs = std::iter::once_with(|| panic!("directory fallback after successful bundle"));
        assert!(
            !read_roots(Some(&bundle), dirs, Sources::Probed)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn snapshot_reader_does_not_wait_for_filesystem_lock() {
        let roots = Roots {
            current: Mutex::new(Arc::from([])),
            reload_lock: Mutex::new(()),
        };
        let (send, receive) = std::sync::mpsc::channel();
        std::thread::scope(|scope| {
            let loading = roots.reload_lock.lock().unwrap();
            scope.spawn(|| send.send(roots.snapshot()).unwrap());
            let read = receive.recv_timeout(std::time::Duration::from_secs(5));
            drop(loading);
            assert!(read.unwrap().is_empty());
        });
    }

    #[test]
    fn reload_waits_for_filesystem_lock() {
        let roots = Roots {
            current: Mutex::new(Arc::from([])),
            reload_lock: Mutex::new(()),
        };
        let (entered_send, entered_recv) = std::sync::mpsc::channel();
        let (done_send, done_recv) = std::sync::mpsc::channel();
        std::thread::scope(|scope| {
            let loading = roots.reload_lock.lock().unwrap();
            scope.spawn(|| {
                entered_send.send(()).unwrap();
                let _ = roots.reload();
                done_send.send(()).unwrap();
            });
            entered_recv
                .recv_timeout(std::time::Duration::from_secs(5))
                .unwrap();
            assert!(
                done_recv
                    .recv_timeout(std::time::Duration::from_millis(50))
                    .is_err(),
                "reload must wait while another reload holds reload_lock"
            );
            drop(loading);
            done_recv
                .recv_timeout(std::time::Duration::from_secs(5))
                .unwrap();
        });
    }

    #[test]
    fn only_lowercase_openssl_hash_links() {
        for name in ["012abcde.0", "deadbeef.123"] {
            assert!(hashed_name(name.as_ref()));
        }
        for name in [
            "",
            "abc.1",
            "ABCDEF00.1",
            "abcdffff.",
            "abcdefg0.1",
            "12345678.r0",
            "12345678.0.pem",
            "123456789.1",
        ] {
            assert!(!hashed_name(name.as_ref()));
        }
    }
}
