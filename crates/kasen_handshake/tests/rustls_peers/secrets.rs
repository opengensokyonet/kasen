//! Compare the traffic secrets logged by the handshake functions and rustls.

use super::*;

/// The secrets a rustls side logs, taken one connection at a time.
#[derive(Debug, Default)]
pub(super) struct Secrets(Mutex<Vec<(String, LoggedSecret)>>);

/// The client_random and the secret of one logged line.
type LoggedSecret = (Vec<u8>, Vec<u8>);

impl KeyLog for Secrets {
    fn log(&self, label: &str, client_random: &[u8], secret: &[u8]) {
        self.0
            .lock()
            .unwrap()
            .push((label.to_owned(), (client_random.to_vec(), secret.to_vec())));
    }
}

/// The function under test logs into the same kind of record.
impl KasenKeyLog for Secrets {
    fn log(&self, label: KeyLogLabel, client_random: &HelloRandom, secret: &[u8]) {
        KeyLog::log(self, label.as_str(), &client_random.0, secret);
    }
}

impl Secrets {
    /// The secrets logged since the last call, by label.
    pub(super) fn take(&self) -> Logged {
        Logged(
            core::mem::take(&mut *self.0.lock().unwrap())
                .into_iter()
                .collect(),
        )
    }
}

/// The secrets logged for one connection, by label.
pub(super) struct Logged(HashMap<String, LoggedSecret>);

impl Logged {
    /// Checks that `secret` is the one logged as `label`.
    pub(super) fn check(&self, label: &str, secret: &TrafficSecret) {
        let (_, logged) = self.0.get(label).unwrap_or_else(|| panic!("no {label}"));
        assert_eq!(secret.as_bytes(), logged.as_slice(), "{label}");
    }

    /// Checks that the function logged the five secrets of every handshake,
    /// and the early one exactly when `early`, each as rustls logged it,
    /// with the same client_random.
    pub(super) fn check_function(&self, rustls: &Logged, early: bool) {
        let mut labels = vec![
            "CLIENT_HANDSHAKE_TRAFFIC_SECRET",
            "SERVER_HANDSHAKE_TRAFFIC_SECRET",
            "CLIENT_TRAFFIC_SECRET_0",
            "SERVER_TRAFFIC_SECRET_0",
            "EXPORTER_SECRET",
        ];
        if early {
            labels.push("CLIENT_EARLY_TRAFFIC_SECRET");
        }
        assert_eq!(self.0.len(), labels.len(), "{:?}", self.0.keys());
        for label in labels {
            let ours = self.0.get(label).unwrap_or_else(|| panic!("no {label}"));
            assert_eq!(Some(ours), rustls.0.get(label), "{label}");
        }
    }
}
