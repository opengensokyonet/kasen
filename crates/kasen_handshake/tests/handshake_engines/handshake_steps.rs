//! Step-level acceptance tests for the split `ClientHandshakeSteps` and
//! `ServerHandshakeSteps` state machines.

use super::*;
use kasen_handshake::{
    client::engine::{
        HelloRetryRequestRead, ReadEncryptedExtensionsStep, ReadRetriedServerHelloStep,
        ReadServerFinishedStep, ReadServerHelloStep, ReadTicketsStep, ServerHelloReadOutcome,
        WriteClientFinishedStep, WriteRetryClientHelloStep,
    },
    server::engine::{
        HelloRetryRequestWritten, ReadClientFinishedStep, ReadRetriedClientHelloStep,
        WriteNextTicketStep, WriteRetriedServerHelloStep, WriteServerFinishedStep,
    },
};
use rustls::{
    RootCertStore, ServerConfig,
    crypto::aws_lc_rs::default_provider,
    pki_types::{CertificateDer, PrivateKeyDer},
    quic::{self, KeyChange, Version},
    server::WebPkiClientVerifier,
};

macro_rules! poll_client {
    ($client:expr, $wire:expr) => {{
        let wire: &mut Wire = $wire;
        let mut side = pin!(Pin::new(&mut wire.client).view());
        $client
            .as_mut()
            .poll_with_views(side.as_mut(), &mut Context::from_waker(Waker::noop()))
    }};
}

type ClientEng = ClientHandshake<
    AwsLcBackend,
    PreferenceOffering<MutexSynchronization, RandomState>,
    Arc<
        TakeOnceTicketMap<
            Arc<ManualClock<MutexSynchronization>>,
            MutexSynchronization,
            RandomState,
        >,
    >,
    pki::Verifier,
    NoClientCertificate,
    Arc<ManualClock<MutexSynchronization>>,
    (),
>;

type ServerEng = ServerHandshake<
    AwsLcBackend,
    PreferenceTable,
    ZeroRttOnceTicketTable<
        &'static str,
        AwsLcBackend,
        Arc<ManualClock<MutexSynchronization>>,
        MutexSynchronization,
        RandomState,
    >,
    PassThroughLayers,
    SniTargets<&'static str>,
    CertifiedKey<nitori_crypto_aws_lc::Ed25519SigningKey>,
    NoCertificateRequest,
    Arc<ManualClock<MutexSynchronization>>,
    (),
>;

fn require_ready<R, Y>(poll: Poll<ControlFlow<R, Y>>, what: &str) -> R {
    match poll {
        Poll::Ready(ControlFlow::Break(result)) => result,
        Poll::Ready(ControlFlow::Continue(_)) => panic!("{what}: unexpected yield"),
        Poll::Pending => panic!("{what}: unexpectedly pending"),
    }
}

#[test]
fn zero_rtt_across_hrr_observes_retry_and_ee_rejection_step_by_step() {
    let mut endpoints = Endpoints::new();
    // Initial handshake gives the client a 0-RTT ticket.
    let initial = connect!(&endpoints, Wire::new(), "example.com", unchanged);
    assert!(matches!(initial.server_end, Some(Ok(()))));

    // Server now prefers SECP256R1, forcing HRR against the client's X25519 share.
    endpoints.server_groups = vec![NamedGroup::SECP256R1, NamedGroup::X25519];
    endpoints.group_preference = GroupPreference::TableOrder;

    let mut wire = Wire::new();

    // 1. Client writes first ClientHello (offering 0-RTT).
    let mut wch = pin!(LentCall::<ClientSide, _>::new(WriteClientHelloStep::new(
        client_handshake!(&endpoints, "example.com")
    )));
    let (offered, client_ch) = require_ready(poll_client!(wch, &mut wire), "write_client_hello")
        .expect("write_client_hello ok");
    assert!(offered.is_some());
    assert!(wire.deliver(&mut unchanged));

    // 2. Server reads first ClientHello and writes HelloRetryRequest.
    let mut rfc = pin!(LentCall::<ServerSide, _>::new(ReadFirstClientHello::new(
        MessageLimits::default()
    )));
    let first = require_ready(poll_server!(rfc, &mut wire), "read_first_client_hello")
        .expect("read_first_client_hello ok");
    let mut wsh = pin!(LentCall::<ServerSide, _>::new(WriteServerHelloStep::new(
        server_handshake!(&endpoints),
        first
    )));
    let ServerHelloWriteOutcome::HelloRetryRequest(hrr_written, server_hrr) =
        require_ready(poll_server!(wsh, &mut wire), "write_server_hello")
            .expect("write_server_hello ok")
    else {
        panic!("expected HelloRetryRequest from server");
    };
    assert_eq!(hrr_written.key_share_group, NamedGroup::SECP256R1);
    assert_eq!(hrr_written.selected.target, "web");
    assert!(wire.deliver(&mut unchanged));

    // 3. Client reads HRR and stops before writing the second ClientHello.
    let mut rsh = pin!(LentCall::<ClientSide, _>::new(ReadServerHelloStep::<
        ClientEng,
    >::new(client_ch)));
    let ServerHelloReadOutcome::HelloRetryRequest(
        HelloRetryRequestRead {
            cipher_suite,
            key_share_group,
            has_cookie,
        },
        client_hrr,
    ) = require_ready(poll_client!(rsh, &mut wire), "read_server_hello")
        .expect("read_server_hello ok")
    else {
        panic!("expected HelloRetryRequest on client");
    };
    assert_eq!(cipher_suite, hrr_written.cipher_suite);
    assert_eq!(key_share_group, Some(NamedGroup::SECP256R1));
    assert!(!has_cookie);
    assert!(
        wire.client.output.levels[index(CryptoLevel::Initial)].is_empty(),
        "second ClientHello must not be written by read_server_hello"
    );

    // 4. Client writes second ClientHello.
    let mut wrch = pin!(LentCall::<ClientSide, _>::new(WriteRetryClientHelloStep::<
        ClientEng,
    >::new(client_hrr)));
    let client_rch = require_ready(poll_client!(wrch, &mut wire), "write_retry_client_hello")
        .expect("write_retry_client_hello ok");
    assert!(!wire.client.output.levels[index(CryptoLevel::Initial)].is_empty());
    assert!(wire.deliver(&mut unchanged));

    // 5. Server reads second ClientHello, then writes retried ServerHello.
    let mut rrch = pin!(LentCall::<ServerSide, _>::new(
        ReadRetriedClientHelloStep::<ServerEng>::new(server_hrr)
    ));
    let server_rch = require_ready(poll_server!(rrch, &mut wire), "read_retried_client_hello")
        .expect("read_retried_client_hello ok");
    assert!(
        wire.server.output.levels[index(CryptoLevel::Initial)].is_empty(),
        "ServerHello must not be written by read_retried_client_hello"
    );

    let mut wrsh = pin!(LentCall::<ServerSide, _>::new(
        WriteRetriedServerHelloStep::<ServerEng>::new(server_rch)
    ));
    let (sh_written, server_sh) =
        require_ready(poll_server!(wrsh, &mut wire), "write_retried_server_hello")
            .expect("write_retried_server_hello ok");
    assert!(sh_written.zero_rtt.is_none());
    assert!(wire.deliver(&mut unchanged));

    // 6. Client reads retried ServerHello.
    let mut rrsh = pin!(LentCall::<ClientSide, _>::new(
        ReadRetriedServerHelloStep::<ClientEng>::new(client_rch)
    ));
    let (sh_read, client_sh) =
        require_ready(poll_client!(rrsh, &mut wire), "read_retried_server_hello")
            .expect("read_retried_server_hello ok");
    assert_eq!(sh_read.aead, sh_written.aead);
    assert_eq!(
        sh_read.secrets.send.as_bytes(),
        sh_written.secrets.receive.as_bytes()
    );
    assert_eq!(
        sh_read.secrets.receive.as_bytes(),
        sh_written.secrets.send.as_bytes()
    );

    // 7. Server writes flight up to Finished; client reads EE and sees Rejected 0-RTT.
    let mut wsf = pin!(LentCall::<ServerSide, _>::new(WriteServerFinishedStep::<
        ServerEng,
    >::new(server_sh)));
    let (server_1rtt_send, server_sf) =
        require_ready(poll_server!(wsf, &mut wire), "write_server_finished")
            .expect("write_server_finished ok");
    assert!(wire.deliver(&mut unchanged));

    let mut ree = pin!(LentCall::<ClientSide, _>::new(
        ReadEncryptedExtensionsStep::<ClientEng>::new(client_sh)
    ));
    let (ee_read, client_ee) =
        require_ready(poll_client!(ree, &mut wire), "read_encrypted_extensions")
            .expect("read_encrypted_extensions ok");
    assert_eq!(ee_read.application_protocol, Some(h3()));
    assert_eq!(ee_read.early_data, EarlyDataOutcome::Rejected);

    // 8. Client reads server Finished, then separately writes client Finished.
    let mut rsf = pin!(LentCall::<ClientSide, _>::new(ReadServerFinishedStep::<
        ClientEng,
    >::new(client_ee)));
    let (sf_read, client_sf) = require_ready(poll_client!(rsf, &mut wire), "read_server_finished")
        .expect("read_server_finished ok");
    assert!(wire.client.output.levels[index(CryptoLevel::Handshake)].is_empty());

    let mut wcf = pin!(LentCall::<ClientSide, _>::new(WriteClientFinishedStep::<
        ClientEng,
    >::new(client_sf)));
    let _client_done = require_ready(poll_client!(wcf, &mut wire), "write_client_finished")
        .expect("write_client_finished ok");
    assert!(wire.deliver(&mut unchanged));

    // 9. Server reads client Finished and completes.
    let mut rcf = pin!(LentCall::<ServerSide, _>::new(ReadClientFinishedStep::<
        ServerEng,
    >::new(server_sf)));
    let (server_completed, _) = require_ready(poll_server!(rcf, &mut wire), "read_client_finished")
        .expect("read_client_finished ok");
    assert_eq!(
        server_1rtt_send.0.as_bytes(),
        sf_read.secrets.receive.as_bytes()
    );
    assert_eq!(
        server_completed.one_rtt_receive.0.as_bytes(),
        sf_read.secrets.send.as_bytes()
    );
    let label = ExporterLabel::new(b"EXPORTER-hrr-steps").unwrap();
    let len = ExpandLength::new(32).unwrap();
    assert_eq!(
        server_completed
            .exporter
            .export(&label, b"ctx", len)
            .as_bytes(),
        sf_read.exporter.export(&label, b"ctx", len).as_bytes()
    );
}

#[test]
fn zero_rtt_rejected_in_ee_completes_before_certificate_or_finished_arrive() {
    let endpoints = Endpoints::new();
    let initial = connect!(&endpoints, Wire::new(), "example.com", unchanged);
    assert!(matches!(initial.server_end, Some(Ok(()))));

    let mut wire = Wire::new();
    wire.server.parameters.early_data = false;

    // 1. Client offers 0-RTT; server rejects it in ServerHello/EE without HRR.
    let mut wch = pin!(LentCall::<ClientSide, _>::new(WriteClientHelloStep::new(
        client_handshake!(&endpoints, "example.com")
    )));
    let (offered, client_ch) = require_ready(poll_client!(wch, &mut wire), "write_client_hello")
        .expect("write_client_hello ok");
    assert!(offered.is_some());
    assert!(wire.deliver(&mut unchanged));

    let mut rfc = pin!(LentCall::<ServerSide, _>::new(ReadFirstClientHello::new(
        MessageLimits::default()
    )));
    let first = require_ready(poll_server!(rfc, &mut wire), "read_first_client_hello")
        .expect("read_first_client_hello ok");
    let mut wsh = pin!(LentCall::<ServerSide, _>::new(WriteServerHelloStep::new(
        server_handshake!(&endpoints),
        first
    )));
    let ServerHelloWriteOutcome::ServerHello(sh_written, server_sh) =
        require_ready(poll_server!(wsh, &mut wire), "write_server_hello")
            .expect("write_server_hello ok")
    else {
        panic!("expected ServerHello");
    };
    assert!(sh_written.zero_rtt.is_none());
    assert!(wire.deliver(&mut unchanged));

    let mut rsh = pin!(LentCall::<ClientSide, _>::new(ReadServerHelloStep::<
        ClientEng,
    >::new(client_ch)));
    let ServerHelloReadOutcome::ServerHello(_, client_sh) =
        require_ready(poll_client!(rsh, &mut wire), "read_server_hello")
            .expect("read_server_hello ok")
    else {
        panic!("expected ServerHello on client");
    };

    // 2. Server generates Handshake flight (EE + Finished on resumption).
    let mut wsf = pin!(LentCall::<ServerSide, _>::new(WriteServerFinishedStep::<
        ServerEng,
    >::new(server_sh)));
    let (server_1rtt_send, server_sf) =
        require_ready(poll_server!(wsf, &mut wire), "write_server_finished")
            .expect("write_server_finished ok");

    // Deliver ONLY EncryptedExtensions to the client; withhold the rest of the flight.
    let all_handshake =
        core::mem::take(&mut wire.server.output.levels[index(CryptoLevel::Handshake)]);
    let parsed = messages(&all_handshake);
    assert!(parsed.len() >= 2);
    assert_eq!(parsed[0].0, HandshakeType::ENCRYPTED_EXTENSIONS);
    let ee_end = parsed[0].1.end;
    wire.client.input.levels[index(CryptoLevel::Handshake)].extend(&all_handshake[..ee_end]);

    // 3. Client's `read_encrypted_extensions` returns Ready immediately with Rejected & ALPN!
    let mut ree = pin!(LentCall::<ClientSide, _>::new(
        ReadEncryptedExtensionsStep::<ClientEng>::new(client_sh)
    ));
    let (ee_read, client_ee) =
        require_ready(poll_client!(ree, &mut wire), "read_encrypted_extensions")
            .expect("read_encrypted_extensions ok");
    assert_eq!(ee_read.early_data, EarlyDataOutcome::Rejected);
    assert_eq!(ee_read.application_protocol, Some(h3()));
    assert_eq!(
        wire.client.parameters.peer.as_deref(),
        Some(&b"server parameters"[..])
    );

    // 4. `read_server_finished` is still Pending because Finished hasn't arrived yet.
    let mut rsf = pin!(LentCall::<ClientSide, _>::new(ReadServerFinishedStep::<
        ClientEng,
    >::new(client_ee)));
    assert!(matches!(poll_client!(rsf, &mut wire), Poll::Pending));

    // Deliver the remaining Handshake messages and finish.
    wire.client.input.levels[index(CryptoLevel::Handshake)].extend(&all_handshake[ee_end..]);
    let (sf_read, client_sf) = require_ready(poll_client!(rsf, &mut wire), "read_server_finished")
        .expect("read_server_finished ok");
    assert_eq!(sf_read.identity, ServerIdentity::Resumed(leaf_key()));
    let mut wcf = pin!(LentCall::<ClientSide, _>::new(WriteClientFinishedStep::<
        ClientEng,
    >::new(client_sf)));
    let _ = require_ready(poll_client!(wcf, &mut wire), "write_client_finished")
        .expect("write_client_finished ok");
    assert!(wire.deliver(&mut unchanged));

    let mut rcf = pin!(LentCall::<ServerSide, _>::new(ReadClientFinishedStep::<
        ServerEng,
    >::new(server_sf)));
    let (server_completed, _) = require_ready(poll_server!(rcf, &mut wire), "read_client_finished")
        .expect("read_client_finished ok");
    assert_eq!(
        server_1rtt_send.0.as_bytes(),
        sf_read.secrets.receive.as_bytes()
    );
    assert_eq!(
        server_completed.one_rtt_receive.0.as_bytes(),
        sf_read.secrets.send.as_bytes()
    );
}

#[test]
fn client_read_server_finished_and_write_client_finished_are_separate_steps() {
    // Part A: engine-to-engine without CertificateRequest.
    let endpoints = Endpoints::new();
    let mut wire = Wire::new();

    let mut wch = pin!(LentCall::<ClientSide, _>::new(WriteClientHelloStep::new(
        client_handshake!(&endpoints, "example.com")
    )));
    let (_, client_ch) = require_ready(poll_client!(wch, &mut wire), "write_client_hello")
        .expect("write_client_hello ok");
    assert!(wire.deliver(&mut unchanged));

    let mut rfc = pin!(LentCall::<ServerSide, _>::new(ReadFirstClientHello::new(
        MessageLimits::default()
    )));
    let first = require_ready(poll_server!(rfc, &mut wire), "read_first_client_hello")
        .expect("read_first_client_hello ok");
    let mut wsh = pin!(LentCall::<ServerSide, _>::new(WriteServerHelloStep::new(
        server_handshake!(&endpoints),
        first
    )));
    let ServerHelloWriteOutcome::ServerHello(_, server_sh) =
        require_ready(poll_server!(wsh, &mut wire), "write_server_hello")
            .expect("write_server_hello ok")
    else {
        panic!("expected ServerHello");
    };
    let mut wsf = pin!(LentCall::<ServerSide, _>::new(WriteServerFinishedStep::<
        ServerEng,
    >::new(server_sh)));
    let (server_1rtt_send, server_sf) =
        require_ready(poll_server!(wsf, &mut wire), "write_server_finished")
            .expect("write_server_finished ok");
    assert!(wire.deliver(&mut unchanged));

    let mut rsh = pin!(LentCall::<ClientSide, _>::new(ReadServerHelloStep::<
        ClientEng,
    >::new(client_ch)));
    let ServerHelloReadOutcome::ServerHello(_, client_sh) =
        require_ready(poll_client!(rsh, &mut wire), "read_server_hello")
            .expect("read_server_hello ok")
    else {
        panic!("expected ServerHello");
    };
    let mut ree = pin!(LentCall::<ClientSide, _>::new(
        ReadEncryptedExtensionsStep::<ClientEng>::new(client_sh)
    ));
    let (_, client_ee) = require_ready(poll_client!(ree, &mut wire), "read_encrypted_extensions")
        .expect("read_encrypted_extensions ok");

    // `read_server_finished` yields 1-RTT secrets, exporter and identity without writing client Finished.
    let mut rsf = pin!(LentCall::<ClientSide, _>::new(ReadServerFinishedStep::<
        ClientEng,
    >::new(client_ee)));
    let (sf_read, client_sf) = require_ready(poll_client!(rsf, &mut wire), "read_server_finished")
        .expect("read_server_finished ok");
    assert_eq!(sf_read.identity, ServerIdentity::Verified(leaf_key()));
    assert_eq!(
        sf_read.secrets.receive.as_bytes(),
        server_1rtt_send.0.as_bytes()
    );
    assert!(
        wire.client.output.levels[index(CryptoLevel::Handshake)].is_empty(),
        "read_server_finished must not write client Finished"
    );

    // `write_client_finished` writes client Finished.
    let mut wcf = pin!(LentCall::<ClientSide, _>::new(WriteClientFinishedStep::<
        ClientEng,
    >::new(client_sf)));
    let _ = require_ready(poll_client!(wcf, &mut wire), "write_client_finished")
        .expect("write_client_finished ok");
    let client_hs_out = &wire.client.output.levels[index(CryptoLevel::Handshake)];
    let sent_types: Vec<_> = messages(client_hs_out)
        .into_iter()
        .map(|(t, _)| t)
        .collect();
    assert_eq!(sent_types, [HandshakeType::FINISHED]);
    assert!(wire.deliver(&mut unchanged));

    let mut rcf = pin!(LentCall::<ServerSide, _>::new(ReadClientFinishedStep::<
        ServerEng,
    >::new(server_sf)));
    let (server_completed, _) = require_ready(poll_server!(rcf, &mut wire), "read_client_finished")
        .expect("read_client_finished ok");
    assert_eq!(
        server_completed.one_rtt_receive.0.as_bytes(),
        sf_read.secrets.send.as_bytes()
    );

    // Part B: against a rustls server sending `CertificateRequest`.
    let provider = Arc::new(default_provider());
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from(pki::root())).unwrap();
    let client_verifier =
        WebPkiClientVerifier::builder_with_provider(Arc::new(roots), Arc::clone(&provider))
            .allow_unauthenticated()
            .build()
            .unwrap();
    let mut config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_client_cert_verifier(client_verifier)
        .with_single_cert(
            vec![CertificateDer::from(pki::leaf())],
            PrivateKeyDer::Pkcs8(pki::pkcs8(2).into()),
        )
        .unwrap();
    config.alpn_protocols = vec![b"h3".to_vec()];
    let mut peer =
        quic::ServerConnection::new(Arc::new(config), Version::V1, b"server parameters".to_vec())
            .unwrap();

    let mut wire = Wire::new();
    let mut wch = pin!(LentCall::<ClientSide, _>::new(WriteClientHelloStep::new(
        client_handshake!(&endpoints, "example.com")
    )));
    let (_, client_ch) = require_ready(poll_client!(wch, &mut wire), "write_client_hello")
        .expect("write_client_hello ok");

    // Pump client Initial -> rustls -> client Initial/Handshake.
    let mut peer_out_level = CryptoLevel::Initial;
    let client_init = core::mem::take(&mut wire.client.output.levels[index(CryptoLevel::Initial)]);
    peer.read_hs(&client_init).unwrap();
    loop {
        let mut buf = Vec::new();
        let next = peer.write_hs(&mut buf);
        if !buf.is_empty() {
            wire.client.input.levels[index(peer_out_level)].extend(buf);
        }
        match next {
            Some(KeyChange::Handshake { .. }) => peer_out_level = CryptoLevel::Handshake,
            Some(KeyChange::OneRtt { .. }) => peer_out_level = CryptoLevel::OneRtt,
            None => break,
        }
    }

    let mut rsh = pin!(LentCall::<ClientSide, _>::new(ReadServerHelloStep::<
        ClientEng,
    >::new(client_ch)));
    let ServerHelloReadOutcome::ServerHello(_, client_sh) =
        require_ready(poll_client!(rsh, &mut wire), "read_server_hello")
            .expect("read_server_hello ok")
    else {
        panic!("expected ServerHello from rustls");
    };
    let mut ree = pin!(LentCall::<ClientSide, _>::new(
        ReadEncryptedExtensionsStep::<ClientEng>::new(client_sh)
    ));
    let (_, client_ee) = require_ready(poll_client!(ree, &mut wire), "read_encrypted_extensions")
        .expect("read_encrypted_extensions ok");
    let mut rsf = pin!(LentCall::<ClientSide, _>::new(ReadServerFinishedStep::<
        ClientEng,
    >::new(client_ee)));
    let (_, client_sf) = require_ready(poll_client!(rsf, &mut wire), "read_server_finished")
        .expect("read_server_finished ok");
    assert!(
        wire.client.output.levels[index(CryptoLevel::Handshake)].is_empty(),
        "read_server_finished must not write empty Certificate or client Finished"
    );

    let mut wcf = pin!(LentCall::<ClientSide, _>::new(WriteClientFinishedStep::<
        ClientEng,
    >::new(client_sf)));
    let _ = require_ready(poll_client!(wcf, &mut wire), "write_client_finished")
        .expect("write_client_finished ok");
    let client_hs = core::mem::take(&mut wire.client.output.levels[index(CryptoLevel::Handshake)]);
    let sent_types: Vec<_> = messages(&client_hs).into_iter().map(|(t, _)| t).collect();
    assert_eq!(
        sent_types,
        [HandshakeType::CERTIFICATE, HandshakeType::FINISHED]
    );
    peer.read_hs(&client_hs).unwrap();
    assert!(!peer.is_handshaking());
    assert!(peer.peer_certificates().is_none());
}

#[test]
fn server_hrr_steps_separate_hrr_write_retried_ch_read_and_sh_write() {
    let mut endpoints = Endpoints::new();
    endpoints.server_groups = vec![NamedGroup::SECP256R1, NamedGroup::X25519];
    endpoints.group_preference = GroupPreference::TableOrder;
    let mut wire = Wire::new();

    // 1. Client writes first ClientHello (offering X25519).
    let mut wch = pin!(LentCall::<ClientSide, _>::new(WriteClientHelloStep::new(
        client_handshake!(&endpoints, "example.com")
    )));
    let (_, client_ch) = require_ready(poll_client!(wch, &mut wire), "write_client_hello")
        .expect("write_client_hello ok");
    assert!(wire.deliver(&mut unchanged));

    // 2. Server writes HRR and stops before reading second ClientHello.
    let mut rfc = pin!(LentCall::<ServerSide, _>::new(ReadFirstClientHello::new(
        MessageLimits::default()
    )));
    let first = require_ready(poll_server!(rfc, &mut wire), "read_first_client_hello")
        .expect("read_first_client_hello ok");
    let mut wsh = pin!(LentCall::<ServerSide, _>::new(WriteServerHelloStep::new(
        server_handshake!(&endpoints),
        first
    )));
    let ServerHelloWriteOutcome::HelloRetryRequest(
        HelloRetryRequestWritten {
            cipher_suite,
            key_share_group,
            selected,
        },
        server_hrr,
    ) = require_ready(poll_server!(wsh, &mut wire), "write_server_hello")
        .expect("write_server_hello ok")
    else {
        panic!("expected HelloRetryRequest");
    };
    assert_eq!(cipher_suite, CipherSuite::TLS_AES_128_GCM_SHA256);
    assert_eq!(key_share_group, NamedGroup::SECP256R1);
    assert_eq!(selected.target, "web");
    assert!(wire.server.input.levels[index(CryptoLevel::Initial)].is_empty());
    let server_out_types: Vec<_> =
        messages(&wire.server.output.levels[index(CryptoLevel::Initial)])
            .into_iter()
            .map(|(t, _)| t)
            .collect();
    assert_eq!(server_out_types, [HandshakeType::SERVER_HELLO]);

    // `read_retried_client_hello` is Pending while no second ClientHello has arrived.
    let mut rrch = pin!(LentCall::<ServerSide, _>::new(
        ReadRetriedClientHelloStep::<ServerEng>::new(server_hrr)
    ));
    assert!(matches!(poll_server!(rrch, &mut wire), Poll::Pending));

    // 3. Deliver HRR to client; client reads HRR and writes second ClientHello.
    assert!(wire.deliver(&mut unchanged));
    let mut rsh = pin!(LentCall::<ClientSide, _>::new(ReadServerHelloStep::<
        ClientEng,
    >::new(client_ch)));
    let ServerHelloReadOutcome::HelloRetryRequest(_, client_hrr) =
        require_ready(poll_client!(rsh, &mut wire), "read_server_hello")
            .expect("read_server_hello ok")
    else {
        panic!("expected HelloRetryRequest");
    };
    let mut wrch = pin!(LentCall::<ClientSide, _>::new(WriteRetryClientHelloStep::<
        ClientEng,
    >::new(client_hrr)));
    let _ = require_ready(poll_client!(wrch, &mut wire), "write_retry_client_hello")
        .expect("write_retry_client_hello ok");
    assert!(wire.deliver(&mut unchanged));

    // 4. `read_retried_client_hello` reads and validates second ClientHello without writing ServerHello.
    let server_rch = require_ready(poll_server!(rrch, &mut wire), "read_retried_client_hello")
        .expect("read_retried_client_hello ok");
    assert!(wire.server.input.levels[index(CryptoLevel::Initial)].is_empty());
    assert!(
        wire.server.output.levels[index(CryptoLevel::Initial)].is_empty(),
        "read_retried_client_hello must not write ServerHello"
    );

    // 5. `write_retried_server_hello` writes ServerHello and returns Handshake secrets.
    let mut wrsh = pin!(LentCall::<ServerSide, _>::new(
        WriteRetriedServerHelloStep::<ServerEng>::new(server_rch)
    ));
    let (sh_written, _) =
        require_ready(poll_server!(wrsh, &mut wire), "write_retried_server_hello")
            .expect("write_retried_server_hello ok");
    assert!(sh_written.zero_rtt.is_none());
    let server_out_types: Vec<_> =
        messages(&wire.server.output.levels[index(CryptoLevel::Initial)])
            .into_iter()
            .map(|(t, _)| t)
            .collect();
    assert_eq!(server_out_types, [HandshakeType::SERVER_HELLO]);
}

#[test]
fn all_individual_step_calls_and_assembled_calls_are_send() {
    fn assert_send<T: Send>() {}

    assert_send::<LentCall<ClientSide, ClientSteps<ClientEng>>>();
    assert_send::<LentCall<ClientSide, WriteClientHelloStep<ClientEng>>>();
    assert_send::<LentCall<ClientSide, ReadServerHelloStep<ClientEng>>>();
    assert_send::<LentCall<ClientSide, WriteRetryClientHelloStep<ClientEng>>>();
    assert_send::<LentCall<ClientSide, ReadRetriedServerHelloStep<ClientEng>>>();
    assert_send::<LentCall<ClientSide, ReadEncryptedExtensionsStep<ClientEng>>>();
    assert_send::<LentCall<ClientSide, ReadServerFinishedStep<ClientEng>>>();
    assert_send::<LentCall<ClientSide, WriteClientFinishedStep<ClientEng>>>();
    assert_send::<LentCall<ClientSide, ReadTicketsStep<ClientEng>>>();

    assert_send::<LentCall<ServerSide, ServerSteps<ServerEng>>>();
    assert_send::<LentCall<ServerSide, ReadFirstClientHello>>();
    assert_send::<LentCall<ServerSide, WriteServerHelloStep<ServerEng>>>();
    assert_send::<LentCall<ServerSide, ReadRetriedClientHelloStep<ServerEng>>>();
    assert_send::<LentCall<ServerSide, WriteRetriedServerHelloStep<ServerEng>>>();
    assert_send::<LentCall<ServerSide, WriteServerFinishedStep<ServerEng>>>();
    assert_send::<LentCall<ServerSide, ReadClientFinishedStep<ServerEng>>>();
    assert_send::<LentCall<ServerSide, WriteNextTicketStep<ServerEng>>>();
}
