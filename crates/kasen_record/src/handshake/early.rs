//! Early application data never enters the handshake byte stream.
use super::*;
use alloc::vec::Vec;
use nitori_crypto::AeadOpenError;

pub(super) struct Skip {
    pub(super) bytes: u32,
    records: u16,
}
impl Skip {
    pub fn new(limit: Option<MaxEarlyDataSize>) -> Self {
        // A stale ticket may outlive the configuration that advertised
        // it. Allow one full plaintext record when no limit is known.
        Self {
            bytes: limit
                .filter(|size| size.get() != 0)
                .map_or(record::MAX as u32, MaxEarlyDataSize::get),
            records: 256,
        }
    }
    fn discard(&mut self, len: usize) -> Result<(), RecordError> {
        // RFC 8446 §4.6.1. Charge padding as data without the early key.
        let payload = len
            .checked_sub(AeadAlgorithm::TAG_LEN + 1)
            .ok_or(RecordError::ContentType { kind: record::DATA })?;
        self.records = self
            .records
            .checked_sub(1)
            .ok_or(RecordError::ControlRecordLimit)?;
        self.bytes = self
            .bytes
            .checked_sub(payload as u32)
            .ok_or(RecordError::ContentType { kind: record::DATA })?;
        Ok(())
    }
    pub fn restrict(&mut self, limit: MaxEarlyDataSize) {
        self.bytes = self.bytes.min(limit.get());
    }
}

#[test]
fn zero_and_absent_limits_allow_exactly_one_full_record_of_rejected_bytes() {
    let overhead = AeadAlgorithm::TAG_LEN + 1;
    for limit in [None, Some(MaxEarlyDataSize::new(0))] {
        let mut skip = Skip::new(limit);
        skip.discard(record::MAX + overhead).unwrap();
        assert!(matches!(
            skip.discard(1 + overhead),
            Err(RecordError::ContentType { kind: record::DATA })
        ));
    }
}

#[derive(Default)]
pub(super) enum Early<B: Aead> {
    #[default]
    Off,
    Request(Bytes),
    Sending(Bytes),
    EndOutput {
        handshake: Protection<B>,
        pending: Bytes,
    },
    Reject(Skip),
    Receiving {
        handshake: Protection<B>,
        remaining: u32,
        empty: u8,
        data: Vec<u8>,
    },
    Accepted(Bytes),
}
impl<I: Receiver + Unpin, B: TlsCrypto + Aead> Handshake<I, B>
where
    I::Family: Read<Metadata = ()> + Write<(), Report = ()> + Flush,
{
    pub(super) fn offer(
        &mut self,
        offered: Option<EarlyDataOffered>,
    ) -> Result<(), HandshakeIoError<StreamError<I>>> {
        let (Some(offered), Early::Request(data)) = (offered, core::mem::take(&mut self.early))
        else {
            return Ok(());
        };
        let limit = RecordProfile::ticket_limit(&offered.transport_parameters)
            .expect("record offer with a byte allowance");
        if data.len() > limit.get() as usize {
            return Err(HandshakeIoError::EarlyDataLimit {
                len: data.len(),
                limit,
            });
        }
        let keys = Protection::new(&self.wire.backend, offered.aead, offered.secret.0)
            .map_err(TlsError::from)?;
        if core::mem::take(&mut self.send_ccs) {
            self.wire.output.extend_from_slice(&[20, 3, 3, 0, 1, 1]);
        }
        self.wire.send = Some(keys);
        self.early = Early::Sending(data);
        self.flight = Flight::ClientEarly;
        Ok(())
    }
    pub(super) fn send_early(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), StreamError<I>>> {
        if let Early::Sending(data) | Early::EndOutput { pending: data, .. } = &mut self.early {
            while !data.is_empty() {
                ready!(self.wire.write(cx, record::DATA, data))?;
            }
        }
        Poll::Ready(Ok(()))
    }

    pub(super) fn flush_flight(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), StreamError<I>>> {
        ready!(self.send_early(cx))?;
        ready!(self.wire.flush(cx))?;
        self.dirty = false;
        if matches!(self.flight, Flight::Client | Flight::ClientEarly) {
            self.flight = Flight::ClientReply;
        }
        Poll::Ready(Ok(()))
    }
    pub(super) fn next_fragment(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Fragment, StreamError<I>>> {
        let fragmented = self.input.fragmented();
        loop {
            let packet = ready!(self.wire.read_packet(cx, fragmented))?;
            let ciphertext = packet[0] == record::DATA;
            let len = packet.len() - 5;
            // HRR precedes handshake keys (§4.2.10). Stop at the first
            // fragment of ClientHello2, even if it is one byte.
            if ciphertext
                && self.wire.receive.is_none()
                && let Early::Reject(skip) = &mut self.early
            {
                skip.discard(len)?;
                continue;
            }
            let fragment = match record::decode(packet, self.wire.receive.as_mut()) {
                Err(RecordError::Open {
                    source: AeadOpenError::Authentication { .. },
                }) if let Early::Reject(skip) = &mut self.early => {
                    skip.discard(len)?;
                    continue;
                }
                result => result?,
            };
            fragment.check_interleaving(fragmented)?;
            if matches!(self.early, Early::Reject(_))
                && (ciphertext || matches!(fragment, Fragment::Handshake(_)))
            {
                self.early = Early::Off;
            }
            if let Fragment::Data(bytes) = &fragment
                && let Early::Receiving {
                    remaining,
                    empty,
                    data,
                    ..
                } = &mut self.early
            {
                *remaining = remaining
                    .checked_sub(bytes.len() as u32)
                    .ok_or(RecordError::ContentType { kind: record::DATA })?;
                if bytes.is_empty() {
                    *empty = empty
                        .checked_sub(1)
                        .ok_or(RecordError::ControlRecordLimit)?;
                } else {
                    data.extend_from_slice(bytes);
                }
                continue;
            }
            return Poll::Ready(Ok(fragment));
        }
    }
}
