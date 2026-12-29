//! Track framing across records without buffering handshake bodies. The
//! handshake kernel owns message validation, size limits and reassembly.
use crate::RecordError;
use kasen_handshake::message::HandshakeType;

#[derive(Default)]
pub(super) struct Input {
    header: [u8; 4],
    filled: usize,
    remaining: usize,
    seen_ccs: bool,
    cancellations: u8,
}

impl Input {
    pub fn fragmented(&self) -> bool {
        self.filled != 0
    }

    /// Consume an entire handshake record once. A full header stays in
    /// place until the last body byte, including over a short read.
    pub fn handshake(&mut self, mut record: &[u8]) -> Result<(), RecordError> {
        while !record.is_empty() {
            if self.filled < 4 {
                let take = (4 - self.filled).min(record.len());
                self.header[self.filled..self.filled + take].copy_from_slice(&record[..take]);
                self.filled += take;
                record = &record[take..];
                if self.filled < 4 {
                    break;
                }
                let [_, hi, mid, lo] = self.header;
                self.remaining = u32::from_be_bytes([0, hi, mid, lo]) as usize;
            }
            let take = self.remaining.min(record.len());
            self.remaining -= take;
            record = &record[take..];
            if self.remaining == 0 {
                self.filled = 0;
                // RFC 8446 §5.1. Also covers HelloRetryRequest.
                if !record.is_empty()
                    && matches!(
                        HandshakeType::new(self.header[0]),
                        HandshakeType::CLIENT_HELLO
                            | HandshakeType::SERVER_HELLO
                            | HandshakeType::FINISHED
                            | HandshakeType::END_OF_EARLY_DATA
                            | HandshakeType::KEY_UPDATE
                    )
                {
                    return Err(RecordError::Boundary);
                }
            }
        }
        Ok(())
    }

    pub fn compatibility_record(&mut self, after_hello: bool) -> Result<(), RecordError> {
        if !after_hello {
            return Err(RecordError::ChangeCipherSpec);
        }
        if self.seen_ccs {
            return Err(RecordError::RepeatedChangeCipherSpec);
        }
        self.seen_ccs = true;
        Ok(())
    }

    pub fn cancellation(&mut self) -> Result<(), RecordError> {
        if self.cancellations >= 2 {
            return Err(RecordError::HandshakeWarningLimit);
        }
        self.cancellations += 1;
        Ok(())
    }
}
