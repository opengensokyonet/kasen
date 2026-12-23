//! The encoding rules of the handshake messages, written from the protocol
//! text. A failure names the sections whose rules the input breaks.
//!
//! An input may break several rules, and the protocol does not say which to
//! report. So a rule that leaves the message decodable is recorded as soon as
//! the octets read so far break it, and the decoding goes on; only what stops
//! the decoding returns at once, with what was recorded before it.

/// A rule of the protocol that an input breaks.
#[derive(Clone, Copy, Debug)]
pub struct Rule {
    /// The alert it calls for (RFC 9846 §6): the one the rule's section
    /// names, and otherwise decode_error for what does not have the syntax
    /// and illegal_parameter for what has it and is still wrong (§6.2).
    pub alert: u8,
    pub text: &'static str,
}

const fn decode(text: &'static str) -> Rule {
    Rule { alert: 50, text }
}

const fn illegal(text: &'static str) -> Rule {
    Rule { alert: 47, text }
}

const fn unexpected(text: &'static str) -> Rule {
    Rule { alert: 10, text }
}

const fn version(text: &'static str) -> Rule {
    Rule { alert: 70, text }
}

const fn missing(text: &'static str) -> Rule {
    Rule { alert: 109, text }
}

/// RFC 9846 §3: the presentation language; a vector or field that does not
/// fit what holds it.
const SHORT: Rule = decode("§3.4: truncated");
const RANGE: Rule = decode("§3.4: vector length out of its range");
const TRAILING: Rule = decode("§4.3, §6.2: data left over");

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    ClientHello,
    ServerHello,
    EncryptedExtensions,
    CertificateRequest,
    X509Certificate,
    RawPublicKeyCertificate,
    CertificateVerify,
    NewSessionTicket,
    FinishedSha256,
    FinishedSha384,
    MessageHash,
}

impl Kind {
    pub fn of(selector: u8) -> Self {
        match selector % 11 {
            0 => Self::ClientHello,
            1 => Self::ServerHello,
            2 => Self::EncryptedExtensions,
            3 => Self::CertificateRequest,
            4 => Self::X509Certificate,
            5 => Self::RawPublicKeyCertificate,
            6 => Self::CertificateVerify,
            7 => Self::NewSessionTicket,
            8 => Self::FinishedSha256,
            9 => Self::FinishedSha384,
            _ => Self::MessageHash,
        }
    }

    pub fn handshake_type(self) -> u8 {
        match self {
            Self::ClientHello => 1,
            Self::ServerHello => 2,
            Self::EncryptedExtensions => 8,
            Self::CertificateRequest => 13,
            Self::X509Certificate | Self::RawPublicKeyCertificate => 11,
            Self::CertificateVerify => 15,
            Self::NewSessionTicket => 4,
            Self::FinishedSha256 | Self::FinishedSha384 => 20,
            Self::MessageHash => 254,
        }
    }
}

struct Cursor<'a>(&'a [u8]);

impl<'a> Cursor<'a> {
    fn take(&mut self, len: usize) -> Result<&'a [u8], Rule> {
        let (taken, rest) = self.0.split_at_checked(len).ok_or(SHORT)?;
        self.0 = rest;
        Ok(taken)
    }

    fn number(&mut self, width: usize) -> Result<usize, Rule> {
        Ok(self
            .take(width)?
            .iter()
            .fold(0, |value, &octet| value << 8 | usize::from(octet)))
    }

    /// A vector `<min..max>` with a length field of `width` octets.
    fn vector(&mut self, width: usize, min: usize, max: usize) -> Result<Cursor<'a>, Rule> {
        let len = self.number(width)?;
        if len < min || len > max {
            return Err(RANGE);
        }
        Ok(Cursor(self.take(len)?))
    }

    fn end(&self) -> Result<(), Rule> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(TRAILING)
        }
    }

    /// A list of two-octet code points that takes the rest of the vector.
    fn code_points(width: usize, data: &mut Self, max: usize) -> Result<(), Rule> {
        let list = data.vector(width, 2, max)?;
        if list.0.len() % 2 != 0 {
            return Err(decode("§3.4: list length not a multiple of the element"));
        }
        Ok(())
    }
}

/// The message an extension block belongs to.
#[derive(Clone, Copy, PartialEq, Eq)]
enum In {
    Ch,
    Sh,
    Hrr,
    Ee,
    Cr,
    Ct,
    Nst,
}

/// The table of §4.3, with RFC 9001 §8.2 and RFC 9849, for the extensions
/// whose structure the messages are read with. `None` for any other type,
/// which is ignored (§9.3).
fn allowed(extension: usize, message: In) -> Option<bool> {
    use In::*;
    let messages: &[In] = match extension {
        0 => &[Ch, Ee, Cr],
        10 | 16 | 19 | 20 | 57 => &[Ch, Ee],
        13 | 50 => &[Ch, Cr],
        18 => &[Ch, Cr, Ct],
        41 => &[Ch, Sh],
        42 => &[Ch, Ee, Nst],
        43 => &[Ch, Sh, Hrr],
        44 => &[Ch, Hrr],
        45 => &[Ch],
        51 => &[Ch, Sh, Hrr],
        0xfe0d => &[Ch, Ee, Hrr],
        _ => return None,
    };
    Some(messages.contains(&message))
}

/// Checks the data of a recognized extension: its syntax is the result, and
/// the other rules it breaks go to `broken`.
fn extension_data(
    extension: usize,
    message: In,
    mut data: Cursor<'_>,
    broken: &mut Vec<Rule>,
) -> Result<(), Rule> {
    const U16: usize = 0xffff;
    match extension {
        0 if message != In::Ee => {
            // RFC 6066 §3: a list, no two names of one type; host_name is
            // the only type defined, and the data of any other begins with a
            // 16-bit length, so it is ignored (§9.3), also when it repeats.
            let mut list = data.vector(2, 1, U16)?;
            let mut host_names = 0;
            while !list.0.is_empty() {
                if list.number(1)? != 0 {
                    list.vector(2, 0, U16)?;
                    continue;
                }
                host_names += 1;
                if host_names == 2 {
                    broken.push(illegal("RFC 6066 §3: two names of one type"));
                }
                list.vector(2, 1, U16)?;
            }
        }
        10 => Cursor::code_points(2, &mut data, U16)?,
        13 | 50 => Cursor::code_points(2, &mut data, U16 - 1)?,
        16 => {
            let mut list = data.vector(2, 2, U16)?;
            let mut names = 0;
            // The list is not empty, so it has at least one name.
            while !list.0.is_empty() {
                names += 1;
                if message == In::Ee && names == 2 {
                    broken.push(illegal("RFC 7301 §3.1: the server selects one protocol"));
                }
                list.vector(1, 1, 255)?;
            }
        }
        18 if message == In::Ct => {
            let mut list = data.vector(2, 1, U16)?;
            while !list.0.is_empty() {
                list.vector(2, 1, U16)?;
            }
        }
        19 | 20 => {
            if message == In::Ch {
                data.vector(1, 1, 255)?;
            } else {
                data.take(1)?;
            }
        }
        41 if message == In::Ch => {
            let mut identities = data.vector(2, 7, U16)?;
            let mut count = 0;
            while !identities.0.is_empty() {
                identities.vector(2, 1, U16)?;
                identities.take(4)?;
                count += 1;
            }
            const EACH: Rule = illegal("§4.3.11: one binder for each identity");
            let mut binders = data.vector(2, 33, U16)?;
            while !binders.0.is_empty() {
                count -= 1;
                if count == -1 {
                    broken.push(EACH);
                }
                binders.vector(1, 32, 255)?;
            }
            if count > 0 {
                broken.push(EACH);
            }
        }
        41 => {
            data.take(2)?;
        }
        42 if message == In::Nst => {
            data.take(4)?;
        }
        43 => {
            if message == In::Ch {
                Cursor::code_points(1, &mut data, 254)?;
            } else {
                data.take(2)?;
            }
        }
        44 => {
            data.vector(2, 1, U16)?;
        }
        45 => {
            data.vector(1, 1, 255)?;
        }
        51 => match message {
            In::Ch => {
                let mut list = data.vector(2, 0, U16)?;
                let mut groups = Vec::new();
                while !list.0.is_empty() {
                    let group = list.number(2)?;
                    if groups.contains(&group) {
                        broken.push(illegal("§4.3.8: two shares of one group"));
                    }
                    groups.push(group);
                    list.vector(2, 1, U16)?;
                }
            }
            In::Sh => {
                data.take(2)?;
                data.vector(2, 1, U16)?;
            }
            _ => {
                data.take(2)?;
            }
        },
        // Kept as opaque octets.
        57 | 0xfe0d => return Ok(()),
        // server_name in EncryptedExtensions, signed_certificate_timestamp
        // as a request, early_data outside a ticket: empty.
        _ => {}
    }
    data.end()
}

/// Checks a block and returns its types in order. The result fails where the
/// block's own framing does; what its extensions break goes to `broken`.
fn block(block: Cursor<'_>, message: In, broken: &mut Vec<Rule>) -> Result<Vec<usize>, Rule> {
    let mut seen = Vec::new();
    let framing = extensions(block, message, &mut seen, broken);
    if seen
        .iter()
        .any(|&extension| allowed(extension, message) == Some(false))
    {
        // A ServerHello without supported_versions is of an earlier version,
        // where TLS 1.3 has not moved the extension elsewhere (§4.2.3). Only
        // the whole block tells that it has none.
        if message != In::Sh || seen.contains(&43) {
            broken.push(illegal("§4.3: extension not specified for this message"));
        } else if framing.is_ok() {
            broken.push(version(
                "§4.2.3: no supported_versions, but an extension TLS 1.3 moved away",
            ));
        }
    }
    framing.map(|()| seen)
}

/// Checks the extensions of a block but for whether `message` may have them,
/// and adds each type to `seen` as it is read.
fn extensions(
    mut block: Cursor<'_>,
    message: In,
    seen: &mut Vec<usize>,
    broken: &mut Vec<Rule>,
) -> Result<(), Rule> {
    while !block.0.is_empty() {
        if message == In::Ch && seen.last() == Some(&41) {
            broken.push(illegal("§4.3.11: pre_shared_key is not last"));
        }
        let extension = block.number(2)?;
        let twice = seen.contains(&extension);
        seen.push(extension);
        if twice {
            broken.push(illegal("§4.3: an extension type appears twice"));
        }
        let data = block.vector(2, 0, 0xffff)?;
        if !twice && allowed(extension, message) == Some(true) {
            // The data is length-delimited: the block goes on after a failure
            // within it.
            if let Err(rule) = extension_data(extension, message, data, broken) {
                broken.push(rule);
            }
        }
    }
    Ok(())
}

/// Rewrites `message`, which ends with the extension block `octets` and breaks
/// no rule, without the names of unknown types in its server_name, and without
/// a server_name that has no other.
fn drop_unknown_names(message: &mut Vec<u8>, octets: &[u8]) -> Result<(), Rule> {
    let mut kept = Vec::new();
    let mut block = Cursor(octets);
    while !block.0.is_empty() {
        let start = block.0;
        let extension = block.number(2)?;
        let mut data = block.vector(2, 0, 0xffff)?;
        if extension != 0 {
            kept.extend_from_slice(&start[..start.len() - block.0.len()]);
            continue;
        }
        let mut list = data.vector(2, 1, 0xffff)?;
        while !list.0.is_empty() {
            let host_name = list.number(1)? == 0;
            let name = list.vector(2, 0, 0xffff)?.0;
            if host_name {
                let len = name.len();
                kept.extend_from_slice(&[0, 0]);
                for field in [len + 5, len + 3] {
                    kept.extend_from_slice(&(field as u16).to_be_bytes());
                }
                kept.push(0);
                kept.extend_from_slice(&(len as u16).to_be_bytes());
                kept.extend_from_slice(name);
            }
        }
    }
    message.truncate(message.len() - octets.len() - 2);
    message.extend_from_slice(&(kept.len() as u16).to_be_bytes());
    message.extend_from_slice(&kept);
    let len = (message.len() - 4) as u32;
    message[1..4].copy_from_slice(&len.to_be_bytes()[1..]);
    Ok(())
}

/// Checks a ClientHello and returns its extension block.
fn client_hello<'a>(body: &mut Cursor<'a>, broken: &mut Vec<Rule>) -> Result<&'a [u8], Rule> {
    if body.number(2)? != 0x0303 {
        broken.push(version("§4.2.2: legacy_version is not 0x0303"));
    }
    body.take(32)?;
    body.vector(1, 0, 32)?;
    Cursor::code_points(2, body, 0xfffe)?;
    let compression = body.vector(1, 1, 255)?.0;
    // Without supported_versions, or a block at all, this is a ClientHello of
    // an earlier version. It may have a block too short for the bound of TLS
    // 1.3, and offer other compression methods (§4.2.2, Appendix E.2).
    if body.0.is_empty() {
        return Err(version("§4.2.2: a ClientHello without extensions"));
    }
    let extensions = body.vector(2, 0, 0xffff)?;
    let octets = extensions.0;
    if !block(extensions, In::Ch, broken)?.contains(&43) {
        broken.push(version("§4.2.2: a ClientHello of an earlier version"));
    } else if compression != [0] {
        broken.push(illegal(
            "§4.2.2: compression methods are not the null method",
        ));
    }
    Ok(octets)
}

fn server_hello(body: &mut Cursor<'_>, broken: &mut Vec<Rule>) -> Result<(), Rule> {
    /// SHA-256 of "HelloRetryRequest" (§4.2.3).
    const RETRY: [u8; 32] = [
        0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8,
        0x91, 0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8,
        0x33, 0x9c,
    ];
    if body.number(2)? != 0x0303 {
        broken.push(version("§4.2.3: legacy_version is not 0x0303"));
    }
    let message = if body.take(32)? == RETRY {
        In::Hrr
    } else {
        In::Sh
    };
    body.vector(1, 0, 32)?;
    body.take(2)?;
    if body.number(1)? != 0 {
        broken.push(illegal("§4.2.3: legacy_compression_method is not 0"));
    }
    // That supported_versions selects TLS 1.3 (§4.3.1) is a rule of the
    // handshake, not of the message. Without a block, or with one too short
    // to hold it, this is a ServerHello of an earlier version (§4.2.3,
    // Appendix E.1); a HelloRetryRequest exists only in TLS 1.3.
    let earlier = version("§4.2.3: a ServerHello of an earlier version");
    if message == In::Sh && body.0.is_empty() {
        return Err(earlier);
    }
    let extensions = body.vector(2, 0, 0xffff)?;
    if extensions.0.len() < 6 {
        return Err(if message == In::Sh { earlier } else { RANGE });
    }
    block(extensions, message, broken)?;
    Ok(())
}

fn certificate(
    body: &mut Cursor<'_>,
    raw_public_key: bool,
    broken: &mut Vec<Rule>,
) -> Result<(), Rule> {
    body.vector(1, 0, 255)?;
    let mut list = body.vector(3, 0, 0xff_ffff)?;
    let mut entries = 0;
    while !list.0.is_empty() {
        entries += 1;
        if raw_public_key && entries == 2 {
            broken.push(illegal("§4.5.1: more than one raw public key"));
        }
        list.vector(3, 1, 0xff_ffff)?;
        block(list.vector(2, 0, 0xffff)?, In::Ct, broken)?;
    }
    Ok(())
}

/// A message that breaks no rule.
pub struct Accepted {
    /// How many octets it takes.
    pub len: usize,
    /// The octets it must be written as.
    pub written: Vec<u8>,
}

/// The message at the start of `input` as `kind`, or the rules it breaks, at
/// least one.
pub fn message(kind: Kind, input: &[u8]) -> Result<Accepted, Vec<Rule>> {
    let mut broken = Vec::new();
    match decoded(kind, input, &mut broken) {
        Ok(expected) if broken.is_empty() => return Ok(expected),
        Ok(_) => {}
        Err(rule) => broken.push(rule),
    }
    Err(broken)
}

fn decoded(kind: Kind, input: &[u8], broken: &mut Vec<Rule>) -> Result<Accepted, Rule> {
    let mut input = Cursor(input);
    let start = input.0;
    if input.number(1)? != usize::from(kind.handshake_type()) {
        return Err(unexpected("§4: a message of another type"));
    }
    let mut body = input.vector(3, 0, 0xff_ffff)?;
    let len = start.len() - input.0.len();
    let mut written = start[..len].to_vec();
    // The block at the message's end that may have a list of server names.
    let mut names_in = None;
    match kind {
        Kind::ClientHello => names_in = Some(client_hello(&mut body, broken)?),
        Kind::ServerHello => server_hello(&mut body, broken)?,
        Kind::EncryptedExtensions => {
            block(body.vector(2, 0, 0xffff)?, In::Ee, broken)?;
        }
        Kind::CertificateRequest => {
            body.vector(1, 0, 255)?;
            let extensions = body.vector(2, 0, 0xffff)?;
            names_in = Some(extensions.0);
            if !block(extensions, In::Cr, broken)?.contains(&13) {
                broken.push(missing("§4.4.2: signature_algorithms is absent"));
            }
        }
        Kind::X509Certificate => certificate(&mut body, false, broken)?,
        Kind::RawPublicKeyCertificate => certificate(&mut body, true, broken)?,
        Kind::CertificateVerify => {
            body.take(2)?;
            body.vector(2, 0, 0xffff)?;
        }
        Kind::NewSessionTicket => {
            let lifetime = body.number(4)?;
            body.take(4)?;
            body.vector(1, 0, 255)?;
            body.vector(2, 1, 0xffff)?;
            block(body.vector(2, 0, 0xffff)?, In::Nst, broken)?;
            written[4..8].copy_from_slice(&(lifetime.min(604_800) as u32).to_be_bytes());
        }
        Kind::FinishedSha256 => {
            body.take(32)?;
        }
        Kind::FinishedSha384 => {
            body.take(48)?;
        }
        Kind::MessageHash => {
            body.take(32)?;
        }
    }
    body.end()?;
    if broken.is_empty()
        && let Some(octets) = names_in
    {
        drop_unknown_names(&mut written, octets)?;
    }
    Ok(Accepted { len, written })
}
