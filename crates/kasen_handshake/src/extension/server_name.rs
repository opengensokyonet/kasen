//! The `server_name` extension (RFC 6066 §3).
//!
//! In a ClientHello and a CertificateRequest (RFC 9261 §4) its data is a
//! list of names, at most one of each type. host_name is the only type there
//! is, so the data that is used is one [`ServerName`]. The reader skips names
//! of other types, and an extension with those alone counts as absent. In
//! EncryptedExtensions the data is empty.

use crate::{vector::LengthOutOfRangeError, width::Width};

/// The data of a `server_name` extension in a ClientHello or a
/// CertificateRequest: one host_name.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ServerName<C> {
    host_name: C,
}

/// The name type of host_name.
const HOST_NAME: u8 = 0;

impl<C: AsRef<[u8]>> ServerName<C> {
    /// The list that holds `host_name`, the bytes of a DNS host name.
    ///
    /// # Errors
    ///
    /// [`LengthOutOfRangeError`] if `host_name` is empty or longer than 65530
    /// bytes, so that the list fits the extension.
    pub fn new(host_name: C) -> Result<Self, LengthOutOfRangeError> {
        LengthOutOfRangeError::check(host_name.as_ref().len(), 1..=Width::U16.max() - 5)?;
        Ok(Self { host_name })
    }

    /// The number of bytes [`codec::write_server_name`] writes.
    pub fn encoded_len(&self) -> usize {
        5 + self.host_name.as_ref().len()
    }
}

impl<C> ServerName<C> {
    /// The host name.
    pub fn host_name(&self) -> &C {
        &self.host_name
    }
}

pub mod codec {
    //! Reading and writing `server_name` data.

    use super::{HOST_NAME, ServerName};
    use crate::{
        alert::AlertDescription,
        source::read_u8,
        vector::{ReadBoundedVectorError, read_bounded_vector, write_length, write_vector},
        width::Width,
    };
    use bytes::{Buf, BufMut};
    use nitori_bytes::SplitTo;
    use nitori_io::error::IncompleteError;
    use snafu::{ResultExt, Snafu};

    /// Reads the data of a `server_name` extension in a ClientHello or a
    /// CertificateRequest: its host_name, or `None` if it has only names of
    /// other types.
    ///
    /// # Errors
    ///
    /// [`ReadServerNameError`].
    pub fn read_server_name<S: Buf + SplitTo>(
        src: &mut S,
    ) -> Result<Option<ServerName<S>>, ReadServerNameError> {
        use read_server_name_error::*;
        let mut list =
            read_bounded_vector(src, Width::U16, 1..=Width::U16.max()).context(ListSnafu)?;
        let mut host_name = None;
        while list.has_remaining() {
            let Some(name) = read_host_name(&mut list)? else {
                continue;
            };
            if host_name.replace(name).is_some() {
                return DuplicateHostNameSnafu.fail();
            }
        }
        Ok(host_name.map(|host_name| ServerName { host_name }))
    }

    /// Reads one name of a server name list, and returns it if it is a
    /// host_name.
    ///
    /// The data of every type begins with a 16-bit length (RFC 6066 §3), so a
    /// name of an unknown type can be skipped. A server ignores what it does
    /// not know in a ClientHello (RFC 9846 §9.3).
    fn read_host_name<S: Buf + SplitTo>(src: &mut S) -> Result<Option<S>, ReadServerNameError> {
        use read_server_name_error::*;
        let name_type = read_u8(src).context(NameTypeSnafu)?;
        let is_host_name = name_type == HOST_NAME;
        // Only a host_name is known not to be empty.
        let min = usize::from(is_host_name);
        let name =
            read_bounded_vector(src, Width::U16, min..=Width::U16.max()).context(HostNameSnafu)?;
        Ok(is_host_name.then_some(name))
    }

    /// Failures that [`read_server_name`] can produce.
    #[derive(Debug, Snafu)]
    #[snafu(module(read_server_name_error), visibility(pub(crate)))]
    pub enum ReadServerNameError {
        /// The list could not be read.
        #[snafu(display("server name list read failed"))]
        List {
            /// The failure of reading the list.
            source: ReadBoundedVectorError,
        },
        /// The name type of an entry could not be read.
        #[snafu(display("server name type read failed"))]
        NameType {
            /// The shortfall.
            source: IncompleteError,
        },
        /// A host name, or a name of another type to skip, could not be read.
        #[snafu(display("server name read failed"))]
        HostName {
            /// The failure of reading the name.
            source: ReadBoundedVectorError,
        },
        /// The list holds more than one host_name (RFC 6066 §3).
        #[snafu(display("server name list holds more than one host name"))]
        DuplicateHostName,
    }

    impl ReadServerNameError {
        /// The alert the failure calls for: illegal_parameter for a second
        /// host name, decode_error otherwise.
        pub fn alert(&self) -> AlertDescription {
            match self {
                Self::DuplicateHostName => AlertDescription::ILLEGAL_PARAMETER,
                _ => AlertDescription::DECODE_ERROR,
            }
        }
    }

    /// Writes the data of a `server_name` extension in a ClientHello or a
    /// CertificateRequest.
    ///
    /// # Panics
    ///
    /// If `dst` has no room for what it writes, as [`BufMut`] does.
    pub fn write_server_name<C: AsRef<[u8]>>(dst: &mut impl BufMut, name: &ServerName<C>) {
        name.encode(dst)
    }

    impl<C: AsRef<[u8]>> ServerName<C> {
        pub(crate) fn encode(&self, dst: &mut impl BufMut) {
            let host_name = self.host_name.as_ref();
            write_length(dst, Width::U16, 3 + host_name.len());
            dst.put_u8(HOST_NAME);
            write_vector(dst, Width::U16, host_name)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        ServerName,
        codec::{ReadServerNameError, read_server_name},
    };
    use crate::alert::AlertDescription;
    use alloc::vec;

    fn read(mut bytes: &[u8]) -> Result<Option<ServerName<&[u8]>>, ReadServerNameError> {
        read_server_name(&mut bytes)
    }

    /// With its type and the lengths of it and of the list, 5 bytes, the name
    /// fits an extension of 65535 bytes.
    #[test]
    fn a_host_name_has_1_to_65530_bytes() {
        for (len, fits) in [(0, false), (1, true), (65_530, true), (65_531, false)] {
            assert_eq!(ServerName::new(vec![b'a'; len]).is_ok(), fits, "{len}");
        }
    }

    /// RFC 6066 §3: a list holds one name of a type at most. A second one is
    /// well formed but invalid, which calls for illegal_parameter
    /// (RFC 9846 §6).
    #[test]
    fn a_second_host_name_fails_with_illegal_parameter() {
        let error = read(&[0, 8, 0, 0, 1, b'a', 0, 0, 1, b'b']).unwrap_err();
        assert!(matches!(error, ReadServerNameError::DuplicateHostName));
        assert_eq!(error.alert(), AlertDescription::ILLEGAL_PARAMETER);
    }

    /// RFC 6066 §3: neither the list nor a host_name is empty.
    #[test]
    fn an_empty_list_or_host_name_is_a_decode_error() {
        let list = read(&[0, 0]).unwrap_err();
        assert!(matches!(list, ReadServerNameError::List { .. }));
        assert_eq!(list.alert(), AlertDescription::DECODE_ERROR);
        let host_name = read(&[0, 3, 0, 0, 0]).unwrap_err();
        assert!(matches!(host_name, ReadServerNameError::HostName { .. }));
        assert_eq!(host_name.alert(), AlertDescription::DECODE_ERROR);
    }

    /// RFC 6066 §3: the data of every type begins with a 16-bit length, so the
    /// name of an unknown type is skipped (RFC 9846 §9.3).
    #[test]
    fn a_name_of_another_type_is_skipped() {
        let host_name = [0, 0, 1, b'a'];
        let other = [1, 0, 2, b'f', b'o'];
        let empty = [2, 0, 0];
        for (names, found) in [
            (&[&other[..], &host_name][..], Some(b"a")),
            (&[&host_name, &other], Some(b"a")),
            (&[&empty, &host_name, &other], Some(b"a")),
            (&[&other, &empty], None),
        ] {
            let names = names.concat();
            let list = [&[0, names.len() as u8][..], &names].concat();
            let name = read(&list).unwrap();
            assert_eq!(
                name.as_ref().map(|name| *name.host_name()),
                found.map(|name| &name[..]),
                "{list:?}"
            );
        }
    }

    /// The length of a skipped name is checked like that of a host_name.
    #[test]
    fn a_skipped_name_that_does_not_fit_the_list_is_a_decode_error() {
        for list in [&[0, 2, 1, 0][..], &[0, 4, 1, 0, 2, b'f']] {
            let error = read(list).unwrap_err();
            assert!(matches!(error, ReadServerNameError::HostName { .. }));
            assert_eq!(error.alert(), AlertDescription::DECODE_ERROR);
        }
    }
}
