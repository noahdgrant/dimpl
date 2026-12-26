//! The extension server_name of RFC 6066, section 3: the client says which server it wants.

use alloc::vec::Vec;
use core::net::IpAddr;

use nom::bytes::complete::take;
use nom::error::{Error, ErrorKind};
use nom::number::complete::{be_u8, be_u16};
use nom::{Err, IResult};

const HOST_NAME: u8 = 0;

/// Whether this is a name that the extension can have: a DNS name in ASCII, without a dot at its
/// end, and not an IP address.
pub fn is_host_name(name: &str) -> bool {
    let is_label = |label: &str| {
        // RFC 1035, section 2.3.4. The underscore is in no host name, but in use.
        (1..=63).contains(&label.len())
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    };
    name.len() <= 253 && name.split('.').all(is_label) && name.parse::<IpAddr>().is_err()
}

/// The data of the extension in a ClientHello, for a name of [`is_host_name`].
pub fn serialize_host_name(name: &str) -> Vec<u8> {
    let length = name.len() as u16;
    let mut out = Vec::with_capacity(5 + name.len());
    out.extend_from_slice(&(length + 3).to_be_bytes());
    out.push(HOST_NAME);
    out.extend_from_slice(&length.to_be_bytes());
    out.extend_from_slice(name.as_bytes());
    out
}

/// The host name in the extension of a ClientHello. It is `None` if there is none that
/// [`is_host_name`] takes: RFC 6066 lets a server go on without a name that it does not know.
pub fn parse_host_name(input: &[u8]) -> IResult<&[u8], Option<&str>> {
    let malformed = |at| Err(Err::Failure(Error::new(at, ErrorKind::LengthValue)));
    let (input, length) = be_u16(input)?;
    let (rest, mut names) = take(length)(input)?;
    if names.is_empty() || !rest.is_empty() {
        return malformed(rest);
    }
    let mut host_name = None;
    while !names.is_empty() {
        // Names of all types have a length of 16 bits first.
        let (after, name_type) = be_u8(names)?;
        let (after, length) = be_u16(after)?;
        let (after, name) = take(length)(after)?;
        if name_type == HOST_NAME {
            if name.is_empty() || host_name.is_some() {
                return malformed(names);
            }
            host_name = Some(name);
        }
        names = after;
    }
    let host_name = host_name
        .and_then(|name| core::str::from_utf8(name).ok())
        .filter(|name| is_host_name(name));
    Ok((rest, host_name))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_dns_names_are_host_names() {
        let label = "a".repeat(63);
        let longest = format!("{label}.{label}.{label}.{}", "a".repeat(61));
        for name in [
            "localhost",
            "a.example.org",
            "xn--bcher-kva.example",
            &longest,
        ] {
            assert!(is_host_name(name), "{name}");
            let data = serialize_host_name(name);
            assert_eq!(parse_host_name(&data), Ok((&[][..], Some(name))));
        }
        let too_long = format!("{longest}a");
        let long_label = format!("{label}a.org");
        for name in [
            "",
            "example.org.",
            ".org",
            "a..b",
            "192.0.2.1",
            "2001:db8::1",
            "[2001:db8::1]",
            "b\u{fc}cher.example",
            "a b",
            "a\0",
            &too_long,
            &long_label,
        ] {
            assert!(!is_host_name(name), "{name}");
            if !name.is_empty() {
                let data = serialize_host_name(name);
                assert_eq!(parse_host_name(&data), Ok((&[][..], None)), "{name}");
            }
        }
    }

    #[test]
    fn names_of_other_types_are_passed_over() {
        let data = [0, 9, 7, 0, 1, 9, 0, 0, 2, b'a', b'b'];
        assert_eq!(parse_host_name(&data), Ok((&[][..], Some("ab"))));
        assert_eq!(parse_host_name(&[0, 3, 7, 0, 0]), Ok((&[][..], None)));
    }

    #[test]
    fn malformed_lists_are_refused() {
        for data in [
            &[][..],
            &[0, 0],
            &[0, 3, 0, 0, 0],
            &[0, 4, 0, 0, 2, b'a'],
            &[0, 4, 0, 0, 1, b'a', 0],
            &[0, 5, 0, 0, 1, b'a'],
            &[0, 8, 0, 0, 1, b'a', 0, 0, 1, b'b'],
        ] {
            assert!(parse_host_name(data).is_err(), "{data:?}");
        }
    }
}
