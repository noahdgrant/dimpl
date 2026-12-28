use alloc::vec::Vec;

use subtle::ConstantTimeEq;

use crate::buffer::Buf;
use crate::crypto::{CryptoProvider, HmacProvider};
use crate::dtls12::message::{Body, ClientHello, Cookie, DTLSRecord, Handshake, Header};
use crate::dtls12::message::{HelloVerifyRequest, MessageType};
use crate::types::{ContentType, ProtocolVersion, Sequence};
use crate::{CryptoError, CryptoOperation, Error};

/// How many HelloVerifyRequests a client can have had before a ClientHello that is taken. It gets
/// another when its cookie is too old, or was lost with a server that restarted.
const MAX_VERIFY_REQUESTS: u16 = 4;

/// Of RFC 5246, section 7.2.
const PROTOCOL_VERSION: u8 = 70;

/// What a DTLS 1.2 server does with a datagram that may begin a handshake: see
/// [`verify_client_hello`].
#[derive(Debug, Clone)]
pub enum HelloVerdict {
    /// Nothing. It is no ClientHello, or one that cannot be read or is in fragments.
    Ignore,
    /// Send this HelloVerifyRequest to the address. The client repeats its hello with the cookie in it.
    SendCookie(Vec<u8>),
    /// Send this alert, `protocol_version`, to the address: the client does not have DTLS 1.2
    /// (RFC 7925, section 18).
    RefuseVersion(Vec<u8>),
    /// The client is at this address, and [`Dtls::handle_client_hello`](crate::Dtls::handle_client_hello)
    /// can start a session with it.
    Verified(VerifiedClientHello),
}

/// A ClientHello with a cookie that was sent to its address.
///
/// Only [`verify_client_hello`] makes one.
#[derive(Debug, Clone)]
pub struct VerifiedClientHello {
    random: [u8; 32],
    message_seq: u16,
    record_seq: u64,
    record: Vec<u8>,
}

impl VerifiedClientHello {
    /// The random that the client chose for this handshake.
    ///
    /// [`Dtls::client_random`](crate::Dtls::client_random) gives that of a session. If it is that of a
    /// client of this side, somebody has sent back this side's own hello.
    pub fn random(&self) -> [u8; 32] {
        self.random
    }

    pub(crate) fn message_seq(&self) -> u16 {
        self.message_seq
    }

    pub(crate) fn record_seq(&self) -> u64 {
        self.record_seq
    }

    pub(crate) fn record(&self) -> &[u8] {
        &self.record
    }
}

/// Answer a datagram of a client that has no session, and keep nothing.
///
/// A DTLS 1.2 server that has this in front of its sessions only makes one for a client that has shown
/// that it is at its address (RFC 6347, section 4.2.1). No answer is longer than what it answers.
///
/// `address` is the client's, in any form that differs between addresses. A cookie is only good for the
/// address it was made for. It is also only good with one of the `secrets`. The first makes new cookies.
/// To change it, put another in front, and leave the last one behind it for a while, for the clients
/// that have a cookie already.
///
/// Only the first record of the datagram counts, and it has to have all of the ClientHello. A client
/// whose hello is in fragments gets no answer, as the first ones would have to be kept.
///
/// ```
/// # #[cfg(feature = "rust-crypto")]
/// # {
/// use dimpl::crypto::rust_crypto::default_provider;
/// use dimpl::{HelloVerdict, verify_client_hello};
///
/// let (new, old) = ([1; 32], [2; 32]);
/// let datagram = b"not DTLS";
/// match verify_client_hello(&default_provider(), &[&new, &old], b"192.0.2.1:5684", datagram) {
///     HelloVerdict::Ignore => {}
///     HelloVerdict::SendCookie(_answer) | HelloVerdict::RefuseVersion(_answer) => { /* send it */ }
///     HelloVerdict::Verified(_hello) => { /* Dtls::handle_client_hello of a new server */ }
/// }
/// # }
/// ```
pub fn verify_client_hello(
    provider: &CryptoProvider,
    secrets: &[&[u8]],
    address: &[u8],
    datagram: &[u8],
) -> HelloVerdict {
    let Some((record, message_seq, hello)) = parse(datagram) else {
        return HelloVerdict::Ignore;
    };
    if !hello.offers_dtls12() {
        return HelloVerdict::RefuseVersion(refuse_version(&record, &hello));
    }
    let hmac = provider.hmac_provider;
    let is_good = |secret: &&[u8]| verify_cookie(hmac, secret, address, &hello);
    if secrets.iter().any(is_good) {
        // A client that has a cookie has had a HelloVerifyRequest for each message before this one.
        if !(1..=MAX_VERIFY_REQUESTS).contains(&message_seq) {
            return HelloVerdict::Ignore;
        }
        return HelloVerdict::Verified(VerifiedClientHello {
            random: hello.random.bytes,
            message_seq,
            record_seq: record.sequence.sequence_number,
            record: datagram[..record.fragment_range.end].to_vec(),
        });
    }
    if message_seq >= MAX_VERIFY_REQUESTS {
        return HelloVerdict::Ignore;
    }
    let cookie = secrets
        .first()
        .and_then(|secret| compute_cookie(hmac, secret, address, &hello).ok());
    match cookie {
        Some(cookie) => HelloVerdict::SendCookie(request_cookie(&record, message_seq, cookie)),
        None => HelloVerdict::Ignore,
    }
}

/// The cookie of a ClientHello. It is for the parameters that a client repeats as they were (RFC 6347,
/// section 4.2.1). The cipher suites that we do not know are left out.
pub fn compute_cookie(
    hmac: &dyn HmacProvider,
    secret: &[u8],
    address: &[u8],
    hello: &ClientHello,
) -> Result<Cookie, Error> {
    let mut data = Buf::new();
    data.extend_from_slice(&(address.len() as u64).to_be_bytes());
    data.extend_from_slice(address);
    data.extend_from_slice(&hello.client_version.as_u16().to_be_bytes());
    hello.random.serialize(&mut data);
    data.push(hello.session_id.len() as u8);
    data.extend_from_slice(&hello.session_id);
    data.push(hello.cipher_suites.len() as u8);
    for suite in &hello.cipher_suites {
        data.extend_from_slice(&suite.as_u16().to_be_bytes());
    }
    for method in &hello.compression_methods {
        data.push(method.as_u8());
    }
    let tag = hmac
        .hmac_sha256(secret, &data)
        .map_err(Error::CryptoError)?;
    Cookie::try_new(&tag)
        .map_err(|_| CryptoError::OperationFailed(CryptoOperation::ComputeCookie).into())
}

/// Whether the ClientHello has the cookie that [`compute_cookie`] makes for it.
pub fn verify_cookie(
    hmac: &dyn HmacProvider,
    secret: &[u8],
    address: &[u8],
    hello: &ClientHello,
) -> bool {
    compute_cookie(hmac, secret, address, hello).is_ok_and(|expected| {
        // Constant-time, against timing attacks. A cookie of another length is not equal.
        expected.as_ref().ct_eq(hello.cookie.as_ref()).into()
    })
}

/// The first record of a datagram, with the number of the message in it, if it has all of a ClientHello
/// and nothing else.
fn parse(datagram: &[u8]) -> Option<(DTLSRecord, u16, ClientHello)> {
    let (_, record) = DTLSRecord::parse(datagram, 0, 0).ok()?;
    if record.content_type != ContentType::Handshake || record.sequence.epoch != 0 {
        return None;
    }
    let (body, header) = Handshake::parse_header(record.fragment(datagram)).ok()?;
    let is_whole = header.fragment_offset == 0
        && header.fragment_length == header.length
        && body.len() == header.length as usize;
    if header.msg_type != MessageType::ClientHello || !is_whole {
        return None;
    }
    let (rest, hello) = ClientHello::parse(body, 0).ok()?;
    rest.is_empty()
        .then_some((record, header.message_seq, hello))
}

fn refuse_version(hello_record: &DTLSRecord, hello: &ClientHello) -> Vec<u8> {
    // A client with nothing later may drop a record of a version that it does not have.
    let version = match hello.client_version {
        ProtocolVersion::DTLS1_0 => ProtocolVersion::DTLS1_0,
        _ => ProtocolVersion::DTLS1_2,
    };
    let sequence = hello_record.sequence;
    record(
        ContentType::Alert,
        version,
        sequence,
        &[2, PROTOCOL_VERSION],
    )
}

fn request_cookie(hello_record: &DTLSRecord, message_seq: u16, cookie: Cookie) -> Vec<u8> {
    let mut body = Buf::new();
    // The version is DTLS 1.0 whatever we support (RFC 6347, section 4.2.1).
    HelloVerifyRequest::new(ProtocolVersion::DTLS1_0, cookie).serialize(&mut body);
    let length = body.len() as u32;
    let handshake = Handshake {
        header: Header {
            msg_type: MessageType::HelloVerifyRequest,
            length,
            message_seq,
            fragment_offset: 0,
            fragment_length: length,
        },
        body: Body::Fragment(0..body.len()),
    };
    let mut fragment = Buf::new();
    handshake.serialize(&body, &mut fragment);
    // The record has the number of the one that it answers (the same section).
    let sequence = hello_record.sequence;
    record(
        ContentType::Handshake,
        ProtocolVersion::DTLS1_2,
        sequence,
        &fragment,
    )
}

fn record(
    content_type: ContentType,
    version: ProtocolVersion,
    sequence: Sequence,
    fragment: &[u8],
) -> Vec<u8> {
    let record = DTLSRecord {
        content_type,
        version,
        sequence,
        length: fragment.len() as u16,
        fragment_range: 0..fragment.len(),
    };
    let mut out = Buf::new();
    record.serialize(fragment, &mut out);
    out.to_vec()
}
