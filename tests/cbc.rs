//! The DTLS 1.2 suites with AES-128-CBC and HMAC-SHA256, which only a server has, and only if its
//! config names them.

#![cfg(all(feature = "cbc", any(feature = "aws-lc-rs", feature = "rust-crypto")))]

mod cbc_client;
#[path = "ossl/mod.rs"]
mod ossl_helper;

use std::collections::VecDeque;
use std::sync::Arc;
use std::time::{Duration, Instant};

use cbc_client::{ALERT, APPLICATION_DATA, HANDSHAKE, HEADER_LEN, IV_LEN, MAC_LEN, Offer};
use cbc_client::{PSK_AES128_CBC_SHA256, Polled, Protection, Session, connect, poll, records};
use dimpl::crypto::Dtls12CipherSuite;
use dimpl::{Config, ConfigBuilder, ConfigError, Dtls, Error, PskClient, PskResolver};
use ossl_helper::{DtlsEvent, NO_ENCRYPT_THEN_MAC, OsslDtlsImpl};

const PSK: &[u8] = b"0123456789abcdef";

const PSK_CBC: Dtls12CipherSuite = Dtls12CipherSuite::PSK_AES128_CBC_SHA256;
const ECDSA_CBC: Dtls12CipherSuite = Dtls12CipherSuite::ECDHE_ECDSA_AES128_CBC_SHA256;
const PSK_CCM: Dtls12CipherSuite = Dtls12CipherSuite::PSK_AES128_CCM_8;

struct OnePsk;

impl PskResolver for OnePsk {
    fn resolve(&self, identity: &[u8]) -> Option<Vec<u8>> {
        (identity == b"device").then(|| PSK.to_vec())
    }
}

fn psk_server_with(builder: ConfigBuilder) -> Dtls {
    let builder = builder.with_psk_server(None, Arc::new(OnePsk));
    let now = Instant::now();
    let mut server = Dtls::new_12_psk(Arc::new(builder.build().expect("config")), now);
    server.handle_timeout(now).expect("start");
    poll(&mut server);
    server
}

fn builder(suites: &[Dtls12CipherSuite]) -> ConfigBuilder {
    Config::builder()
        .dtls12_cipher_suites(suites)
        .use_server_cookie(false)
}

fn offer(encrypt_then_mac: bool) -> Offer<'static> {
    Offer {
        suites: &[PSK_AES128_CBC_SHA256],
        encrypt_then_mac: encrypt_then_mac.then_some(&[]),
    }
}

fn session(encrypt_then_mac: bool) -> (Dtls, Session) {
    let mut server = psk_server_with(builder(&[PSK_CBC]));
    let connected = connect(&mut server, &offer(encrypt_then_mac), PSK);
    let (session, polled) = connected.expect("a session");
    assert!(polled.connected);
    assert_eq!(session.hello.encrypt_then_mac, encrypt_then_mac);
    (server, session)
}

/// What the server says to a datagram: neither an error nor an answer.
fn receive(server: &mut Dtls, packet: &[u8]) -> Vec<Vec<u8>> {
    server.handle_packet(packet).expect("no error");
    let Polled {
        packets,
        connected,
        data,
        close_notify,
    } = poll(server);
    assert!(packets.is_empty() && !connected && !close_notify);
    data
}

#[test]
fn encrypt_then_mac_is_used_if_and_only_if_the_client_offers_it() {
    for encrypt_then_mac in [false, true] {
        let (mut server, session) = session(encrypt_then_mac);
        let ping = session.ours.seal(APPLICATION_DATA, 1, b"ping");
        assert_eq!(receive(&mut server, &ping), [b"ping"]);

        server.send_application_data(b"pong").expect("send");
        let sent = records(&poll(&mut server).packets);
        assert_eq!(sent.len(), 1);
        assert_eq!(session.theirs.open(&sent[0]), b"pong");
    }
}

#[test]
fn an_offer_of_encrypt_then_mac_that_is_not_empty_ends_the_handshake() {
    let mut server = psk_server_with(builder(&[PSK_CBC]));
    let malformed = Offer {
        encrypt_then_mac: Some(&[0]),
        ..offer(true)
    };
    assert!(connect(&mut server, &malformed, PSK).is_none());
}

#[test]
fn an_aead_suite_never_comes_with_encrypt_then_mac() {
    let mut server = psk_server_with(builder(&[PSK_CCM, PSK_CBC]));
    let mut client = OsslDtlsImpl::new_psk("PSK-AES128-CCM8:@SECLEVEL=0", b"device", PSK)
        .expect("OpenSSL client");
    let packets = handshake_with_ossl(&mut server, &mut client).expect("a session");
    assert_eq!(server_hello(&packets), (PSK_CCM.as_u16(), false));
}

/// Records that a server must refuse, with the same sequence number as an honest one.
fn wrong_records(ours: &Protection, seq: u64) -> Vec<(&'static str, Vec<u8>)> {
    let kind = APPLICATION_DATA;
    let iv = [9; IV_LEN];
    let mac_len = if ours.encrypt_then_mac { 0 } else { MAC_LEN };
    // 5 blocks: 3 bytes, a MAC if it is in there, and padding
    let more = if ours.encrypt_then_mac { 4 } else { 2 };
    let plaintext = ours.plaintext(kind, seq, b"bad", more);
    assert_eq!(plaintext.len(), 80);
    let changed = |at: usize| {
        let mut plaintext = plaintext.clone();
        plaintext[at] ^= 1;
        ours.seal_blocks(kind, seq, iv, &plaintext)
    };
    let honest = ours.seal_blocks(kind, seq, iv, &plaintext);
    let truncated = |by: usize| {
        let fragment = &honest[HEADER_LEN..honest.len() - by];
        cbc_client::record(kind, 1, seq, fragment)
    };
    let mut wrong = vec![
        ("first byte of padding", changed(3 + mac_len)),
        ("last byte of padding", changed(78)),
        ("length of padding", changed(79)),
        (
            "padding longer than the record",
            ours.seal_blocks(kind, seq, iv, &[200; 80]),
        ),
        ("no block after the IV", truncated(80)),
        ("a block less", truncated(16)),
        ("a byte less", truncated(1)),
        ("nothing", cbc_client::record(kind, 1, seq, &[])),
        ("other sequence number", {
            let mut other = ours.seal(kind, seq + 1, b"bad");
            other[5..11].copy_from_slice(&honest[5..11]);
            other
        }),
        ("other type", {
            let mut other = honest.clone();
            other[0] = ALERT;
            other
        }),
    ];
    if ours.encrypt_then_mac {
        let mut other = honest.clone();
        *other.last_mut().unwrap() ^= 1;
        wrong.push(("MAC", other));
    } else {
        wrong.push(("MAC", changed(3)));
        wrong.push(("content", changed(0)));
    }
    wrong
}

/// RFC 6347, section 4.1.2.7: they are dropped, and the session goes on. The window of RFC 6347,
/// section 4.1.2.6, only has what was authentic.
#[test]
fn every_wrong_record_is_dropped_in_silence() {
    for encrypt_then_mac in [false, true] {
        let (mut server, session) = session(encrypt_then_mac);
        for seq in [1, 2] {
            for (what, wrong) in wrong_records(&session.ours, seq) {
                let data = receive(&mut server, &wrong);
                assert!(data.is_empty(), "{what}, {encrypt_then_mac}: {data:?}");
            }
            let honest = session.ours.seal(APPLICATION_DATA, seq, b"good");
            assert_eq!(receive(&mut server, &honest), [b"good"]);
            assert!(receive(&mut server, &honest).is_empty(), "a replay");
        }
        // None of them started a timer or an answer that comes later.
        let later = Instant::now() + Duration::from_secs(3);
        server.handle_timeout(later).expect("later");
        assert!(poll(&mut server).packets.is_empty());
    }
}

/// A server that reads on would tell an attacker about as many guesses as fit in a datagram.
#[test]
fn a_datagram_with_wrong_records_is_not_read_to_its_end() {
    for encrypt_then_mac in [false, true] {
        let honest = |ours: &Protection| ours.seal(APPLICATION_DATA, 9, b"good");
        for (what, arrives) in [("3 wrong", true), ("4 wrong", false)] {
            for kind in 0..3 {
                let (mut server, session) = session(encrypt_then_mac);
                // Wrong padding or a wrong MAC, or one after the other: they count the same.
                let wrong = wrong_records(&session.ours, 1);
                let wrong = |name| {
                    let found = wrong.iter().find(|(what, _)| *what == name);
                    &found.expect("a record").1[..]
                };
                let (padding, mac) = (wrong("first byte of padding"), wrong("MAC"));
                let mut packet = match kind {
                    0 => [padding, padding, padding].concat(),
                    1 => [mac, mac, mac].concat(),
                    _ => [padding, mac, padding].concat(),
                };
                if !arrives {
                    packet.extend(mac);
                }
                packet.extend(honest(&session.ours));
                let data = receive(&mut server, &packet);
                assert_eq!(data.len(), usize::from(arrives), "{what}, {kind}");
            }
        }
    }
}

#[test]
fn padding_can_be_as_long_as_the_client_likes() {
    for encrypt_then_mac in [false, true] {
        let (mut server, session) = session(encrypt_then_mac);
        for more in 0..15 {
            let seq = 1 + more as u64;
            let plaintext = session.ours.plaintext(APPLICATION_DATA, seq, b"ping", more);
            let packet =
                session
                    .ours
                    .seal_blocks(APPLICATION_DATA, seq, [more as u8; 16], &plaintext);
            assert_eq!(receive(&mut server, &packet), [b"ping"]);
        }
    }
}

#[test]
fn an_alert_of_the_client_closes_the_session() {
    for encrypt_then_mac in [false, true] {
        let (mut server, session) = session(encrypt_then_mac);
        let close_notify = session.ours.seal(ALERT, 1, &[1, 0]);
        server.handle_packet(&close_notify).expect("no error");
        assert!(poll(&mut server).close_notify);
    }
}

#[test]
fn records_have_new_ivs_and_the_length_they_should() {
    // Those of all sessions: one that follows from the sequence number would be there twice.
    let mut ivs = Vec::new();
    for encrypt_then_mac in [false, true, false, true] {
        let (mut server, session) = session(encrypt_then_mac);
        for len in 0..70 {
            server.send_application_data(&vec![7; len]).expect("send");
            let sent = records(&poll(&mut server).packets);
            assert_eq!(sent.len(), 1);
            let padded = (len / 16 + 1) * 16;
            assert_eq!(sent[0].len(), HEADER_LEN + IV_LEN + MAC_LEN + padded);
            assert_eq!(session.theirs.open(&sent[0]), vec![7; len]);
            ivs.push(sent[0][HEADER_LEN..][..IV_LEN].to_vec());
        }
    }
    ivs.sort();
    ivs.dedup();
    assert_eq!(ivs.len(), 4 * 70);
}

/// Records share a datagram as long as the longest padding would fit.
#[test]
fn datagrams_stay_within_the_mtu() {
    for encrypt_then_mac in [false, true] {
        let mut server = psk_server_with(builder(&[PSK_CBC]).mtu(300));
        let connected = connect(&mut server, &offer(encrypt_then_mac), PSK);
        let (session, _) = connected.expect("a session");
        let mut shared = 0;
        for len in 0..=208 {
            for _ in 0..3 {
                server.send_application_data(&vec![7; len]).expect("send");
            }
            let packets = poll(&mut server).packets;
            assert!(packets.iter().all(|packet| packet.len() <= 300), "{len}");
            let sent = records(&packets);
            assert_eq!(sent.len(), 3);
            shared += usize::from(packets.len() < 3);
            for record in sent {
                assert_eq!(session.theirs.open(&record).len(), len);
            }
        }
        assert!(shared > 0);
    }
}

/// With the least MTU, the Finished still goes in one datagram.
#[test]
fn the_least_mtu_has_room_for_the_handshake() {
    let build = |mtu| {
        let builder = builder(&[PSK_CBC]).mtu(mtu);
        builder.with_psk_server(None, Arc::new(OnePsk)).build()
    };
    let too_small = Err(Error::ConfigError(ConfigError::MtuTooSmall {
        mtu: 100,
        minimum: 101,
    }));
    assert_eq!(build(100).map(drop), too_small);

    let mut server = Dtls::new_12_psk(Arc::new(build(101).expect("config")), Instant::now());
    let mut client = ossl_client(true);
    let packets = handshake_with_ossl(&mut server, &mut client).expect("a session");
    // The data after it is as long as the application says.
    let mut handshake = packets
        .iter()
        .filter(|packet| packet[0] != APPLICATION_DATA);
    assert!(handshake.all(|packet| packet.len() <= 101));
    let finished = records(&packets)
        .into_iter()
        .filter(|record| record[0] == HANDSHAKE && record[4] == 1);
    assert_eq!(finished.count(), 1);

    // Without these suites it can be less.
    let others = Config::builder().mtu(64).build();
    assert!(others.is_ok());
}

/// The last flight goes again if the client does, with a new sequence number and a new IV.
#[test]
fn a_repeated_finished_is_encrypted_anew() {
    for encrypt_then_mac in [false, true] {
        let mut server = psk_server_with(builder(&[PSK_CBC]));
        let connected = connect(&mut server, &offer(encrypt_then_mac), PSK);
        let (session, polled) = connected.expect("a session");
        let first = records(&polled.packets).pop().expect("Finished");

        // The ClientKeyExchange of the client again, as nobody protects it
        let mut body = vec![16, 0, 0, 8, 0, 1, 0, 0, 0, 0, 0, 8, 0, 6];
        body.extend(b"device");
        let again = cbc_client::record(HANDSHAKE, 0, 3, &body);
        server.handle_packet(&again).expect("no error");
        let second = records(&poll(&mut server).packets).pop();
        let second = second.expect("Finished again");

        assert_ne!(cbc_client::seq(&first), cbc_client::seq(&second));
        assert_ne!(
            first[HEADER_LEN..][..IV_LEN],
            second[HEADER_LEN..][..IV_LEN]
        );
        assert_eq!(session.theirs.open(&first), session.theirs.open(&second));
    }
}

fn suites_of(config: &Config) -> Vec<Dtls12CipherSuite> {
    config.dtls12_cipher_suites().map(|cs| cs.suite()).collect()
}

#[test]
fn they_are_off_unless_the_config_names_them() {
    let has_cbc = |config: &Config| suites_of(config).iter().any(|suite| suite.is_cbc());
    let resolver = || Arc::new(OnePsk);
    assert!(!has_cbc(&Config::default()));
    let config = Config::builder().with_psk_server(None, resolver());
    let config = config.build().expect("config");
    assert!(!has_cbc(&config));

    let mut server = Dtls::new_12_psk(Arc::new(config), Instant::now());
    let error = handshake_with_ossl(&mut server, &mut ossl_client(true)).expect_err("no suite");
    let expected = dimpl::SecurityError::NoMutuallyAcceptableCipherSuite;
    assert_eq!(error, Error::SecurityError(expected));

    // All suites are those without CBC, whoever turns the feature on.
    let config = Config::builder().dtls12_cipher_suites(Dtls12CipherSuite::all());
    let config = config.with_psk_server(None, resolver()).build();
    assert!(!has_cbc(&config.expect("config")));

    // Named first, they still come last, and that for pre-shared keys only with a resolver.
    let named = [PSK_CBC, ECDSA_CBC, PSK_CCM];
    let config = || Config::builder().dtls12_cipher_suites(&named);
    let with_psk = config().with_psk_server(None, resolver());
    let with_psk = with_psk.build().expect("config");
    assert_eq!(suites_of(&with_psk), [PSK_CCM, ECDSA_CBC, PSK_CBC]);
    let without = config().build().expect("config");
    assert_eq!(suites_of(&without), [ECDSA_CBC]);

    // A provider cannot turn them on either.
    let provider = Config::default().crypto_provider().clone();
    assert!(
        provider
            .supported_cipher_suites()
            .all(|cs| !cs.suite().is_cbc())
    );
}

#[test]
fn a_client_can_offer_every_suite_there_is() {
    let others = Dtls12CipherSuite::all().iter().copied();
    let suites = others.chain([ECDSA_CBC, PSK_CBC]);
    let suites: Vec<_> = suites.map(|suite| suite.as_u16()).collect();
    let mut server = psk_server_with(builder(&[PSK_CBC]));
    let every = Offer {
        suites: &suites,
        ..offer(true)
    };
    assert!(connect(&mut server, &every, PSK).is_some());
}

#[test]
fn the_server_takes_any_other_suite_first() {
    let mut server = psk_server_with(builder(&[PSK_CBC, PSK_CCM]));
    let list = "PSK-AES128-CBC-SHA256:PSK-AES128-CCM8:@SECLEVEL=0";
    let mut client = OsslDtlsImpl::new_psk(list, b"device", PSK).expect("OpenSSL client");
    let packets = handshake_with_ossl(&mut server, &mut client).expect("a session");
    assert_eq!(server_hello(&packets), (PSK_CCM.as_u16(), false));
}

#[test]
fn openssl_is_told_that_its_key_is_wrong() {
    for encrypt_then_mac in [true, false] {
        for (identity, key) in [(&b"stranger"[..], PSK), (b"device", b"another key of 1")] {
            let mut server = psk_server_with(builder(&[PSK_CBC]));
            let options = match encrypt_then_mac {
                true => openssl::ssl::SslOptions::empty(),
                false => NO_ENCRYPT_THEN_MAC,
            };
            let suites = "PSK-AES128-CBC-SHA256";
            let client = OsslDtlsImpl::new_psk_with_options(suites, identity, key, options);
            let mut client = client.expect("OpenSSL client");
            let mut events = VecDeque::new();
            client.set_active(true);
            client.handle_handshake(&mut events).expect("start");
            for _ in 0..3 {
                while let Some(packet) = client.poll_datagram() {
                    server.handle_packet(&packet).expect("no error");
                }
                for packet in poll(&mut server).packets {
                    client.handle_receive(&packet, &mut events).expect("go on");
                }
            }
            let later = Instant::now() + std::time::Duration::from_millis(100);
            server.handle_timeout(later).expect("later");
            let packets = poll(&mut server).packets;
            assert_eq!(packets.len(), 1);
            assert_eq!(packets[0][13..], [2, 51]);
            assert!(client.handle_receive(&packets[0], &mut events).is_err());
            assert!(!client.is_connected());
        }
    }
}

#[test]
fn a_client_for_pre_shared_keys_cannot_have_them() {
    let only = |suites: &[Dtls12CipherSuite]| {
        Config::builder()
            .dtls12_cipher_suites(suites)
            .dtls13_cipher_suites(&[])
            .with_psk_client(b"device".to_vec(), Arc::new(OnePsk))
            .build()
    };
    let none = Error::ConfigError(ConfigError::NoCipherSuitesAfterFiltering);
    assert_eq!(only(&[PSK_CBC]).map(drop), Err(none));

    let config = Arc::new(only(&[PSK_CBC, PSK_CCM]).expect("config"));
    assert_eq!(suites_of(&config), [PSK_CCM]);
    let now = Instant::now();
    let _ = PskClient::new(Arc::clone(&config), now);
    let mut client = Dtls::new_12_psk(config, now);
    client.set_active(true);
    client.handle_timeout(now).expect("start");
    assert_eq!(offered(&poll(&mut client).packets[0]), [PSK_CCM.as_u16()]);
}

/// The suites in a ClientHello without a session ID.
fn offered(packet: &[u8]) -> Vec<u16> {
    let body = &packet[HEADER_LEN + 12..];
    assert_eq!(packet[HEADER_LEN], 1);
    let rest = &body[36 + usize::from(body[35])..];
    let len = usize::from(u16::from_be_bytes([rest[0], rest[1]]));
    let suites = rest[2..2 + len].as_chunks::<2>().0;
    suites
        .iter()
        .map(|suite| u16::from_be_bytes(*suite))
        .collect()
}

fn ossl_client(encrypt_then_mac: bool) -> OsslDtlsImpl {
    let list = "PSK-AES128-CBC-SHA256";
    let options = match encrypt_then_mac {
        true => openssl::ssl::SslOptions::empty(),
        false => NO_ENCRYPT_THEN_MAC,
    };
    OsslDtlsImpl::new_psk_with_options(list, b"device", PSK, options).expect("OpenSSL client")
}

/// Suite, and whether encrypt-then-MAC was agreed on.
fn server_hello(packets: &[Vec<u8>]) -> (u16, bool) {
    let hello = records(packets)
        .into_iter()
        .find(|record| record[0] == HANDSHAKE && record[4] == 0 && record[HEADER_LEN] == 2);
    let hello = hello.expect("ServerHello");
    let hello = cbc_client::read_server_hello(&hello[HEADER_LEN + 12..]).1;
    (hello.suite, hello.encrypt_then_mac)
}

/// A handshake, and data of several lengths both ways. Gives what our server sent.
///
/// Each record with data from OpenSSL comes damaged, then whole, then again.
fn handshake_with_ossl(
    server: &mut Dtls,
    client: &mut OsslDtlsImpl,
) -> Result<Vec<Vec<u8>>, Error> {
    let lengths = [1, 15, 16, 17, 100, 1000];
    let mut packets = Vec::new();
    let mut events = VecDeque::new();
    let mut connected = false;
    let mut received = Vec::new();
    let mut to_send = lengths.iter();
    let mut sent = false;
    server.handle_timeout(Instant::now())?;
    client.set_active(true);
    client.handle_handshake(&mut events).expect("start");
    loop {
        let mut idle = true;
        while let Some(packet) = client.poll_datagram() {
            idle = false;
            if packet[0] == APPLICATION_DATA {
                let mut damaged = packet.to_vec();
                *damaged.last_mut().unwrap() ^= 1;
                server.handle_packet(&damaged)?;
                server.handle_packet(&packet)?;
            }
            server.handle_packet(&packet)?;
        }
        let polled = poll(server);
        connected |= polled.connected;
        received.extend(polled.data);
        for packet in polled.packets {
            idle = false;
            let result = client.handle_receive(&packet, &mut events);
            result.expect("OpenSSL takes it");
            packets.push(packet);
        }
        if connected && client.is_connected() && !sent {
            (sent, idle) = (true, false);
            for len in lengths {
                client.handle_input(&vec![1; len]).expect("send");
            }
        }
        // OpenSSL reads one record at a time, and we could put several in a datagram.
        if sent && let Some(len) = to_send.next() {
            idle = false;
            server.send_application_data(&vec![2; *len])?;
        }
        if idle {
            break;
        }
    }
    assert!(sent, "no session");
    let expected: Vec<_> = lengths.iter().map(|len| vec![1; *len]).collect();
    assert_eq!(received, expected);
    let data = events.into_iter().filter_map(|event| match event {
        DtlsEvent::Data(data) => Some(data),
        _ => None,
    });
    let expected: Vec<_> = lengths.iter().map(|len| vec![2; *len]).collect();
    assert_eq!(data.collect::<Vec<_>>(), expected);
    Ok(packets)
}

#[test]
fn pre_shared_keys_work_with_openssl() {
    for encrypt_then_mac in [false, true] {
        let config = Config::builder().dtls12_cipher_suites(&[PSK_CBC, PSK_CCM]);
        let mut server = psk_server_with(config);
        let mut client = ossl_client(encrypt_then_mac);
        let packets = handshake_with_ossl(&mut server, &mut client).expect("a session");
        let expected = (PSK_CBC.as_u16(), encrypt_then_mac);
        assert_eq!(server_hello(&packets), expected);
    }
}

#[cfg(feature = "rcgen")]
mod certificates {
    use dimpl::certificate::generate_self_signed_certificate;
    use dimpl::{Credentials, PeerRejected, PeerVerifier};
    use ossl_helper::{CertificateTypes, DtlsCertOptions, OsslDtlsCert, set_certificate_types};

    use super::*;

    struct TrustAll;

    impl PeerVerifier for TrustAll {
        fn verify_raw_public_key(&self, _public_key: &[u8]) -> Result<(), PeerRejected> {
            Ok(())
        }

        fn verify_certificate(&self, _chain: &[&[u8]]) -> Result<(), PeerRejected> {
            Ok(())
        }
    }

    fn server(raw_public_key: bool, suites: &[Dtls12CipherSuite]) -> Dtls {
        let config = Config::builder().dtls12_cipher_suites(suites);
        let config = match suites.iter().any(|suite| suite.is_psk()) {
            true => config.with_psk_server(None, Arc::new(OnePsk)),
            false => config,
        };
        let config = Arc::new(config.build().expect("config"));
        let certificate = generate_self_signed_certificate().expect("certificate");
        let credentials = Credentials::new(Arc::new(TrustAll));
        let credentials = if raw_public_key {
            let keys = config.crypto_provider().key_provider;
            let private_key = keys.load_private_key(&certificate.private_key);
            let public_key = private_key.expect("private key").public_key();
            credentials
                .with_raw_public_key(public_key.expect("public key"), certificate.private_key)
        } else {
            credentials.with_certificate(certificate)
        };
        Dtls::new_12_with_credentials(config, credentials, Instant::now()).expect("server")
    }

    fn client(raw_public_key: bool, encrypt_then_mac: bool, list: &str) -> OsslDtlsImpl {
        let certificate = OsslDtlsCert::new(DtlsCertOptions::default());
        let number = if raw_public_key { 2 } else { 0 };
        OsslDtlsImpl::new_configured(certificate, list, |ctx| {
            if !encrypt_then_mac {
                ctx.set_options(NO_ENCRYPT_THEN_MAC);
            }
            set_certificate_types(ctx, CertificateTypes::OfClient, &[number]);
            set_certificate_types(ctx, CertificateTypes::OfServer, &[number]);
            // For the lists with a suite for pre-shared keys
            ctx.set_psk_client_callback(|_, _, identity, key| {
                identity[..7].copy_from_slice(b"device\0");
                key[..PSK.len()].copy_from_slice(PSK);
                Ok(PSK.len())
            });
        })
        .expect("OpenSSL client")
    }

    #[test]
    fn certificates_and_raw_public_keys_work_with_openssl() {
        for encrypt_then_mac in [false, true] {
            for raw_public_key in [false, true] {
                let mut server = server(raw_public_key, &[PSK_CBC, ECDSA_CBC, PSK_CCM]);
                let list = "ECDHE-ECDSA-AES128-SHA256";
                let mut client = client(raw_public_key, encrypt_then_mac, list);
                let packets = handshake_with_ossl(&mut server, &mut client).expect("a session");
                let expected = (ECDSA_CBC.as_u16(), encrypt_then_mac);
                assert_eq!(server_hello(&packets), expected);
            }
        }
    }

    #[test]
    fn the_client_says_which_of_the_two_comes_first() {
        let (ecdsa, psk) = ("ECDHE-ECDSA-AES128-SHA256", "PSK-AES128-CBC-SHA256");
        for (list, expected) in [([ecdsa, psk], ECDSA_CBC), ([psk, ecdsa], PSK_CBC)] {
            let mut server = server(false, &[PSK_CBC, ECDSA_CBC]);
            let mut client = client(false, true, &list.join(":"));
            let packets = handshake_with_ossl(&mut server, &mut client).expect("a session");
            assert_eq!(server_hello(&packets), (expected.as_u16(), true));
        }
    }

    #[test]
    fn any_other_suite_comes_first_with_certificates_too() {
        let gcm = Dtls12CipherSuite::ECDHE_ECDSA_AES128_GCM_SHA256;
        let mut server = server(false, &[ECDSA_CBC, gcm]);
        let list = "ECDHE-ECDSA-AES128-SHA256:ECDHE-ECDSA-AES128-GCM-SHA256";
        let mut client = client(false, true, list);
        let packets = handshake_with_ossl(&mut server, &mut client).expect("a session");
        assert_eq!(server_hello(&packets), (gcm.as_u16(), false));
    }

    /// The suites come from one config, which may be that of a server.
    #[test]
    fn a_client_never_offers_them() {
        let now = Instant::now();
        let certificate = || generate_self_signed_certificate().expect("certificate");
        let gcm = Dtls12CipherSuite::ECDHE_ECDSA_AES128_GCM_SHA256;
        let config =
            |suites: &[Dtls12CipherSuite]| Arc::new(builder(suites).build().expect("config"));
        for auto in [false, true] {
            let config = config(&[ECDSA_CBC, gcm]);
            let mut client = match auto {
                true => Dtls::new_auto(config, certificate(), now),
                false => Dtls::new_12(config, certificate(), now),
            };
            client.set_active(true);
            client.handle_timeout(now).expect("start");
            let offered = offered(&poll(&mut client).packets[0]);
            assert!(offered.contains(&gcm.as_u16()), "{offered:x?}");
            assert!(!offered.contains(&ECDSA_CBC.as_u16()), "{offered:x?}");
        }

        let mut client = Dtls::new_12(config(&[ECDSA_CBC]), certificate(), now);
        client.set_active(true);
        let none = Error::ConfigError(ConfigError::NoCipherSuitesAfterFiltering);
        assert_eq!(client.handle_timeout(now), Err(none));
    }

    #[test]
    fn a_client_refuses_a_server_that_takes_one() {
        let now = Instant::now();
        let gcm = Dtls12CipherSuite::ECDHE_ECDSA_AES128_GCM_SHA256;
        let config = Arc::new(builder(&[ECDSA_CBC, gcm]).build().expect("config"));
        let new = |active| {
            let certificate = generate_self_signed_certificate().expect("certificate");
            let mut dtls = Dtls::new_12(Arc::clone(&config), certificate, now);
            dtls.set_active(active);
            dtls.handle_timeout(now).expect("start");
            dtls
        };
        let (mut client, mut server) = (new(true), new(false));
        for packet in poll(&mut client).packets {
            server.handle_packet(&packet).expect("ClientHello");
        }
        let mut packet = poll(&mut server).packets.remove(0);
        let at = HEADER_LEN + 12 + 35;
        assert_eq!(packet[at..at + 2], gcm.as_u16().to_be_bytes());
        packet[at..at + 2].copy_from_slice(&ECDSA_CBC.as_u16().to_be_bytes());
        let refused = dimpl::SecurityError::ServerSelectedDisallowedCipherSuite(ECDSA_CBC);
        assert_eq!(
            client.handle_packet(&packet),
            Err(Error::SecurityError(refused))
        );
    }

    /// The server that finds out the version also has to find out who authenticates how.
    #[test]
    fn an_auto_server_takes_them_last_too() {
        let gcm = Dtls12CipherSuite::ECDHE_ECDSA_AES128_GCM_SHA256;
        let ecdsa = "ECDHE-ECDSA-AES128-GCM-SHA256";
        for (list, expected) in [
            (format!("PSK-AES128-CBC-SHA256:{ecdsa}"), gcm),
            ("ECDHE-ECDSA-AES128-SHA256".into(), ECDSA_CBC),
            ("PSK-AES128-CBC-SHA256".into(), PSK_CBC),
        ] {
            let config = Config::builder()
                .dtls12_cipher_suites(&[PSK_CBC, ECDSA_CBC, gcm])
                .with_psk_server(None, Arc::new(OnePsk))
                .build()
                .expect("config");
            let certificate = generate_self_signed_certificate().expect("certificate");
            let mut server = Dtls::new_auto(Arc::new(config), certificate, Instant::now());
            let mut client = if expected == PSK_CBC {
                ossl_client(true)
            } else {
                let certificate = OsslDtlsCert::new(DtlsCertOptions::default());
                let list = &list;
                OsslDtlsImpl::new_configured(certificate, list, |ctx| {
                    ctx.set_psk_client_callback(|_, _, _, _| Ok(0));
                })
                .expect("OpenSSL client")
            };
            let packets = handshake_with_ossl(&mut server, &mut client).expect("a session");
            let etm = expected.is_cbc();
            assert_eq!(server_hello(&packets), (expected.as_u16(), etm), "{list}");
        }
    }
}
