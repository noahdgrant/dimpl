//! A client with pre-shared keys and AES-128-CBC, which dimpl has none of. It can send records that
//! no honest client would. The fuzz target `fuzz_cbc` uses it too.

#![allow(dead_code)]

use aes::Aes128;
use aes::cipher::{BlockCipherDecrypt, BlockCipherEncrypt};
use dimpl::{Dtls, Output};
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};

pub const PSK_AES128_CBC_SHA256: u16 = 0x00AE;

pub const CHANGE_CIPHER_SPEC: u8 = 20;
pub const ALERT: u8 = 21;
pub const HANDSHAKE: u8 = 22;
pub const APPLICATION_DATA: u8 = 23;

const SERVER_HELLO: u8 = 2;
const ENCRYPT_THEN_MAC: u16 = 22;
const EXTENDED_MASTER_SECRET: u16 = 23;

pub const HEADER_LEN: usize = 13;
pub const IV_LEN: usize = 16;
pub const MAC_LEN: usize = 32;
const BLOCK_LEN: usize = 16;

/// What the server gave to its application and to the network.
#[derive(Default)]
pub struct Polled {
    pub packets: Vec<Vec<u8>>,
    pub connected: bool,
    pub data: Vec<Vec<u8>>,
    pub close_notify: bool,
}

pub fn poll(dtls: &mut Dtls) -> Polled {
    let mut buffer = [0; 4096];
    let mut polled = Polled::default();
    loop {
        match dtls.poll_output(&mut buffer) {
            Output::Packet(packet) => polled.packets.push(packet.to_vec()),
            Output::Connected => polled.connected = true,
            Output::ApplicationData(data) => polled.data.push(data.to_vec()),
            Output::CloseNotify => polled.close_notify = true,
            Output::Timeout(_) => return polled,
            _ => {}
        }
    }
}

/// The records of datagrams.
pub fn records(packets: &[Vec<u8>]) -> Vec<Vec<u8>> {
    let mut records = Vec::new();
    for mut packet in packets.iter().map(Vec::as_slice) {
        while !packet.is_empty() {
            let len = usize::from(u16::from_be_bytes([packet[11], packet[12]]));
            let (record, rest) = packet.split_at(HEADER_LEN + len);
            records.push(record.to_vec());
            packet = rest;
        }
    }
    records
}

pub fn record(content_type: u8, epoch: u16, seq: u64, fragment: &[u8]) -> Vec<u8> {
    let mut out = header(content_type, epoch, seq, fragment.len());
    out.extend(fragment);
    out
}

/// The record header as it goes over the network.
fn header(content_type: u8, epoch: u16, seq: u64, len: usize) -> Vec<u8> {
    let mut out = vec![content_type, 0xfe, 0xfd];
    out.extend(epoch.to_be_bytes());
    out.extend(&seq.to_be_bytes()[2..]);
    out.extend((len as u16).to_be_bytes());
    out
}

fn hmac(key: &[u8], parts: &[&[u8]]) -> [u8; MAC_LEN] {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("any key length");
    for part in parts {
        mac.update(part);
    }
    mac.finalize().into_bytes().into()
}

/// The PRF of TLS 1.2 (RFC 5246, section 5).
fn prf(secret: &[u8], label: &[u8], seed: &[u8], len: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut a = hmac(secret, &[label, seed]);
    while out.len() < len {
        out.extend(hmac(secret, &[&a, label, seed]));
        a = hmac(secret, &[&a]);
    }
    out.truncate(len);
    out
}

/// What protects the records of one direction, in epoch 1.
#[derive(Clone)]
pub struct Protection {
    mac_key: Vec<u8>,
    aes: Aes128,
    pub encrypt_then_mac: bool,
}

impl Protection {
    fn new(mac_key: &[u8], key: &[u8], encrypt_then_mac: bool) -> Self {
        Protection {
            mac_key: mac_key.to_vec(),
            aes: Aes128::new_from_slice(key).expect("key"),
            encrypt_then_mac,
        }
    }

    pub fn mac(&self, content_type: u8, seq: u64, data: &[u8]) -> [u8; MAC_LEN] {
        // The MAC has the epoch and sequence number first (RFC 6347, section 4.1.2.1).
        let header = header(content_type, 1, seq, data.len());
        hmac(
            &self.mac_key,
            &[&header[3..11], &header[..3], &header[11..], data],
        )
    }

    /// A record whose plaintext is `plaintext`, with whatever it has for MAC and padding. With
    /// encrypt-then-MAC, the MAC follows and is right.
    pub fn seal_blocks(&self, content_type: u8, seq: u64, iv: [u8; 16], blocks: &[u8]) -> Vec<u8> {
        assert!(blocks.len().is_multiple_of(BLOCK_LEN));
        let mut fragment = iv.to_vec();
        for (i, block) in blocks.as_chunks::<BLOCK_LEN>().0.iter().enumerate() {
            let previous = &fragment[i * BLOCK_LEN..];
            let mut block: [u8; BLOCK_LEN] = std::array::from_fn(|j| block[j] ^ previous[j]);
            self.aes.encrypt_block((&mut block).into());
            fragment.extend(block);
        }
        if self.encrypt_then_mac {
            fragment.extend(self.mac(content_type, seq, &fragment));
        }
        record(content_type, 1, seq, &fragment)
    }

    /// The content, its MAC unless that comes later, and padding with `more` blocks than it needs.
    pub fn plaintext(&self, content_type: u8, seq: u64, content: &[u8], more: usize) -> Vec<u8> {
        let mut plaintext = content.to_vec();
        if !self.encrypt_then_mac {
            plaintext.extend(self.mac(content_type, seq, content));
        }
        let padding = BLOCK_LEN - 1 - plaintext.len() % BLOCK_LEN + more * BLOCK_LEN;
        let padding = u8::try_from(padding).expect("at most 255 bytes of padding");
        plaintext.resize(plaintext.len() + usize::from(padding) + 1, padding);
        plaintext
    }

    pub fn seal(&self, content_type: u8, seq: u64, content: &[u8]) -> Vec<u8> {
        let plaintext = self.plaintext(content_type, seq, content, 0);
        let iv = core::array::from_fn(|i| seq as u8 ^ (i * 29) as u8);
        self.seal_blocks(content_type, seq, iv, &plaintext)
    }

    /// The content of an honest record.
    pub fn open(&self, record: &[u8]) -> Vec<u8> {
        self.check(record).expect("an honest record")
    }

    /// The content of a record, if all is right with it. This takes no care of how long it takes.
    pub fn check(&self, record: &[u8]) -> Option<Vec<u8>> {
        let seq = seq(record);
        let mut fragment = &record[HEADER_LEN..];
        if self.encrypt_then_mac {
            let (ciphertext, mac) =
                fragment.split_at_checked(fragment.len().checked_sub(MAC_LEN)?)?;
            if self.mac(record[0], seq, ciphertext) != mac {
                return None;
            }
            fragment = ciphertext;
        }
        let (blocks, rest) = fragment.as_chunks::<BLOCK_LEN>();
        if !rest.is_empty() {
            return None;
        }
        let mut content = Vec::new();
        for pair in blocks.windows(2) {
            let mut block = pair[1];
            self.aes.decrypt_block((&mut block).into());
            content.extend(block.iter().zip(pair[0]).map(|(byte, other)| byte ^ other));
        }
        let padding = *content.last()?;
        for _ in 0..=padding {
            if content.pop()? != padding {
                return None;
            }
        }
        if !self.encrypt_then_mac {
            let mac = content.split_off(content.len().checked_sub(MAC_LEN)?);
            if self.mac(record[0], seq, &content)[..] != mac {
                return None;
            }
        }
        Some(content)
    }
}

pub fn seq(record: &[u8]) -> u64 {
    record[5..11]
        .iter()
        .fold(0, |seq, byte| seq << 8 | u64::from(*byte))
}

/// What the client offers.
pub struct Offer<'a> {
    pub suites: &'a [u16],
    /// What is in the extension for encrypt-then-MAC, which is nothing in an honest one.
    pub encrypt_then_mac: Option<&'a [u8]>,
}

pub struct ServerHello {
    pub suite: u16,
    pub encrypt_then_mac: bool,
}

/// A session after the handshake, whose Finished had sequence number 0.
pub struct Session {
    pub hello: ServerHello,
    /// What protects what the client sends.
    pub ours: Protection,
    /// What protects what the server sends.
    pub theirs: Protection,
}

fn message(kind: u8, message_seq: u8, body: &[u8]) -> Vec<u8> {
    let len = (body.len() as u32).to_be_bytes();
    let mut out = vec![kind, len[1], len[2], len[3], 0, message_seq, 0, 0, 0];
    out.extend(&len[1..]);
    out.extend(body);
    out
}

fn client_hello(random: &[u8; 32], offer: &Offer) -> Vec<u8> {
    let mut body = vec![0xfe, 0xfd];
    body.extend(random);
    body.extend([0, 0]); // no session ID, no cookie
    body.extend((offer.suites.len() as u16 * 2).to_be_bytes());
    body.extend(offer.suites.iter().flat_map(|suite| suite.to_be_bytes()));
    body.extend([1, 0]); // no compression

    let mut extensions = Vec::new();
    let mut extension = |kind: u16, data: &[u8]| {
        extensions.extend(kind.to_be_bytes());
        extensions.extend((data.len() as u16).to_be_bytes());
        extensions.extend(data);
    };
    extension(EXTENDED_MASTER_SECRET, &[]);
    if let Some(data) = offer.encrypt_then_mac {
        extension(ENCRYPT_THEN_MAC, data);
    }
    body.extend((extensions.len() as u16).to_be_bytes());
    body.extend(extensions);
    message(1, 0, &body)
}

pub fn read_server_hello(body: &[u8]) -> ([u8; 32], ServerHello) {
    let random = body[2..34].try_into().expect("random");
    let rest = &body[35 + usize::from(body[34])..];
    let mut hello = ServerHello {
        suite: u16::from_be_bytes([rest[0], rest[1]]),
        encrypt_then_mac: false,
    };
    let mut extensions = &rest[5..];
    while !extensions.is_empty() {
        let kind = u16::from_be_bytes([extensions[0], extensions[1]]);
        let len = usize::from(u16::from_be_bytes([extensions[2], extensions[3]]));
        if kind == ENCRYPT_THEN_MAC {
            assert_eq!(len, 0, "the extension is empty");
            hello.encrypt_then_mac = true;
        }
        extensions = &extensions[4 + len..];
    }
    (random, hello)
}

/// Do a handshake with a server that sends no cookie. `None` if the server does not like it.
///
/// The last value is the server's answer to our Finished: its ChangeCipherSpec and Finished.
pub fn connect(server: &mut Dtls, offer: &Offer, psk: &[u8]) -> Option<(Session, Polled)> {
    let client_random = [0x11; 32];
    let hello = client_hello(&client_random, offer);
    server
        .handle_packet(&record(HANDSHAKE, 0, 0, &hello))
        .ok()?;
    let mut transcript = hello;

    let mut answer = None;
    for record in records(&poll(server).packets) {
        let message = &record[HEADER_LEN..];
        transcript.extend(message);
        if message[0] == SERVER_HELLO {
            answer = Some(read_server_hello(&message[12..]));
        }
    }
    let (server_random, hello) = answer?;
    if hello.suite != PSK_AES128_CBC_SHA256 {
        return None;
    }

    let identity = b"device";
    let mut key_exchange = vec![0, identity.len() as u8];
    key_exchange.extend(identity);
    let key_exchange = message(16, 1, &key_exchange);
    transcript.extend(&key_exchange);

    // RFC 4279, section 2, then RFC 7627, section 4
    let len = (psk.len() as u16).to_be_bytes();
    let premaster = [&len, &vec![0; psk.len()][..], &len, psk].concat();
    let hash = Sha256::digest(&transcript);
    let master = prf(&premaster, b"extended master secret", &hash, 48);

    let seed = [server_random, client_random].concat();
    let keys = prf(&master, b"key expansion", &seed, 2 * (MAC_LEN + BLOCK_LEN));
    let (mac_keys, keys) = keys.split_at(2 * MAC_LEN);
    let protection = |i: usize| {
        let mac_key = &mac_keys[i * MAC_LEN..][..MAC_LEN];
        let key = &keys[i * BLOCK_LEN..][..BLOCK_LEN];
        Protection::new(mac_key, key, hello.encrypt_then_mac)
    };
    let (ours, theirs) = (protection(0), protection(1));

    let verify_data = prf(&master, b"client finished", &hash, 12);
    let finished = message(20, 2, &verify_data);
    transcript.extend(&finished);
    let packet = [
        record(HANDSHAKE, 0, 1, &key_exchange),
        record(CHANGE_CIPHER_SPEC, 0, 2, &[1]),
        ours.seal(HANDSHAKE, 0, &finished),
    ];
    server.handle_packet(&packet.concat()).ok()?;

    let polled = poll(server);
    let answer = records(&polled.packets);
    assert_eq!(answer[0][0], CHANGE_CIPHER_SPEC);
    let finished = theirs.open(&answer[1]);
    let hash = Sha256::digest(&transcript);
    assert_eq!(
        finished[12..],
        prf(&master, b"server finished", &hash, 12),
        "the server's Finished"
    );
    let session = Session {
        hello,
        ours,
        theirs,
    };
    Some((session, polled))
}
