//! The DTLS 1.2 client with only pre-shared keys.

#![cfg(any(feature = "aws-lc-rs", feature = "rust-crypto"))]

use std::sync::Arc;
use std::time::{Duration, Instant};

use dimpl::crypto::Dtls12CipherSuite;
use dimpl::{Config, ConfigBuilder, Dtls, Error, Output, PskClient, PskResolver};

const IDENTITY: &[u8] = b"my-device";
const KEY: &[u8] = b"0123456789abcdef";

struct OneKey;

impl PskResolver for OneKey {
    fn resolve(&self, identity: &[u8]) -> Option<Vec<u8>> {
        (identity == IDENTITY).then(|| KEY.to_vec())
    }
}

#[derive(Default)]
struct Observed {
    packets: Vec<Vec<u8>>,
    connected: bool,
    app_data: Vec<Vec<u8>>,
    close_notify: bool,
    timeout: Option<Instant>,
}

impl Observed {
    /// Take one output, and tell whether there may be more.
    fn take(&mut self, output: Output<'_>) -> bool {
        match output {
            Output::Packet(packet) => self.packets.push(packet.to_vec()),
            Output::Connected => self.connected = true,
            Output::ApplicationData(data) => self.app_data.push(data.to_vec()),
            Output::CloseNotify => self.close_notify = true,
            Output::Timeout(at) => {
                self.timeout = Some(at.into());
                return false;
            }
            _ => {}
        }
        true
    }

    fn drain_client(&mut self, client: &mut PskClient) {
        let mut buffer = [0; 2048];
        while self.take(client.poll_output(&mut buffer)) {}
    }

    fn drain_server(&mut self, server: &mut Dtls) {
        let mut buffer = [0; 2048];
        while self.take(server.poll_output(&mut buffer)) {}
    }
}

fn config() -> ConfigBuilder {
    Config::builder().dtls12_cipher_suites(&[Dtls12CipherSuite::PSK_AES128_CCM_8])
}

fn endpoints(config: impl Fn() -> ConfigBuilder, now: Instant) -> (PskClient, Dtls) {
    let client = config()
        .with_psk_client(IDENTITY.to_vec(), Arc::new(OneKey))
        .build()
        .expect("client config");
    let server = config()
        .with_psk_server(Some(b"hint".to_vec()), Arc::new(OneKey))
        .build()
        .expect("server config");
    (
        PskClient::new(Arc::new(client), now),
        Dtls::new_12_psk(Arc::new(server), now),
    )
}

/// Pass on every datagram until neither has more to send.
fn exchange(
    client: &mut PskClient,
    server: &mut Dtls,
    client_out: &mut Observed,
    server_out: &mut Observed,
) {
    loop {
        client_out.drain_client(client);
        server_out.drain_server(server);
        let to_server = std::mem::take(&mut client_out.packets);
        let to_client = std::mem::take(&mut server_out.packets);
        if to_server.is_empty() && to_client.is_empty() {
            return;
        }
        for packet in to_server {
            server.handle_packet(&packet).expect("server takes it");
            server_out.drain_server(server);
        }
        for packet in to_client {
            client.handle_packet(&packet).expect("client takes it");
            client_out.drain_client(client);
        }
    }
}

#[test]
fn connects_exchanges_data_and_closes() {
    let now = Instant::now();
    let (mut client, mut server) = endpoints(config, now);
    let (mut client_out, mut server_out) = (Observed::default(), Observed::default());
    client.handle_timeout(now).expect("start client");
    server.handle_timeout(now).expect("start server");
    // Sent once the handshake is done.
    let early = client.send_application_data(b"early").expect("queue data");
    assert_eq!(early, 5);

    exchange(&mut client, &mut server, &mut client_out, &mut server_out);
    assert!(client_out.connected && server_out.connected);
    server.send_application_data(b"pong").expect("server sends");
    exchange(&mut client, &mut server, &mut client_out, &mut server_out);
    assert_eq!(server_out.app_data, [b"early"]);
    assert_eq!(client_out.app_data, [b"pong"]);

    assert!(!client.is_closing() && !client.is_closed());
    client.close().expect("close");
    assert!(client.is_closing());
    exchange(&mut client, &mut server, &mut client_out, &mut server_out);
    assert!(client.is_closed());
    assert!(server_out.close_notify);
    let result = client.send_application_data(b"late");
    assert_eq!(result, Err(Error::ConnectionClosed));
}

#[test]
#[should_panic(expected = "requires a PSK client configuration")]
fn needs_an_identity() {
    let config = config()
        .with_psk_server(None, Arc::new(OneKey))
        .build()
        .expect("server config");
    let _ = PskClient::new(Arc::new(config), Instant::now());
}

/// Xorshift, so that each seed is always the same network.
struct Chance(u64);

impl Chance {
    fn below(&mut self, limit: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % limit
    }
}

struct Datagram {
    at: Instant,
    to_server: bool,
    data: Vec<u8>,
}

/// Datagrams get lost, arrive twice, and overtake each other, also by more
/// than the time after which they are sent again.
struct Network {
    chance: Chance,
    waiting: Vec<Datagram>,
}

impl Network {
    fn send(&mut self, now: Instant, to_server: bool, packets: &mut Vec<Vec<u8>>) {
        for data in packets.drain(..) {
            let copies = match self.chance.below(100) {
                0..15 => 0,
                15..35 => 2,
                _ => 1,
            };
            for _ in 0..copies {
                let delay = match self.chance.below(10) {
                    0 => self.chance.below(3000),
                    _ => self.chance.below(100),
                };
                let at = now + Duration::from_millis(delay);
                let data = data.clone();
                self.waiting.push(Datagram {
                    at,
                    to_server,
                    data,
                });
            }
        }
    }

    /// The next datagram that arrives until `end`.
    fn receive(&mut self, end: Instant) -> Option<Datagram> {
        let next = (0..self.waiting.len()).min_by_key(|&i| self.waiting[i].at)?;
        (self.waiting[next].at <= end).then(|| self.waiting.remove(next))
    }
}

#[test]
fn connects_over_a_network_that_loses_repeats_and_reorders() {
    connects_over_bad_networks(patient);
}

/// Every message of more than some bytes needs several datagrams.
#[test]
fn connects_with_fragments_over_a_network_that_loses_repeats_and_reorders() {
    connects_over_bad_networks(|| patient().mtu(80));
}

#[test]
fn connects_with_little_memory_over_a_network_that_loses_repeats_and_reorders() {
    connects_over_bad_networks(|| patient().mtu(100).max_queue_rx(5).max_queue_rx_bytes(2048));
}

/// Bad luck does not end the handshake.
fn patient() -> ConfigBuilder {
    config()
        .flight_retries(30)
        .handshake_timeout(Duration::from_secs(24 * 60 * 60))
}

fn connects_over_bad_networks(config: fn() -> ConfigBuilder) {
    for seed in 1..=200 {
        connects_over_bad_network(config, seed);
    }
}

fn connects_over_bad_network(config: fn() -> ConfigBuilder, seed: u64) {
    let mut now = Instant::now();
    let seeded = || config().dangerously_set_rng_seed(seed);
    let (mut client, mut server) = endpoints(seeded, now);
    let (mut client_out, mut server_out) = (Observed::default(), Observed::default());
    let mut network = Network {
        chance: Chance(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15)),
        waiting: Vec::new(),
    };
    let mut next_message = now;

    for _ in 0..5000 {
        client.handle_timeout(now).expect("client in time");
        server.handle_timeout(now).expect("server in time");
        client_out.drain_client(&mut client);
        server_out.drain_server(&mut server);
        // DTLS does not send application data again, so the test does.
        let send_message = now >= next_message;
        if send_message {
            next_message = now + Duration::from_millis(500);
        }
        if send_message && client_out.connected {
            client.send_application_data(b"ping").expect("client sends");
            client_out.drain_client(&mut client);
        }
        if send_message && server_out.connected {
            server.send_application_data(b"pong").expect("server sends");
            server_out.drain_server(&mut server);
        }
        network.send(now, true, &mut client_out.packets);
        network.send(now, false, &mut server_out.packets);

        if !client_out.app_data.is_empty() && !server_out.app_data.is_empty() {
            assert!(client_out.connected && server_out.connected);
            assert!(client_out.app_data.iter().all(|data| data == b"pong"));
            assert!(server_out.app_data.iter().all(|data| data == b"ping"));
            return;
        }

        let deadline = client_out.timeout.min(server_out.timeout).expect("polled");
        let deadline = deadline.clamp(now, now + Duration::from_millis(500));
        match network.receive(deadline) {
            Some(datagram) => {
                now = now.max(datagram.at);
                client.handle_timeout(now).expect("client in time");
                server.handle_timeout(now).expect("server in time");
                client_out.drain_client(&mut client);
                server_out.drain_server(&mut server);
                if datagram.to_server {
                    server
                        .handle_packet(&datagram.data)
                        .expect("server takes it");
                } else {
                    client
                        .handle_packet(&datagram.data)
                        .expect("client takes it");
                }
            }
            None => now = deadline.max(now + Duration::from_millis(1)),
        }
    }
    panic!("no data both ways with seed {seed}: {client:?}, {server:?}");
}
