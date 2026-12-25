//! One end of a DTLS session, configured as the client of a small device.

use alloc::{boxed::Box, vec::Vec};
use core::time::Duration;

use dimpl::{Arc, Config, Dtls, Instant, Output, PskResolver};

use crate::memory::now;

pub const IDENTITY: &[u8] = b"my-device";
pub const KEY: [u8; 16] = [0xAB; 16];

struct Key;

impl PskResolver for Key {
    fn resolve(&self, identity: &[u8]) -> Option<Vec<u8>> {
        (identity == IDENTITY).then(|| KEY.to_vec())
    }
}

#[derive(Default)]
pub struct Happened {
    pub send: Vec<Vec<u8>>,
    pub received: Vec<Vec<u8>>,
    pub connected: bool,
}

pub struct Session {
    dtls: Box<Dtls>,
    timeout: Instant,
}

fn time() -> Instant {
    Instant::from_micros(now())
}

impl Session {
    pub fn new(client: bool) -> Self {
        #[cfg(feature = "psk-only")]
        let provider = crate::crypto::provider();
        #[cfg(not(feature = "psk-only"))]
        let provider = dimpl::crypto::rust_crypto::default_provider();
        let config = Config::builder()
            .with_crypto_provider(provider)
            .dtls12_cipher_suites(&[dimpl::crypto::Dtls12CipherSuite::PSK_AES128_CCM_8])
            .handshake_timeout(Duration::from_secs(60))
            .flight_retries(5)
            .max_queue_rx(5)
            .max_queue_tx(5)
            .srtp_profiles(&[]);
        let config = if client {
            config.with_psk_client(IDENTITY.to_vec(), Arc::new(Key))
        } else {
            config.with_psk_server(None, Arc::new(Key))
        };
        let config = config.build().expect("a valid configuration");
        let mut dtls = Box::new(Dtls::new_12_psk(Arc::new(config), time()));
        dtls.set_active(client);
        dtls.handle_timeout(time()).expect("it starts");
        let timeout = time();
        Self { dtls, timeout }
    }

    pub fn receive(&mut self, datagram: &[u8]) -> Happened {
        self.dtls.handle_timeout(time()).expect("in time");
        self.dtls.handle_packet(datagram).expect("a good datagram");
        self.output()
    }

    pub fn send(&mut self, data: &[u8]) -> Happened {
        self.dtls.handle_timeout(time()).expect("in time");
        self.dtls.send_application_data(data).expect("connected");
        self.output()
    }

    pub fn poll(&mut self) -> Happened {
        if time() < self.timeout {
            return Happened::default();
        }
        self.dtls.handle_timeout(time()).expect("in time");
        self.output()
    }

    fn output(&mut self) -> Happened {
        static mut BUFFER: [u8; 1280] = [0; 1280];
        // SAFETY: there is one thread, and this does not call itself.
        let buffer = unsafe { &mut *core::ptr::addr_of_mut!(BUFFER) };
        let mut happened = Happened::default();
        loop {
            match self.dtls.poll_output(buffer) {
                Output::Packet(datagram) => happened.send.push(datagram.to_vec()),
                Output::ApplicationData(data) => happened.received.push(data.to_vec()),
                Output::Connected => happened.connected = true,
                Output::BufferTooSmall { needed } => panic!("a datagram of {needed} bytes"),
                Output::Timeout(at) => {
                    self.timeout = at;
                    return happened;
                }
                _ => {}
            }
        }
    }
}
