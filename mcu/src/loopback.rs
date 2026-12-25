//! Both ends on the chip. The memory is that of the client, and so is the time.

use alloc::{collections::VecDeque, vec::Vec};

use crate::{
    memory::{Usage, as_peer, ticks},
    say,
    session::Session,
};

pub fn run(usage: &mut Usage) {
    say!("size of a session: {}", core::mem::size_of::<dimpl::Dtls>());
    let mut spent = 0;
    let mut timed = |action: &mut dyn FnMut()| {
        let start = ticks();
        action();
        let took = ticks() - start;
        spent += took;
        took
    };

    let mut client = None;
    let took = timed(&mut || client = Some(Session::new(true)));
    let mut client = client.unwrap();
    usage.report("client made");
    say!("ticks to make it: {took}");
    let mut server = as_peer(|| Session::new(false));
    let mut to_server = VecDeque::<Vec<u8>>::new();
    let mut connected = false;
    // What the server does is not to be seen in the client's stack.
    usage.report("(server made)");
    let mut handshake = 0;
    handshake += timed(&mut || to_server.extend(client.poll().send));
    usage.report("ClientHello sent");
    while let Some(datagram) = to_server.pop_front() {
        let answers = as_peer(|| server.receive(&datagram).send);
        drop(datagram);
        usage.report("(server)");
        for answer in answers {
            say!("datagram of {} bytes for the client", answer.len());
            handshake += timed(&mut || {
                let happened = client.receive(&answer);
                connected |= happened.connected;
                to_server.extend(happened.send);
            });
            usage.report("client took it");
        }
    }
    assert!(connected, "the handshake is done");
    say!("ticks of the handshake for the client: {handshake}");

    for length in [64, 1024] {
        let data = &[7; 1024][..length];
        let mut sent = Vec::new();
        let took = timed(&mut || sent = client.send(data).send);
        usage.report("client sent data");
        say!("ticks to send {length} bytes: {took}");
        let answers = as_peer(|| {
            let received = server.receive(&sent[0]).received;
            assert_eq!(received[0], data);
            server.send(data).send
        });
        drop(sent);
        usage.report("(server)");
        let took = timed(&mut || assert_eq!(client.receive(&answers[0]).received[0], data));
        usage.report("client received data");
        say!("ticks to receive {length} bytes: {took}");
        as_peer(|| drop(answers));
    }
    usage.report("at the end");
}

/// Datagrams that anybody can send who knows the client's address and port, before the server's
/// answer: pieces of messages that are still to come, `messages` in each of 8 records. Nothing of
/// them can be checked, so they are kept. Needs a large heap.
#[cfg(feature = "forged")]
pub fn forged(usage: &mut Usage, messages: u8) {
    let mut client = Session::new(true);
    client.poll();
    usage.report("client that waits for the server");
    for datagram in 1..=6u8 {
        let mut bytes = Vec::new();
        for record in 0..8 {
            bytes.extend([
                22,
                0xfe,
                0xfd,
                0,
                0,
                0,
                0,
                0,
                0,
                datagram,
                record,
                0,
                13 * messages,
            ]);
            for message in 0..messages {
                // One byte of a ServerHello of 200, whose number is 1.
                let offset = datagram * 8 + message;
                bytes.extend([2, 0, 0, 200, 0, 1, 0, 0, offset, 0, 0, 1, 0]);
            }
        }
        let length = bytes.len();
        client.receive(&bytes);
        drop(bytes);
        say!("{datagram} forged, of {length} bytes with {messages} messages in a record");
        usage.report("client took it");
    }
}
