//! For the lab: an upload over real sockets with real time, through the driver that HTTP/3 has. The server is
//! the one of our own tests, on another thread; the processor time is that of the client's thread alone.

use std::net::{IpAddr, Ipv4Addr, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::BytesMut;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use zray_machine::quic::{QuicLinks, QuicMultiplexer};
use zray_machine::{Env, LinkId, LinkState, StreamState, Streams};
use zray_outbound::{Dialer, Host, Opening, SystemDialer};
use zray_quic::testing::Server;
use zray_quic::{Quic, Read, Sockets, Write};
use zray_quic_tokio::{Shared, with_env};

const LIMIT: Duration = Duration::from_secs(600);

/// One stream on one connection, as it is.
#[derive(Default)]
struct Plain {
    link: Option<LinkId>,
    stream: Option<zray_quic::StreamId>,
    unsent: BytesMut,
    is_sent: bool,
    start: Option<Instant>,
    calls: u64,
    called_at: Option<Instant>,
    /// The longest time between two calls since the last line.
    pause: Duration,
    said: u128,
    seen: Arc<Mutex<Vec<String>>>,
}

impl QuicMultiplexer<Quic> for Plain {
    fn advance(&mut self, _: &mut Env<'_>, streams: &mut Streams, links: &mut QuicLinks<Quic>) {
        let link = *self.link.get_or_insert_with(|| links.open());
        let mut gone = Vec::new();
        for (id, entry) in streams.iter_mut() {
            if entry.abandoned {
                gone.push(id);
                continue;
            }
            let Some(link) = links.get_mut(link) else {
                continue;
            };
            if let LinkState::Failed(error) = &link.state {
                entry.state = StreamState::Failed(error.clone());
                continue;
            }
            let (LinkState::Open { .. }, Some(quic)) = (&link.state, &mut link.quic) else {
                continue;
            };
            entry.state = StreamState::Open;
            // Every 100 ms, and what is true at last.
            self.calls += 1;
            let now = Instant::now();
            let pause = now - self.called_at.replace(now).unwrap_or(now);
            self.pause = self.pause.max(pause);
            let passed = self.start.get_or_insert_with(Instant::now).elapsed();
            let is_over = entry.pipes.down.is_ended();
            if passed.as_millis() / 100 >= self.said || is_over {
                self.said = passed.as_millis() / 100 + 1;
                let line = format!(
                    "{} ms, calls {}, longest pause {} us, {}",
                    passed.as_millis(),
                    self.calls,
                    std::mem::take(&mut self.pause).as_micros(),
                    quic.lab_state()
                );
                self.seen.lock().unwrap().push(line);
            }
            let stream = *self.stream.get_or_insert_with(|| quic.open_bi().unwrap());
            loop {
                if self.unsent.is_empty() {
                    let Some(data) = entry.pipes.up.pop() else {
                        break;
                    };
                    self.unsent = data;
                }
                let Write::Accepted(count) = quic.write(stream, &self.unsent) else {
                    break;
                };
                let _ = self.unsent.split_to(count);
            }
            if self.unsent.is_empty() && entry.pipes.up.is_finished() && !self.is_sent {
                quic.finish(stream);
                self.is_sent = true;
            }
            if !entry.pipes.down.is_ended() && matches!(quic.read(stream, 1024), Read::End) {
                entry.pipes.down.finish();
                let line = format!("the end, calls {}, {}", self.calls, quic.lab_state());
                self.seen.lock().unwrap().push(line);
            }
        }
        for id in gone {
            streams.remove(id);
        }
    }

    fn close_code(&self) -> u32 {
        0
    }
}

/// Takes what comes and says nothing until the end of the stream.
fn serve(socket: &UdpSocket, is_over: &AtomicBool) {
    let mut server = Server::silent();
    let mut buffer = [0; 2048];
    let mut client = None;
    while !is_over.load(Ordering::Relaxed) {
        // The first one may be waited for: the server's own timers are a millisecond late at most.
        socket.set_nonblocking(false).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_millis(1)))
            .unwrap();
        for _ in 0..64 {
            let Ok((length, from)) = socket.recv_from(&mut buffer) else {
                break;
            };
            client = Some(from);
            server.receive(Instant::now(), BytesMut::from(&buffer[..length]));
            socket.set_nonblocking(true).unwrap();
        }
        for datagram in server.run(Instant::now()) {
            let _ = socket.send_to(&datagram, client.unwrap());
        }
    }
}

/// Of this thread, in nanoseconds.
fn processor_time() -> u64 {
    let said = std::fs::read_to_string("/proc/thread-self/schedstat").unwrap();
    said.split_whitespace().next().unwrap().parse().unwrap()
}

#[test]
#[ignore = "a measurement"]
fn an_upload_in_real_time() {
    let size: usize = std::env::var("CLOCK_BYTES").unwrap().parse().unwrap();
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port = socket.local_addr().unwrap().port();
    let is_over = Arc::new(AtomicBool::new(false));
    let serving = std::thread::spawn({
        let is_over = is_over.clone();
        move || serve(&socket, &is_over)
    });
    let seen = Arc::<Mutex<Vec<String>>>::default();
    let plain = Plain {
        seen: seen.clone(),
        ..Plain::default()
    };
    let make = move |ip: IpAddr, _| {
        let quic = with_env(|env| Server::client_with(env, port, congestion()));
        let bind = |peer| Dialer::bind_udp(&SystemDialer, peer);
        Ok((quic, Sockets::new(ip, Box::new(bind))))
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let host = Host::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST));
        let shared = Shared::new(Box::new(plain), host, Arc::new(SystemDialer), make);
        let opening = Opening::silent(Instant::now() + LIMIT, 1);
        let mut stream = shared.open(&opening).await.unwrap();
        let data = vec![7; 64 * 1024];
        let (start, used) = (Instant::now(), processor_time());
        let uploading = async {
            let mut left = size;
            while left > 0 {
                let count = left.min(data.len());
                stream.write_all(&data[..count]).await.unwrap();
                left -= count;
            }
            stream.shutdown().await.unwrap();
            // The server ends its side when it has read all.
            assert_eq!(stream.read(&mut [0; 1]).await.unwrap(), 0);
        };
        tokio::time::timeout(LIMIT, uploading).await.expect("stuck");
        println!(
            "CLOCK {} {}",
            start.elapsed().as_micros(),
            (processor_time() - used) / 1000
        );
    });
    for line in seen.lock().unwrap().iter() {
        println!("SEEN {line}");
    }
    is_over.store(true, Ordering::Relaxed);
    serving.join().unwrap();
}
