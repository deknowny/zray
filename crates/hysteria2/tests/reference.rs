//! Our client against the official server, a black box.
//!
//! `HYSTERIA_REF=/path/to/hysteria cargo test -p zray-hysteria2 --test reference -- --ignored`

mod support;

use std::io::Write as _;
use std::net::TcpStream;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use bytes::{Bytes, BytesMut};
use support::{Driver, LossyPath, ReferenceClient, Server, http_target, tcp_sink, udp_echo};
use zray_http3::connection::{Connection, Field, RequestId};
use zray_hysteria2::brutal::Tuning;
use zray_hysteria2::client::Credentials;
use zray_machine::{Packet, Pipe, Reason, Stage, StreamState, Target};

const LIMIT: Duration = Duration::from_secs(10);
const OBFS: &str = "obfs:\n  type: salamander\n  salamander:\n    password: our-test-mask\n";

fn credentials(auth: &str) -> Credentials {
    Credentials {
        auth: auth.to_owned(),
        receive_rate: None,
    }
}

fn request(driver: &mut Driver, target: Target) -> Vec<u8> {
    let id = driver.client.open_tcp(&mut driver.streams, target);
    let pipes = &mut driver.streams.get_mut(id).unwrap().pipes;
    pipes
        .up
        .push_slice(b"GET / HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n");
    let mut answer = BytesMut::new();
    driver
        .run_until(LIMIT, |_, streams| {
            let entry = streams.get_mut(id).unwrap();
            assert!(!matches!(entry.state, StreamState::Failed(_)), "{entry:?}");
            while let Some(chunk) = entry.pipes.down.pop() {
                answer.extend_from_slice(&chunk);
            }
            entry.pipes.down.is_finished()
        })
        .unwrap();
    answer.to_vec()
}

#[test]
#[ignore = "needs HYSTERIA_REF"]
fn a_request_goes_through() {
    let server = Server::start("request", "");
    let target = http_target(b"hello from the target");
    let mut driver = Driver::new(&server, credentials("our-test-password"), None);
    let answer = request(&mut driver, target.into());
    assert!(answer.ends_with(b"hello from the target"));
    eprintln!("{:?}", driver.client.accepted());
    driver.close();
}

#[test]
#[ignore = "needs HYSTERIA_REF"]
fn salamander_and_a_large_answer() {
    let server = Server::start("salamander", OBFS);
    let body: &'static [u8] = (0..4_000_000u32)
        .map(|index| (index * 7) as u8)
        .collect::<Vec<_>>()
        .leak();
    let target = http_target(body);
    let mut driver = Driver::new(
        &server,
        credentials("our-test-password"),
        Some("our-test-mask"),
    );
    assert!(request(&mut driver, target.into()).ends_with(body));
    driver.close();
}

#[test]
#[ignore = "needs HYSTERIA_REF"]
fn udp_small_and_fragmented() {
    let server = Server::start("udp", "");
    let echo = udp_echo();
    let mut driver = Driver::new(&server, credentials("our-test-password"), None);
    let session = driver.client.open_udp();
    for length in [1, 1000, 4000] {
        let payload: Bytes = (0..length).map(|index| index as u8).collect();
        let packets = driver.client.udp(session).unwrap();
        packets.up.push(Packet {
            payload: payload.clone(),
            peer: echo.into(),
        });
        let mut answer = None;
        driver
            .run_until(LIMIT, |client, _| {
                answer = client.udp(session).unwrap().down.pop();
                answer.is_some()
            })
            .unwrap();
        let answer = answer.unwrap();
        assert_eq!((answer.payload, answer.peer), (payload, echo.into()));
    }
    driver.close();
}

#[test]
#[ignore = "needs HYSTERIA_REF"]
fn a_wrong_password_is_named() {
    let server = Server::start("password", "");
    let mut driver = Driver::new(&server, credentials("wrong"), None);
    let error = driver.run_until(LIMIT, |_, _| false).unwrap_err();
    eprintln!("{error}");
    assert_eq!((error.stage, error.reason), (Stage::Proxy, Reason::Auth));
}

/// To a stranger the server is an ordinary website over HTTP/3, made by somebody else: many
/// requests at once, with and without a body, and answers longer than any window.
#[test]
#[ignore = "needs HYSTERIA_REF"]
fn ordinary_http3_requests() {
    let page: String = ('a'..='z').cycle().take(200_000).collect();
    let server = Server::start(
        "website",
        &format!(
            "masquerade:\n  type: string\n  string:\n    content: {page}\n    headers:\n      \
             x-page: ours\n    statusCode: 203\n"
        ),
    );
    let mut driver = Driver::new(&server, credentials("nobody asks"), None);
    let mut connection = Connection::new();
    let mut requests: Vec<(RequestId, Pipe, Vec<u8>)> = Vec::new();
    let field = |name: &str, value: &str| -> Field { (name.to_owned(), value.to_owned()) };
    driver
        .run_quic(LIMIT, |quic| {
            for number in requests.len()..40 {
                let has_body = number % 2 == 1;
                let fields = [
                    field(":method", if has_body { "POST" } else { "GET" }),
                    field(":scheme", "https"),
                    field(":authority", "localhost"),
                    field(":path", &format!("/page/{number}")),
                    field("x-own", "value"),
                ];
                let id = connection.request(&fields, !has_body, quic);
                let mut up = Pipe::new(200_000);
                if has_body {
                    up.push(BytesMut::from(&vec![7; 100_000][..]));
                    up.finish();
                }
                requests.push((id, up, Vec::new()));
            }
            connection.advance(quic).unwrap();
            let mut is_over = true;
            for (id, up, page) in &mut requests {
                connection.send_from(*id, up, quic);
                let exchange = connection.exchange(*id).unwrap();
                assert!(exchange.broken.is_none(), "{:?}", exchange.broken);
                while let Some(chunk) = exchange.body.pop() {
                    page.extend_from_slice(&chunk);
                }
                is_over &= exchange.body.is_finished() && connection.is_sent(*id);
            }
            is_over
        })
        .unwrap();
    for (id, _, received) in &requests {
        let answer = connection.exchange(*id).unwrap().answer.as_ref().unwrap();
        assert_eq!(answer.status, 203);
        assert_eq!(answer.field("x-page"), Some("ours"));
        assert!(received == page.as_bytes(), "{} bytes", received.len());
    }
    driver.close();
}

#[test]
#[ignore = "needs HYSTERIA_REF"]
fn a_closed_port_is_named() {
    let server = Server::start("closed", "");
    // Bound and dropped: nobody listens there.
    let target = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let mut driver = Driver::new(&server, credentials("our-test-password"), None);
    let id = driver.client.open_tcp(&mut driver.streams, target.into());
    let mut failure = None;
    driver
        .run_until(LIMIT, |_, streams| {
            if let StreamState::Failed(error) = &streams.get_mut(id).unwrap().state {
                failure = Some(error.clone());
            }
            failure.is_some()
        })
        .unwrap();
    let failure = failure.unwrap();
    eprintln!("{failure}");
    assert_eq!(failure.stage, Stage::Target);
    driver.close();
}

const MEGABITS: u64 = 20;
const ONE_WAY: Duration = Duration::from_millis(25);
const WARM_UP: Duration = Duration::from_millis(1500);
const MEASURE: Duration = Duration::from_secs(3);

/// Delivered and sent, as shares of the agreed rate.
struct Measured {
    delivered: f64,
    sent: f64,
}

/// Watches the counters while `keep_going` keeps an upload busy.
fn measure(
    arrived: &AtomicU64,
    path: &LossyPath,
    loss: u32,
    mut keep_going: impl FnMut(),
) -> Measured {
    let run = |until: Instant, keep_going: &mut dyn FnMut()| {
        while Instant::now() < until {
            keep_going();
        }
        (
            Instant::now(),
            arrived.load(Ordering::Relaxed),
            path.sent.load(Ordering::Relaxed),
        )
    };
    // A lost handshake packet costs a second or more, which is not what is measured here:
    // the losses begin once the target has its first byte.
    let began = Instant::now();
    while arrived.load(Ordering::Relaxed) == 0 {
        assert!(began.elapsed() < Duration::from_secs(20), "nothing arrives");
        keep_going();
    }
    path.loss.store(loss, Ordering::Relaxed);
    let start = run(Instant::now() + WARM_UP, &mut keep_going);
    let end = run(start.0 + MEASURE, &mut keep_going);
    let share = |from: u64, to: u64| {
        (to - from) as f64 * 8.0 / (end.0 - start.0).as_secs_f64() / (MEGABITS * 1_000_000) as f64
    };
    Measured {
        delivered: share(start.1, end.1),
        sent: share(start.2, end.2),
    }
}

fn our_upload(server: &Server, loss: u32, one_way: Duration, tuning: Tuning) -> Measured {
    let (sink, arrived) = tcp_sink();
    let path = LossyPath::start(server.address, one_way);
    let mut driver = Driver::through(
        server,
        path.address,
        credentials("our-test-password"),
        None,
        Some(MEGABITS * 1_000_000 / 8),
        tuning,
    );
    let id = driver.client.open_tcp(&mut driver.streams, sink.into());
    let measured = measure(&arrived, &path, loss, || {
        driver
            .run_until(LIMIT, |_, streams| {
                let up = &mut streams.get_mut(id).unwrap().pipes.up;
                while up.room() > 0 {
                    up.push_slice(&[0x5a; 16 * 1024]);
                }
                true
            })
            .unwrap();
        std::thread::sleep(Duration::from_micros(200));
    });
    driver.close();
    measured
}

fn their_upload(server: &Server, loss: u32) -> Measured {
    let (sink, arrived) = tcp_sink();
    let path = LossyPath::start(server.address, ONE_WAY);
    let client = ReferenceClient::start(server, path.address, MEGABITS, sink);
    let deadline = Instant::now() + LIMIT;
    let mut stream = loop {
        match TcpStream::connect(client.forward) {
            Ok(stream) => break stream,
            Err(error) => assert!(Instant::now() < deadline, "{error}"),
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    stream
        .set_write_timeout(Some(Duration::from_millis(100)))
        .unwrap();
    measure(&arrived, &path, loss, || {
        // A full buffer only means the upload is busy.
        let _ = stream.write(&[0x5a; 16 * 1024]);
    })
}

/// 20 Mbit/s, 50 ms round trip, both clients over the same kind of path.
#[test]
#[ignore = "needs HYSTERIA_REF"]
fn the_agreed_rate_arrives_despite_losses() {
    let server = Server::start("rate", "");
    let mut table = String::new();
    let mut slow = Vec::new();
    for loss in [0, 1, 5, 10, 20, 30] {
        // One after the other: two unoptimised clients at once are short of processor time.
        let ours = our_upload(&server, loss, ONE_WAY, Tuning::default());
        let theirs = their_upload(&server, loss);
        table += &format!(
            "loss {loss:2} %: ours delivered {:.2} sent {:.2}; reference delivered {:.2} sent {:.2}\n",
            ours.delivered, ours.sent, theirs.delivered, theirs.sent
        );
        if ours.delivered < 0.9 * theirs.delivered {
            slow.push(loss);
        }
    }
    // Past the capture of passing tests: the numbers are the point.
    let _ = std::io::stderr().write_all(table.as_bytes());
    assert!(
        slow.is_empty(),
        "slower than the reference at {slow:?} %:\n{table}"
    );
}

/// The measurements behind [`Tuning::default`]: not a check, runs only when
/// asked for by its whole name.
#[test]
#[ignore = "needs HYSTERIA_REF"]
fn tuning_sweep() {
    if !std::env::args().any(|argument| argument == "tuning_sweep") {
        return;
    }
    let server = Server::start("tuning", "");
    let mut cells = Vec::new();
    for round_trips in [1.0, 1.5, 2.0, 3.0] {
        for one_way in [5, 25, 100] {
            cells.push((0.75, round_trips, one_way, 10));
        }
    }
    for least_delivered in [0.85, 0.75, 0.65] {
        for loss in [20, 30] {
            cells.push((least_delivered, 2.0, 25, loss));
        }
    }
    for (least_delivered, round_trips, one_way, loss) in cells {
        let tuning = Tuning {
            least_delivered,
            round_trips,
            ..Tuning::default()
        };
        let measured = our_upload(&server, loss, Duration::from_millis(one_way), tuning);
        let line = format!(
            "tuning least {least_delivered} trips {round_trips} rtt {} loss {loss}: delivered {:.3} \
             sent {:.3}\n",
            2 * one_way,
            measured.delivered,
            measured.sent
        );
        let _ = std::io::stderr().write_all(line.as_bytes());
    }
}
