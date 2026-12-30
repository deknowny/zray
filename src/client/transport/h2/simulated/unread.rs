//! Answers that nobody reads, under one limit for all of them. Over real connections, because it is the
//! driver that counts.

use std::pin::{Pin, pin};

use bytes::Bytes;
use tokio::task::LocalSet;
use zray_machine::{Packet, PacketDuplex, PacketLayer};
use zray_outbound::UdpSession;

use super::*;
use crate::client::Unread;
use crate::client::driver::{SharedStream, packet_session};
use crate::client::transport::grpc::message;
use crate::client::unread::IN_USE;

/// So much comes of every answer, and no end.
const GIVES: usize = 1_000_000;
/// At least so much of it stays with the shared connection. The stream takes a little more than 64 KiB.
const KEPT: usize = 900_000;
/// The same if the application reads a little of it, so that every layer above has taken what it can.
const READ: usize = 750_000;
/// Enough for two of them and too little for three.
const TWO: usize = 2_500_000;

/// The whole program, with a server that answers without being asked for anything.
struct Program {
    connector: Arc<Connector>,
    unread: Unread,
    /// See [`Echo::is_shut`].
    is_shut: Rc<Cell<bool>>,
    /// See [`Echo::ends`].
    ends: Rc<Cell<(usize, usize, usize)>>,
    /// See [`Echo::requests`]: one for every stream.
    requests: Rc<Cell<usize>>,
    /// See [`Echo::taken`].
    taken: Rc<Cell<usize>>,
}

impl Program {
    /// Another one that shares nothing but the limit.
    fn connection(&self) -> Shared {
        Shared::new(machine(MODES[1], Second::Never)).under(self.unread.clone())
    }

    async fn stream(&self, shared: &Shared) -> SharedStream {
        let opening = soon();
        let stream = shared.open(&self.connector, Alpn::Default, &opening);
        stream.await.unwrap()
    }

    async fn open(&self, shared: &Shared) -> LayerStream<SharedStream> {
        LayerStream::new(Box::new(Transparent), self.stream(shared).await)
    }

    async fn packets(&self, shared: &Shared) -> UdpSession {
        packet_session(Box::new(Thousands), self.stream(shared).await, &soon())
    }

    fn resets(&self) -> usize {
        self.ends.get().1
    }
}

fn soon() -> Opening {
    Opening::silent(Instant::now() + Duration::from_secs(10), 1)
}

/// Runs `application` with so much memory for answers.
async fn with_memory(limit: usize, application: impl AsyncFnOnce(Program)) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server = listener.local_addr().unwrap().into();
    let platform = Platform::new(Arc::new(SystemDialer));
    let connector = Connector::new(server, &Security::None, &platform).unwrap();
    let program = Program {
        connector: Arc::new(connector),
        // As much as this server sends.
        unread: Unread::with_windows(limit, [GIVES, 15_000_000]),
        is_shut: Rc::default(),
        ends: Rc::default(),
        requests: Rc::default(),
        taken: Rc::default(),
    };
    let (is_shut, ends) = (program.is_shut.clone(), program.ends.clone());
    let (requests, taken) = (program.requests.clone(), program.taken.clone());
    let local = LocalSet::new();
    local.spawn_local(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            let mut echo = Echo::new();
            echo.gives = GIVES;
            (echo.is_shut, echo.ends) = (is_shut.clone(), ends.clone());
            (echo.requests, echo.taken) = (requests.clone(), taken.clone());
            tokio::task::spawn_local(serve(stream, echo, Duration::ZERO, None));
        }
    });
    let done = local.run_until(application(program));
    let done = tokio::time::timeout(Duration::from_secs(60), done).await;
    done.expect("nothing waits for ever");
}

/// What nobody has read up to now is not in use any more.
async fn leave() {
    tokio::time::sleep(IN_USE + Duration::from_millis(100)).await;
}

async fn until(is_so: impl Fn() -> bool) {
    while !is_so() {
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
}

fn reason(error: &std::io::Error) -> Reason {
    DialError::from_io(Stage::Proxy, error).reason
}

/// What the reader of a given up answer gets: all that was with its stream already, and then no end but
/// the reason.
async fn is_told(mut stream: LayerStream<SharedStream>) {
    let mut got = Vec::new();
    let error = stream.read_to_end(&mut got).await.unwrap_err();
    assert_eq!(reason(&error), Reason::Unread, "{error}");
    assert!((1..GIVES / 2).contains(&got.len()), "{}", got.len());
}

#[tokio::test]
async fn who_reads_a_little_keeps_the_answer_and_who_reads_nothing_loses_it() {
    with_memory(TWO, async |program| {
        let shared = program.connection();
        let mut read = program.open(&shared).await;
        until(|| program.unread.kept() > KEPT).await;
        let ignored = program.open(&shared).await;
        until(|| program.unread.kept() > 2 * KEPT).await;
        leave().await;
        // Less than the layer took for the first of these reads, so below nobody notices the others.
        for _ in 0..10 {
            read.read_exact(&mut [0; 1_000]).await.unwrap();
        }
        assert_eq!((ignored.is_given_up(), program.resets()), (false, 0));
        // It has begun after both.
        let mut late = program.open(&shared).await;
        until(|| ignored.is_given_up()).await;
        assert!(!read.is_given_up() && !late.is_given_up());
        // The server need not send the rest.
        until(|| program.resets() > 0).await;
        is_told(ignored).await;
        // The others are on the same connection.
        for one in [&mut read, &mut late] {
            let rest = &mut vec![0; GIVES - 10_000];
            one.read_exact(rest).await.unwrap();
        }
        until(|| program.unread.kept() == 0).await;
    })
    .await;
}

/// Reads a little of each again and again, and never comes to an end.
async fn read_slowly(streams: &mut [LayerStream<SharedStream>]) {
    loop {
        for one in &mut *streams {
            one.read_exact(&mut [0; 100]).await.unwrap();
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// What comes of `other` while these are read slowly.
async fn beside<T>(streams: &mut [LayerStream<SharedStream>], other: impl Future<Output = T>) -> T {
    tokio::select! {
        result = other => result,
        () = read_slowly(streams) => unreachable!("it has no end"),
    }
}

/// The same while `waiting` has to wait.
async fn before<T>(
    waiting: Pin<&mut impl Future>,
    streams: &mut [LayerStream<SharedStream>],
    other: impl Future<Output = T>,
) -> T {
    tokio::select! {
        _ = waiting => panic!("it did not wait"),
        result = beside(streams, other) => result,
    }
}

/// There is memory for two, and five are read slowly: all of them stay. The one that nobody reads goes, and
/// more of them wait until there is room, without a word to the server.
#[tokio::test]
async fn whoever_is_read_stays_and_the_next_one_waits() {
    with_memory(TWO, async |program| {
        let shared = program.connection();
        let ignored = program.open(&shared).await;
        until(|| program.unread.kept() > KEPT).await;
        leave().await;
        let mut read = Vec::new();
        for _ in 0..5 {
            let mut next = beside(&mut read, program.open(&shared)).await;
            next.read_u8().await.unwrap();
            read.push(next);
        }
        beside(&mut read, until(|| ignored.is_given_up())).await;
        beside(&mut read, until(|| program.unread.kept() > 5 * READ)).await;
        let pause = |time| tokio::time::sleep(Duration::from_millis(time));
        // None of them is new any more.
        beside(&mut read, pause(2_500)).await;
        assert!(read.iter().all(|one| !one.is_given_up()));
        assert!(program.unread.kept() > 5 * READ);
        let state = || (program.requests.get(), program.unread.waiting());
        assert_eq!(state(), (6, 0));

        // What is open goes on.
        let taken = program.taken.get();
        read[0].write_all(b"more").await.unwrap();
        read[0].flush().await.unwrap();
        beside(&mut read, until(|| program.taken.get() > taken)).await;

        let short = Opening::silent(Instant::now() + Duration::from_millis(500), 1);
        let late = shared.open(&program.connector, Alpn::Default, &short);
        let error = beside(&mut read, late).await.err().unwrap();
        let known = (error.stage, error.reason);
        assert_eq!(known, (Stage::Transport, Reason::NoRoom));
        // Nor does one that gives up waiting leave anything behind.
        let given_up = tokio::time::timeout(Duration::from_millis(500), program.open(&shared));
        assert!(beside(&mut read, given_up).await.is_err());
        assert_eq!(state(), (6, 0));

        let mut two = pin!(async { tokio::join!(program.open(&shared), program.open(&shared)) });
        before(two.as_mut(), &mut read, until(|| state() == (6, 2))).await;
        before(two.as_mut(), &mut read, pause(500)).await;
        assert_eq!(state(), (6, 2));
        // One goes, and one comes.
        drop(read.pop());
        before(two.as_mut(), &mut read, until(|| state() == (7, 1))).await;
        before(two.as_mut(), &mut read, pause(100)).await;
        assert_eq!(state(), (7, 1));
        drop(read.pop());
        let (first, second) = beside(&mut read, two).await;
        // They are open before the server hears of it.
        beside(&mut read, until(|| state() == (8, 0))).await;
        for mut one in [first, second] {
            one.read_exact(&mut vec![0; GIVES]).await.unwrap();
        }
    })
    .await;
}

/// The application stops to read all at once, and then nothing more happens but that time goes by.
#[tokio::test]
async fn what_was_in_use_goes_a_little_later() {
    with_memory(TWO, async |program| {
        let shared = program.connection();
        let mut read = Vec::new();
        for _ in 0..4 {
            read.push(program.open(&shared).await);
        }
        beside(&mut read, until(|| program.unread.kept() > 4 * READ)).await;
        assert!(read.iter().all(|one| !one.is_given_up()));
        until(|| program.unread.kept() <= TWO && program.resets() > 0).await;
        let gone = read.iter().filter(|one| one.is_given_up()).count();
        assert!((1..=2).contains(&gone), "{gone}");
    })
    .await;
}

/// Ten connections with two answers each, and memory for five.
#[tokio::test]
async fn the_oldest_answers_go_whatever_connection_they_are_on() {
    const FIVE: usize = 5_500_000;
    with_memory(FIVE, async |program| {
        let connections: Vec<_> = (0..10).map(|_| program.connection()).collect();
        let mut streams = Vec::new();
        for shared in connections.iter().chain(&connections) {
            if streams.len().is_multiple_of(5) {
                leave().await;
            }
            streams.push(program.open(shared).await);
            let stay = streams.len().min(5);
            let gone = streams.len() - stay;
            let is_gone = |(place, stream): (usize, &LayerStream<_>)| {
                assert!(place < gone || !stream.is_given_up(), "{place} of {gone}");
                place >= gone || stream.is_given_up()
            };
            until(|| {
                streams.iter().enumerate().all(is_gone) && program.unread.kept() > stay * KEPT
            })
            .await;
            assert!(program.unread.kept() <= FIVE);
        }
        let mut last = streams.split_off(15);
        for stream in streams {
            is_told(stream).await;
        }
        for stream in &mut last {
            stream.read_exact(&mut vec![0; GIVES]).await.unwrap();
        }
    })
    .await;
}

/// Whoever only writes never comes to the end of the answer. It hears at once, and of the true reason.
#[tokio::test]
async fn a_writer_hears_why_the_answer_is_gone() {
    for what in ["waits already", "write", "flush", "shutdown"] {
        with_memory(TWO, async |program| {
            let shared = program.connection();
            let mut stream = program.open(&shared).await;
            until(|| program.unread.kept() > KEPT).await;
            let others = async {
                leave().await;
                [program.open(&shared).await, program.open(&shared).await]
            };
            let (result, _others) = if what == "waits already" {
                program.is_shut.set(true);
                // Until there is no more room, and then on.
                let writing = async {
                    let piece = [7; 10_000];
                    while program.resets() == 0 {
                        stream.write_all(&piece).await?;
                    }
                    Ok::<_, std::io::Error>(())
                };
                tokio::join!(writing, others)
            } else {
                let others = others.await;
                until(|| stream.is_given_up()).await;
                let result = async {
                    match what {
                        "write" => stream.write_all(b"more").await,
                        "flush" => stream.flush().await,
                        _ => stream.shutdown().await,
                    }
                };
                // Not after the time that a writer's error waits for a reader.
                let result = tokio::time::timeout(Duration::from_secs(5), result).await;
                (result.expect("at once"), others)
            };
            assert_eq!(reason(&result.unwrap_err()), Reason::Unread, "{what}");
            // Once more, and the reader hears of it all the same.
            let again = stream.write_all(b"more").await.unwrap_err();
            if what != "shutdown" {
                assert_eq!(reason(&again), Reason::Unread, "{what}");
            }
            is_told(stream).await;
        })
        .await;
    }
}

/// Nobody can give up what a connection holds whose task has ended with its runtime. It does not count, or the
/// others would go for it.
#[tokio::test]
async fn what_an_ended_runtime_leaves_does_not_count() {
    with_memory(TWO, async |program| {
        let mut builder = tokio::runtime::Builder::new_multi_thread();
        let first = builder.worker_threads(1).enable_all().build().unwrap();
        let shared = Arc::new(program.connection());
        let (connection, connector) = (shared.clone(), program.connector.clone());
        let opened = first.spawn(async move {
            let opening = soon();
            let stream = connection.open(&connector, Alpn::Default, &opening);
            stream.await.unwrap()
        });
        let mut left = opened.await.unwrap();
        until(|| program.unread.kept() > KEPT).await;
        first.shutdown_background();
        until(|| program.unread.kept() == 0).await;
        let error = left.read_to_end(&mut Vec::new()).await.unwrap_err();
        assert_eq!(reason(&error), Reason::Local);
        // The same connections with a new task, and the application still has the old stream.
        let mut next = program.open(&shared).await;
        until(|| program.unread.kept() > KEPT).await;
        next.read_exact(&mut vec![0; GIVES]).await.unwrap();
        until(|| program.unread.kept() == 0).await;
    })
    .await;
}

/// A thousand bytes are a packet. Takes none from the application.
struct Thousands;

impl PacketLayer for Thousands {
    fn advance(
        &mut self,
        _env: &mut Env<'_>,
        app: &mut PacketDuplex,
        wire: &mut Duplex,
    ) -> Result<(), DialError> {
        while app.down.room() > 0
            && let Some(payload) = wire.down.take(1_000)
        {
            app.down.push(Packet {
                payload: payload.freeze(),
                peer: anybody(),
            });
        }
        Ok(())
    }
}

fn anybody() -> Target {
    Target::from(std::net::SocketAddr::from(([127, 0, 0, 1], 9)))
}

#[tokio::test]
async fn packets_that_nobody_takes_are_an_answer_too() {
    with_memory(TWO, async |program| {
        let shared = program.connection();
        let mut read = program.packets(&shared).await;
        until(|| program.unread.kept() > KEPT).await;
        let mut ignored = program.packets(&shared).await;
        until(|| program.unread.kept() > 2 * KEPT).await;
        leave().await;
        for _ in 0..10 {
            read.receiver.recv_from().await.unwrap().unwrap();
        }
        let _late = program.open(&shared).await;
        until(|| program.resets() > 0).await;
        let target = anybody();
        let sent = ignored.sender.send_to(Bytes::from_static(b"late"), &target);
        assert_eq!(sent.await.unwrap_err().reason, Reason::Unread);
        let mut count = 0;
        let error = loop {
            match ignored.receiver.recv_from().await {
                Ok(packet) => assert!(packet.is_some(), "an end after {count}"),
                Err(error) => break error,
            }
            count += 1;
        };
        assert_eq!(error.reason, Reason::Unread);
        assert!((1..500).contains(&count), "{count}");
        for _ in 10..GIVES / 1_000 {
            read.receiver.recv_from().await.unwrap().unwrap();
        }
    })
    .await;
}

/// Kinds and streams of what the client sent.
fn frames(up: &mut Pipe) -> Vec<(u8, u32)> {
    let mut all = Vec::new();
    while let Some(head) = up.take(9) {
        up.skip(usize::from(head[1]) << 8 | usize::from(head[2]));
        let id = u32::from_be_bytes([head[5], head[6], head[7], head[8]]);
        all.push((head[3], id));
    }
    all
}

/// It has a connection, says which one, and the server hears nothing of it.
#[test]
fn a_stream_that_is_held_asks_for_nothing() {
    for transport in MODES {
        let mut alone = Alone::new(transport);
        let (mut app, mut wire) = (Duplex::default(), Duplex::default());
        let turn = |alone: &mut Alone, app: &mut Duplex, wire: &mut Duplex| {
            let env = &mut Env {
                now: Instant::now(),
                unix_time: Duration::ZERO,
                random: &mut SeededRandom(1),
            };
            alone.advance(env, app, wire).unwrap();
        };
        assert!(alone.machine.holds_answers());
        alone.streams.get_mut(alone.stream).unwrap().is_held = true;
        for _ in 0..3 {
            turn(&mut alone, &mut app, &mut wire);
        }
        // The connection's preface comes before its frames.
        wire.up.skip(24);
        let sent = frames(&mut wire.up);
        assert!(sent.iter().all(|(_, id)| *id == 0), "{transport}: {sent:?}");
        let entry = alone.streams.get_mut(alone.stream).unwrap();
        let known = (entry.state.clone(), entry.link);
        assert_eq!(
            known,
            (StreamState::Opening, Some(LinkId(0))),
            "{transport}"
        );

        entry.is_held = false;
        turn(&mut alone, &mut app, &mut wire);
        let sent = frames(&mut wire.up);
        assert!(sent.contains(&(1, 1)), "{transport}: {sent:?}");
        let entry = alone.streams.get(alone.stream).unwrap();
        let known = (entry.state.clone(), entry.link);
        assert_eq!(known, (StreamState::Open, Some(LinkId(0))), "{transport}");
    }
}

/// Every transport, also those whose answer belongs to the request that carries the upload. If the
/// application has come back in time, it keeps the answer.
#[test]
fn only_an_answer_that_still_waits_is_given_up() {
    const PIECES: usize = 30;
    for transport in MODES {
        for is_read in [false, true] {
            let mut alone = Alone::new(transport);
            let (mut app, mut wire) = (Duplex::default(), Duplex::default());
            let turn = |alone: &mut Alone, app: &mut Duplex, wire: &mut Duplex| {
                let env = &mut Env {
                    now: Instant::now(),
                    unix_time: Duration::ZERO,
                    random: &mut SeededRandom(1),
                };
                alone.advance(env, app, wire)
            };
            let piece = |out: &mut BytesMut| {
                let data = vec![7; 10_000];
                if transport.contains("grpc") {
                    frame(out, 0, 0, 1, &message(&data));
                } else {
                    frame(out, 0, 0, 1, &data);
                }
            };
            app.up.push_slice(b"question");
            turn(&mut alone, &mut app, &mut wire).unwrap();
            let mut answer = BytesMut::new();
            frame(&mut answer, 4, 0, 0, &[]);
            let status = [(":status".to_owned(), "200".to_owned())];
            frame(&mut answer, 1, 4, 1, &Encoder::new().encode(&status));
            for _ in 0..PIECES {
                piece(&mut answer);
            }
            wire.down.push(answer);
            turn(&mut alone, &mut app, &mut wire).unwrap();
            let unread = |alone: &Alone| alone.streams.get(alone.stream).unwrap().unread;
            assert!(unread(&alone) > 200_000, "{transport}: {}", unread(&alone));

            let mut got = 0;
            while is_read && unread(&alone) > 0 {
                got += app.down.skip(app.down.len());
                turn(&mut alone, &mut app, &mut wire).unwrap();
            }
            wire.up.skip(wire.up.len());
            let entry = alone.streams.get_mut(alone.stream).unwrap();
            entry.gives_way = true;
            let result = turn(&mut alone, &mut app, &mut wire);
            let entry = alone.streams.get(alone.stream).unwrap();
            assert_eq!((entry.gives_way, entry.unread), (false, 0), "{transport}");
            assert!(!app.down.is_ended(), "{transport}: an ordinary end");
            let is_reset = frames(&mut wire.up).contains(&(3, 1));
            if is_read {
                assert_eq!((result, is_reset), (Ok(()), false), "{transport}");
                let mut more = BytesMut::new();
                piece(&mut more);
                wire.down.push(more);
                turn(&mut alone, &mut app, &mut wire).unwrap();
                while !app.down.is_empty() {
                    got += app.down.skip(app.down.len());
                    turn(&mut alone, &mut app, &mut wire).unwrap();
                }
                assert_eq!(got, (PIECES + 1) * 10_000, "{transport}");
            } else {
                let error = Err(DialError::unread());
                assert_eq!((result, is_reset), (error, true), "{transport}");
                assert!(!app.down.is_empty(), "{transport}: what was there is lost");
            }
        }
    }
}
