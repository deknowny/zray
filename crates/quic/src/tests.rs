//! The client against a server over bad networks, in virtual time.

use std::cell::Cell;
use std::sync::Arc;
use std::sync::atomic::AtomicU64;
use std::time::{Duration, Instant};

use bytes::BytesMut;
use quinn_proto::StreamId;
use quinn_proto::congestion::{self, ControllerFactory, CubicConfig, NewRenoConfig};
use zray_hysteria2::brutal::{BrutalConfig, Rate, Tuning};
use zray_machine::{Env, PortRange, Reason, SeededRandom, Stage};

use crate::bbr::BbrConfig;
use crate::recovery::{Recovering, Step};
use crate::spare::{Choice, choose};
use crate::testing::{Conditions, REFUSAL, Server, Setup, World, numbered, pattern};
use crate::{Event, Quic, Read, Write};

const SECOND: Duration = Duration::from_secs(1);

#[test]
fn data_survives_loss_and_reordering() {
    for loss in [0, 10, 50, 100, 200] {
        for seed in 1..=3 {
            let mut world = World::new(Setup {
                seed,
                conditions: Conditions {
                    loss,
                    jitter: Duration::from_millis(20),
                    ..Conditions::default()
                },
                ..Setup::default()
            });
            world.connect();
            let handshake = world.elapsed();
            let data = pattern(300_000);
            assert!(world.echo(&data, 300 * SECOND, |_, _| {}) == data);
            println!(
                "loss {loss} of 1000, seed {seed}: handshake {handshake:?}, all {:?}, {} datagrams",
                world.elapsed(),
                world.sent.0
            );
        }
    }
}

/// A damaged packet is a lost one: the connection and the packets around it go on.
#[test]
fn damaged_packets_harm_no_others() {
    for seed in 1..=5 {
        let mut world = World::new(Setup {
            seed,
            conditions: Conditions {
                damage: 100,
                ..Conditions::default()
            },
            ..Setup::default()
        });
        world.connect();
        let data = pattern(300_000);
        assert!(world.echo(&data, 300 * SECOND, |_, _| {}) == data);
        assert!(world.failure().is_none(), "{:?}", world.failure());
    }
}

#[test]
fn the_same_seed_gives_the_same_losses() {
    let run = || {
        let mut world = World::new(Setup {
            conditions: Conditions {
                loss: 100,
                ..Conditions::default()
            },
            ..Setup::default()
        });
        world.connect();
        world.echo(&pattern(100_000), 60 * SECOND, |_, _| {});
        (world.elapsed(), world.sent)
    };
    assert_eq!(run(), run());
}

/// That the value is the one the server has is seen only with a reference server.
#[test]
fn keying_material_is_there_after_the_handshake() {
    let mut world = World::new(Setup::default());
    let export = |world: &World, context: &[u8]| {
        let mut out = [0; 32];
        let is_there = world
            .client
            .export_keying_material(&mut out, b"label", context);
        is_there.then_some(out)
    };
    assert_eq!(export(&world, b"one"), None);
    world.connect();
    let one = export(&world, b"one");
    assert!(one.is_some());
    assert_eq!(one, export(&world, b"one"));
    assert_ne!(one, export(&world, b"two"));
}

#[test]
fn a_hello_retry_request_is_answered() {
    let mut world = World::new(Setup {
        retry: true,
        ..Setup::default()
    });
    world.connect();
    assert_eq!(world.echo(b"hello", SECOND, |_, _| {}), b"hello");
}

#[test]
fn blocked_udp_is_told_from_a_slow_server() {
    let mut world = World::new(Setup {
        conditions: Conditions {
            blocked: true,
            ..Conditions::default()
        },
        ..Setup::default()
    });
    assert!(world.run_until(60 * SECOND, |world| world.failure().is_some()));
    let error = world.failure().unwrap();
    assert_eq!(
        (error.stage, error.reason),
        (Stage::Connect, Reason::UdpBlocked)
    );
    assert_eq!(world.elapsed(), 5 * SECOND);
}

#[test]
fn the_caller_may_give_less_time() {
    let mut world = World::new(Setup {
        conditions: Conditions {
            blocked: true,
            ..Conditions::default()
        },
        deadline: Some(2 * SECOND),
        ..Setup::default()
    });
    assert!(world.run_until(60 * SECOND, |world| world.failure().is_some()));
    assert_eq!(world.elapsed(), 2 * SECOND);
    let error = world.failure().unwrap();
    assert_eq!(
        (error.stage, error.reason),
        (Stage::Connect, Reason::Timeout)
    );
}

#[test]
fn the_steps_of_a_connection_are_told_once_and_in_order() {
    let mut world = World::new(Setup::default());
    world.connect();
    world.run_for(SECOND);
    let steps: Vec<_> = world
        .events
        .iter()
        .filter(|event| matches!(event, Event::Heard | Event::Connected))
        .collect();
    assert!(matches!(steps[..], [Event::Heard, Event::Connected]));
}

#[test]
fn refusals_have_reasons() {
    let mut world = World::new(Setup {
        trusted: false,
        ..Setup::default()
    });
    world.run_for(SECOND);
    let error = world.failure().unwrap();
    assert_eq!(
        (error.stage, error.reason),
        (Stage::Security, Reason::Certificate)
    );

    // The server answers with a protocol we did not offer.
    let mut world = World::new(Setup {
        alpn: "other",
        ..Setup::default()
    });
    world.run_for(SECOND);
    assert_eq!(world.failure().unwrap().reason, Reason::Tls);
}

#[test]
fn a_transfer_goes_on_through_changes_of_network() {
    let mut world = World::new(Setup {
        conditions: Conditions {
            loss: 20,
            ..Conditions::default()
        },
        ..Setup::default()
    });
    world.connect();
    let data = pattern(1_000_000);
    let mut changes = 0;
    let echo = world.echo(&data, 120 * SECOND, |world, got| {
        if got > (changes + 1) * 200_000 && changes < 3 {
            changes += 1;
            world.with_env(|client, env| client.network_changed(env));
        }
    });
    assert!(echo == data);
    assert_eq!(changes, 3);
    assert_eq!(world.peers().len(), 4);
    assert!(world.failure().is_none());
}

#[test]
fn ports_hop_on_time_and_streams_live() {
    let mut world = World::new(Setup {
        ports: PortRange {
            first: 20_000,
            last: 30_000,
        },
        ..Setup::default()
    });
    world.connect();
    world.run_for(95 * SECOND);
    assert_eq!(world.peers().len(), 4, "hops at 30, 60 and 90 s");
    // Drawn from 10,001, always the same here.
    assert_eq!(world.ports.len(), 4, "{:?}", world.ports);
    assert_eq!(world.echo(b"still here", SECOND, |_, _| {}), b"still here");
}

/// What was under way to the old address when the network changed is no sign that the new one
/// works.
#[test]
fn late_packets_say_nothing_about_the_new_network() {
    let mut world = World::new(Setup::default());
    world.connect();
    let stream = world.client.open_bi().unwrap();
    assert_eq!(world.client.write(stream, b"question"), Write::Accepted(8));
    // The answer has left the server and has not arrived.
    world.run_for(world.conditions.delay * 3 / 2);
    world.with_env(|client, env| client.network_changed(env));
    world.conditions.blocked = true;
    world.run_for(world.conditions.delay);
    assert_eq!(world.client.heard_at(), None);
    assert!(matches!(world.client.read(stream, 100), Read::Data(_)));
    world.run_for(4 * SECOND);
    assert_eq!(world.failure().unwrap().reason, Reason::Timeout);

    let mut world = World::new(Setup::default());
    world.connect();
    world.with_env(|client, env| client.network_changed(env));
    let changed = world.now;
    world.run_for(SECOND);
    assert!(world.client.heard_at().unwrap() > changed);
}

#[test]
fn what_came_before_the_end_is_still_read() {
    let mut world = World::new(Setup::default());
    world.connect();
    let stream = world.client.open_bi().unwrap();
    assert_eq!(world.client.write(stream, b"question"), Write::Accepted(8));
    world.run_for(SECOND);
    world.with_env(|client, env| client.close(env, 0_u32.into()));
    assert_eq!(
        world.client.read(stream, 100),
        Read::Data("question".into())
    );
    assert_eq!(world.client.read(stream, 100), Read::Blocked);
}

/// Taken is not arrived: that is known only from the server's word.
#[test]
fn an_end_is_confirmed_when_everything_has_arrived() {
    let mut world = World::new(Setup::default());
    world.connect();
    let stream = world.client.open_bi().unwrap();
    assert!(matches!(
        world.client.write(stream, &pattern(5_000)),
        Write::Accepted(5_000)
    ));
    world.client.finish(stream);
    assert!(!world.client.is_confirmed(stream));
    let limit = Duration::from_secs(5);
    assert!(world.run_until(limit, |world| world.client.is_confirmed(stream)));
    // Nothing is waited for once the stream is given up.
    let stream = world.client.open_bi().unwrap();
    let _ = world.client.write(stream, &pattern(5_000));
    world.client.finish(stream);
    world.client.reset(stream, 0u32.into());
    assert!(world.client.is_confirmed(stream));
}

#[test]
fn an_idle_connection_is_kept_and_a_dead_one_noticed() {
    let mut world = World::new(Setup::default());
    world.connect();
    world.run_for(600 * SECOND);
    assert_eq!(world.echo(b"awake", SECOND, |_, _| {}), b"awake");
    world.conditions.blocked = true;
    let before = world.now;
    assert!(world.run_until(60 * SECOND, |world| world.failure().is_some()));
    assert_eq!(world.failure().unwrap().reason, Reason::Timeout);
    // Thirty seconds after the first unanswered keep-alive, which leaves within ten
    // (RFC 9000 §10.1).
    assert!(world.now - before <= 41 * SECOND);
}

/// It may have heard us later than we heard it, so what is there waits on. New streams do not.
#[test]
fn a_connection_the_server_may_have_given_up_takes_no_new_streams() {
    let mut world = World::new(Setup {
        patience: 10 * SECOND,
        ..Setup::default()
    });
    world.connect();
    assert_eq!(world.echo(b"here", SECOND, |_, _| {}), b"here");
    world.conditions.blocked = true;
    world.run_for(9 * SECOND);
    assert!(!world.client.health(world.now).in_doubt);
    world.run_for(2 * SECOND);
    let health = world.client.health(world.now);
    assert!(health.in_doubt && health.silent >= crate::spare::PATIENCE);
    assert!(world.client.is_in_doubt());
    assert!(world.failure().is_none());
    // The server's own probe would have come by now.
    let begun = world.now;
    assert!(world.run_until(60 * SECOND, |world| world.failure().is_some()));
    assert!(world.now - begun < 20 * SECOND);
}

#[test]
fn waking_up_tells_quickly_whether_the_connection_lives() {
    // A short sleep: it lives.
    let mut world = World::new(Setup::default());
    world.connect();
    world.sleep(20 * SECOND);
    world.with_env(|client, env| client.revive(env));
    world.run_for(5 * SECOND);
    assert!(world.failure().is_none());

    // What waited in the socket during the sleep did not spoil the timing.
    assert!(world.client.rtt() < Duration::from_millis(200));
    assert_eq!(world.echo(b"on", SECOND, |_, _| {}), b"on");

    // The server forgot us meanwhile: known within a second, not in thirty.
    world.conditions.blocked = true;
    world.sleep(10 * SECOND);
    let woken = world.now;
    world.with_env(|client, env| client.revive(env));
    assert!(world.run_until(60 * SECOND, |world| world.failure().is_some()));
    assert_eq!(world.now - woken, SECOND);

    // Longer than the idle timeout: known at once.
    let mut world = World::new(Setup::default());
    world.connect();
    world.sleep(120 * SECOND);
    let woken = world.now;
    world.with_env(|client, env| client.revive(env));
    assert!(world.run_until(SECOND, |world| world.failure().is_some()));
    assert_eq!(world.now, woken);
}

/// Whoever asks learns it before the first packet is lost.
#[test]
fn a_server_that_takes_no_datagrams_says_so_in_two_ways() {
    for (limit, takes) in [(None, false), (Some(0), false), (Some(65_535), true)] {
        let mut world = World::taking_datagrams(limit);
        world.connect();
        let size = world.client.max_datagram_size();
        assert_eq!(size.is_some(), takes, "{limit:?}: {size:?}");
    }
}

#[test]
fn a_call_loses_only_what_the_network_loses() {
    let mut world = World::new(Setup {
        conditions: Conditions {
            loss: 50,
            jitter: Duration::from_millis(10),
            ..Conditions::default()
        },
        ..Setup::default()
    });
    world.connect();
    let mut sent_at: Vec<Instant> = Vec::new();
    let mut delays = Vec::new();
    // Twenty seconds of voice: a packet every 20 ms.
    for number in 0..1000 {
        sent_at.push(world.now);
        world.client.send_datagram(numbered(number, 160)).unwrap();
        let limit = world.now + Duration::from_millis(20);
        loop {
            let more = world.step(limit);
            while let Some(data) = world.client.read_datagram() {
                let number = u32::from_be_bytes(data[..4].try_into().unwrap());
                delays.push(world.now - sent_at[number as usize]);
            }
            if !more {
                break;
            }
        }
    }
    let worst = delays.iter().max().unwrap();
    println!("{} of 1000 came back, at most {worst:?} late", delays.len());
    // 0.95 squared is 902.
    assert!(delays.len() > 860);
    // Two ways of 30 to 40 ms and no queueing.
    assert!(*worst <= Duration::from_millis(100));
}

#[test]
fn a_fixed_pace_is_kept() {
    let mut world = World::new(Setup {
        pace: 125_000,
        ..Setup::default()
    });
    world.connect();
    let start = world.now;
    let before = world.sent.1;
    let data = pattern(1_000_000);
    assert!(world.echo(&data, 60 * SECOND, |_, _| {}) == data);
    let rate = (world.sent.1 - before) as f64 / (world.now - start).as_secs_f64();
    println!("sent {rate:.0} bytes per second of 125000");
    assert!((115_000.0..=126_500.0).contains(&rate));
}

#[test]
fn garbage_neither_panics_nor_counts_as_an_answer() {
    let mut world = World::new(Setup {
        conditions: Conditions {
            blocked: true,
            ..Conditions::default()
        },
        ..Setup::default()
    });
    for round in 0..5000 {
        let len = world.with_env(|_, env| env.range(0, 1500)) as usize;
        let mut data = BytesMut::from(&pattern(1500)[..len]);
        let noise: [u8; 32] = world.with_env(|_, env| env.bytes());
        for (byte, noise) in data.iter_mut().zip(noise) {
            *byte ^= noise;
        }
        // Half of it looks like a server's first packet.
        if round % 2 == 0 && len > 7 {
            data[..7].copy_from_slice(&[0xc3, 0, 0, 0, 1, 0, 8]);
        }
        world.with_env(|client, env| client.receive(env, data));
    }
    assert!(world.run_until(60 * SECOND, |world| world.failure().is_some()));
    assert_eq!(world.failure().unwrap().reason, Reason::UdpBlocked);
}

#[test]
fn a_handshake_whose_datagrams_overtake_each_other_takes_no_longer() {
    let mut world = World::new(Setup::default());
    world.reversed = true;
    world.connect();
    // One round trip of 60 ms, and nobody waited for a timer.
    assert!(
        world.elapsed() < Duration::from_millis(70),
        "{:?}",
        world.elapsed()
    );
}

#[test]
fn a_mask_that_waits_for_the_second_packet_gets_it_at_once() {
    let mut world = World::new(Setup {
        held: true,
        ..Setup::default()
    });
    let mut sent = 0;
    while world.with_env(|client, env| client.transmit(env)).is_some() {
        sent += 1;
    }
    // Both halves of the hello, before any timer.
    assert_eq!(sent, 2);
}

/// How long a handshake and a first request take over a network that loses much, with nudges
/// and without. A handshake that is given up counts as ten seconds, a request as sixty.
#[test]
fn openings_over_bad_networks() {
    use std::io::Write as _;
    const RUNS: u64 = 150;
    let ms = Duration::from_millis;
    for (loss, delay) in [(100, 25), (200, 25), (300, 25), (300, 75)] {
        let [before, now] = [0, crate::machine::NUDGES].map(|nudges| {
            let mut handshakes = Vec::new();
            let mut requests = Vec::new();
            for seed in 1..=RUNS {
                let mut world = World::new(Setup {
                    seed,
                    conditions: Conditions {
                        loss,
                        delay: ms(delay),
                        ..Conditions::default()
                    },
                    held: true,
                    ..Setup::default()
                });
                world.client.nudges = nudges;
                if world.run_until(10 * SECOND, World::is_connected) {
                    handshakes.push(world.elapsed());
                    requests.push(world.ask(60 * SECOND).unwrap_or(60 * SECOND));
                } else {
                    handshakes.push(10 * SECOND);
                }
            }
            let shares = [handshakes, requests].map(|mut times| {
                times.sort();
                [50, 90, 98, 100].map(|share| times[(times.len() - 1) * share / 100])
            });
            let line = format!(
                "tail: loss {} % rtt {} nudges {nudges}: 50/90/98/100 %: handshake {:?}, request {:?}\n",
                loss / 10,
                2 * delay,
                shares[0],
                shares[1],
            );
            // Past the capture of passing tests.
            let _ = std::io::stderr().write_all(line.as_bytes());
            shares
        });
        if loss >= 200 {
            // The slowest two of a hundred. A handshake also hangs on the server's own timer
            // when its hello is lost, which nobody can hurry: there the two are about equal.
            assert!(now[0][2] <= before[0][2] * 3 / 2);
            assert!(now[1][2] * 3 / 2 < before[1][2]);
        }
        assert!(now[1][3] < 60 * SECOND, "a connection died");
    }
}

#[test]
fn a_good_network_sees_no_copies_and_no_pings() {
    for held in [false, true] {
        let sent = [0, crate::machine::NUDGES].map(|nudges| {
            let mut world = World::new(Setup {
                held,
                ..Setup::default()
            });
            world.client.nudges = nudges;
            world.connect();
            assert!(world.ask(SECOND).is_some());
            world.run_for(SECOND);
            world.sent
        });
        assert_eq!(sent[0], sent[1]);
    }
}

/// Service messages that nobody answers, one in ten seconds, on a stream that had an answer.
#[test]
fn messages_without_an_answer_cost_few_pings() {
    const MESSAGES: u64 = 6;
    let [without, with] = [0, crate::machine::NUDGES].map(|nudges| {
        let mut world = World::new(Setup {
            keep_alive: false,
            ..Setup::default()
        });
        world.client.nudges = nudges;
        world.connect();
        let stream = world.client.open_bi().unwrap();
        assert!(world.ask_on(stream, SECOND).is_some());
        world.run_for(SECOND);
        world.mute();
        let before = world.sent.0;
        for _ in 0..MESSAGES {
            assert!(world.ask_on(stream, 10 * SECOND).is_none());
        }
        world.sent.0 - before
    });
    let line = format!("pings: {MESSAGES} messages took {without} datagrams, with nudges {with}\n");
    let _ = std::io::Write::write_all(&mut std::io::stderr(), line.as_bytes());
    assert!(with <= without + 4 * MESSAGES);
}

/// The server has said all and reads on. What is still written there asks for nothing, and later
/// requests that are answered at once cost no pings because of it.
#[test]
fn a_write_after_the_whole_answer_awaits_nothing() {
    let sent = [0, crate::machine::NUDGES].map(|nudges| {
        let mut env = Env {
            now: Instant::now(),
            unix_time: Duration::ZERO,
            random: &mut SeededRandom(1),
        };
        let mut client = Server::client(&mut env);
        client.nudges = nudges;
        let mut server = Server::answering(b"answer".to_vec(), 1_000);
        let mut sent = 0;
        let mut run = |client: &mut Quic, milliseconds: u32| {
            for _ in 0..milliseconds {
                client.advance(&mut env);
                while let Some(transmit) = client.transmit(&mut env) {
                    sent += 1;
                    server.receive(env.now, transmit.datagram);
                }
                for datagram in server.run(env.now) {
                    client.receive(&mut env, datagram);
                }
                env.now += Duration::from_millis(1);
            }
        };
        run(&mut client, 100);
        let first = client.open_bi().unwrap();
        let second = client.open_bi().unwrap();
        for stream in [first, second] {
            assert_eq!(client.write(stream, b"question"), Write::Accepted(8));
            // Read before the first ping is due.
            run(&mut client, 10);
            assert_eq!(client.read(stream, 100), Read::Data("answer".into()));
            assert_eq!(client.read(stream, 100), Read::End);
            assert_eq!(client.write(first, b"more"), Write::Accepted(4));
            run(&mut client, 5_000);
        }
        sent
    });
    assert_eq!(sent[0], sent[1]);
}

/// The usual case of a messenger: one stream for all requests.
#[test]
fn requests_on_a_warm_stream_over_a_bad_network() {
    let [before, now] = [0, crate::machine::NUDGES].map(|nudges| {
        let mut times = Vec::new();
        for seed in 1..=20 {
            let mut world = World::new(Setup {
                seed,
                ..Setup::default()
            });
            world.client.nudges = nudges;
            world.connect();
            let stream = world.client.open_bi().unwrap();
            world.ask_on(stream, SECOND).unwrap();
            world.conditions.loss = 200;
            for _ in 0..20 {
                times.push(world.ask_on(stream, 60 * SECOND).unwrap_or(60 * SECOND));
                world.run_for(5 * SECOND);
            }
        }
        times.sort();
        [50, 90, 98, 100].map(|share| times[(times.len() - 1) * share / 100])
    });
    let line = format!("warm: 50/90/98/100 %: before {before:?}, now {now:?}\n");
    let _ = std::io::Write::write_all(&mut std::io::stderr(), line.as_bytes());
    assert!(now[2] <= before[2]);
}

/// One left out would be a sign of life that nobody sees.
#[test]
fn every_kind_of_frame_counts() {
    let none = quinn_proto::FrameStats::default();
    let kinds = format!("{none:?}").matches(": ").count();
    assert_eq!(crate::machine::counts(&none).len(), kinds, "{none:?}");
}

/// Only a server heard lately may be relied on at once.
#[test]
fn a_sign_of_life_is_awaited_only_after_a_pause() {
    let must_wait = |world: &mut World| {
        world.with_env(|client, env| {
            client.check(env);
            client.is_silent()
        })
    };
    let mut world = World::new(Setup {
        keep_alive: false,
        ..Setup::default()
    });
    world.connect();
    assert!(world.ask(SECOND).is_some());
    assert!(!must_wait(&mut world));
    world.run_for(5 * SECOND);
    assert!(must_wait(&mut world));
    world.run_for(SECOND / 2);
    assert!(!world.client.is_silent());

    // The server is gone: the first question is not waited for, the next one is.
    world.conditions.blocked = true;
    assert!(!must_wait(&mut world));
    world.run_for(SECOND * 7 / 10);
    assert!(must_wait(&mut world));
    world.run_for(SECOND);
    assert!(world.client.is_in_doubt());

    // After a sleep the clock may not know how long ago the server was heard.
    let mut world = World::new(Setup::default());
    world.connect();
    assert!(world.ask(SECOND).is_some());
    world.with_env(|client, env| client.revive(env));
    assert!(must_wait(&mut world));
}

/// Requests one after another over one connection that is checked before each. How often a
/// server that lives is silent past the limit, and how often the connection is lost.
#[test]
fn losses_do_not_kill_a_connection() {
    const REQUESTS: usize = 1000;
    for loss in [0, 100, 200, 300] {
        let (mut requests, mut doubts, mut deaths, mut seed) = (0, 0, 0, 0);
        while requests < REQUESTS {
            seed += 1;
            let mut world = World::new(Setup {
                seed,
                conditions: Conditions {
                    loss,
                    delay: Duration::from_millis(25),
                    ..Conditions::default()
                },
                ..Setup::default()
            });
            let connected = |world: &World| {
                let mut events = world.events.iter();
                events.any(|event| matches!(event, Event::Connected))
            };
            if !world.run_until(10 * SECOND, connected) {
                continue;
            }
            while requests < REQUESTS && world.failure().is_none() {
                requests += 1;
                let stream = world.client.open_bi().unwrap();
                world.with_env(|client, env| client.check(env));
                assert_eq!(world.client.write(stream, b"request"), Write::Accepted(7));
                world.client.finish(stream);
                let doubted = Cell::new(false);
                let limit = world.now + 60 * SECOND;
                let mut answered = false;
                while !answered && world.failure().is_none() && world.now < limit {
                    // Every step ends where the next thing happens, the doubt included.
                    let _ = world.run_until(Duration::from_millis(10), |world| {
                        doubted.set(doubted.get() || world.client.is_in_doubt());
                        false
                    });
                    answered = matches!(world.client.read(stream, 64), Read::Data(_));
                }
                doubts += usize::from(doubted.get());
                world.run_for(2 * SECOND);
                let _ = world.client.read(stream, 64);
            }
            deaths += usize::from(world.failure().is_some());
        }
        let line = format!(
            "alive: loss {:2} %: of {requests} requests {doubts} in doubt, {deaths} connections lost\n",
            loss / 10
        );
        let _ = std::io::Write::write_all(&mut std::io::stderr(), line.as_bytes());
        assert!(loss > 200 || deaths == 0, "{deaths} at {loss}");
        assert!(loss > 0 || doubts == 0, "{doubts}");
    }
}

/// A server that is gone, and nobody says that the network changed.
#[test]
fn a_dead_server_is_in_doubt_within_a_second() {
    let gone = |act: fn(&mut World)| {
        let mut world = World::new(Setup::default());
        world.connect();
        world.run_for(5 * SECOND);
        world.conditions.blocked = true;
        let before = world.now;
        act(&mut world);
        let doubt = world.run_until(3 * SECOND, |world| {
            world.client.is_in_doubt() || world.failure().is_some()
        });
        assert!(doubt);
        let doubt = world.now - before;
        assert!(world.run_until(60 * SECOND, |world| world.failure().is_some()));
        (doubt, world.now - before)
    };
    let (doubt, end) = gone(|world| world.with_env(|client, env| client.check(env)));
    let line = format!("alive: a dead server is in doubt after {doubt:?}, over after {end:?}\n");
    let _ = std::io::Write::write_all(&mut std::io::stderr(), line.as_bytes());
    assert_eq!(doubt, SECOND);
    assert!(end <= 31 * SECOND, "{end:?}");
    // After a sleep or on another network the connection itself is over as soon as ever.
    let (_, end) = gone(|world| world.with_env(|client, env| client.revive(env)));
    assert_eq!(end, SECOND);
    let (_, end) = gone(|world| world.with_env(|client, env| client.network_changed(env)));
    assert_eq!(end, SECOND);
}

/// Twenty minutes of a messenger over a bad network: handshakes a minute when every silence
/// ends the connection, as it did, and with the choice between two.
#[test]
fn a_bad_network_does_not_make_a_crowd_of_handshakes() {
    const TIME: Duration = Duration::from_secs(20 * 60);
    const STEP: Duration = Duration::from_millis(10);
    const KEPT: Duration = Duration::from_secs(10);
    struct Clients {
        /// The current one first; with the time it stopped being current.
        worlds: Vec<(World, Duration)>,
        time: Duration,
        loss: u32,
        handshakes: Vec<Duration>,
    }
    impl Clients {
        fn step(&mut self) {
            self.time += STEP;
            for (world, _) in &mut self.worlds {
                world.run_for(STEP);
            }
            let time = self.time;
            self.worlds.retain(|(world, _)| world.failure().is_none());
            let mut index = 0;
            self.worlds.retain(|(_, since)| {
                index += 1;
                index == 1 || time < *since + KEPT
            });
        }

        fn dial(&mut self) {
            loop {
                self.handshakes.push(self.time);
                let mut world = World::new(Setup {
                    seed: 1_000 + self.handshakes.len() as u64,
                    conditions: Conditions {
                        loss: self.loss,
                        delay: Duration::from_millis(25),
                        ..Conditions::default()
                    },
                    ..Setup::default()
                });
                let end = self.time + 10 * SECOND;
                while self.time < end {
                    world.run_for(STEP);
                    self.step();
                    let mut events = world.events.iter();
                    if events.any(|event| matches!(event, Event::Connected)) {
                        if let Some(old) = self.worlds.first_mut() {
                            old.1 = self.time;
                        }
                        self.worlds.truncate(1);
                        self.worlds.insert(0, (world, self.time));
                        return;
                    }
                }
            }
        }

        fn ready(&mut self, spare: bool) {
            loop {
                let mut health = self.worlds.iter().map(|(world, _)| {
                    let now = world.now;
                    world.client.health(now)
                });
                let choice = match (health.next(), health.next()) {
                    (None, _) => Choice::Dial,
                    (Some(current), former) => choose(current, former.filter(|_| spare)),
                };
                match choice {
                    Choice::Current => return,
                    Choice::Former => {
                        self.worlds[0].1 = self.time;
                        self.worlds.swap(0, 1);
                        return;
                    }
                    Choice::Dial => {
                        if !spare {
                            self.worlds.clear();
                        }
                        return self.dial();
                    }
                    Choice::Wait(_) => self.step(),
                }
            }
        }
    }
    for loss in [0, 100, 200, 300] {
        let [before, now] = [false, true].map(|spare| {
            let mut clients = Clients {
                worlds: Vec::new(),
                time: Duration::ZERO,
                loss,
                handshakes: Vec::new(),
            };
            let mut requests = 0;
            while clients.time < TIME {
                requests += 1;
                let mut answered = false;
                while !answered {
                    clients.ready(spare);
                    let world = &mut clients.worlds[0].0;
                    let stream = world.client.open_bi().unwrap();
                    world.with_env(|client, env| client.check(env));
                    let _ = world.client.write(stream, b"request");
                    world.client.finish(stream);
                    let handshakes = clients.handshakes.len();
                    // The connection may end or fall silent instead.
                    while !answered && handshakes == clients.handshakes.len() {
                        clients.step();
                        let Some((world, _)) = clients.worlds.first_mut() else {
                            break;
                        };
                        if world.client.is_in_doubt() || world.failure().is_some() {
                            break;
                        }
                        answered = matches!(world.client.read(stream, 64), Read::Data(_));
                    }
                }
                for _ in 0..50 {
                    clients.step();
                }
            }
            let handshakes = clients.handshakes;
            let peak = handshakes.iter().enumerate().map(|(index, start)| {
                let minute = handshakes[index..].iter();
                minute
                    .take_while(|time| **time < *start + 60 * SECOND)
                    .count()
            });
            (requests, handshakes.len(), peak.max().unwrap_or(0))
        });
        let line = format!(
            "alive: loss {:2} %, 20 minutes: requests, handshakes, most in a minute: before {before:?}, now {now:?}\n",
            loss / 10
        );
        let _ = std::io::Write::write_all(&mut std::io::stderr(), line.as_bytes());
        assert!(
            now.1 <= before.1 && now.2 <= 14,
            "{loss}: {before:?} {now:?}"
        );
        assert!(loss > 0 || now.1 == 1);
    }
}

/// How an upload went.
struct Upload {
    time: Duration,
    /// Datagrams.
    sent: u64,
    overflowed: u64,
    /// The longest smoothed one.
    round_trip: Duration,
}

fn upload(
    congestion: Arc<dyn ControllerFactory + Send + Sync>,
    conditions: Conditions,
    len: usize,
) -> Upload {
    let mut world = World::new(Setup {
        conditions,
        congestion: Some(congestion),
        ..Setup::default()
    });
    world.mute();
    world.connect();
    let (start, before) = (world.now, world.sent.0);
    let mut round_trip = Duration::ZERO;
    world.echo(&pattern(len), 300 * SECOND, |world, _| {
        round_trip = round_trip.max(world.client.rtt());
    });
    Upload {
        time: world.now - start,
        sent: world.sent.0 - before,
        overflowed: world.overflowed,
        round_trip,
    }
}

/// 10 Mbit/s and 50 ms there and back.
fn narrow(queue: u64, loss: u32, jitter: u64) -> Conditions {
    Conditions {
        loss,
        delay: Duration::from_millis(25),
        jitter: Duration::from_millis(jitter),
        narrow: Some((1_250_000, Duration::from_millis(queue))),
        ordered: true,
        ..Conditions::default()
    }
}

/// Seen in the logs of passed tests, too.
fn tell(line: &str) {
    let _ = std::io::Write::write_all(&mut std::io::stderr(), format!("bbr: {line}\n").as_bytes());
}

#[test]
fn bbr_fills_a_narrow_path_and_not_its_queue() {
    const LEN: usize = 10_000_000;
    // The path; then the bounds: the share of it that is used, the share of the datagrams that
    // overflow the queue, the longest round trip in milliseconds.
    let reordering = Conditions {
        ordered: false,
        ..narrow(200, 0, 5)
    };
    let cases = [
        (narrow(200, 0, 0), 0.9, 0.0, 150),
        (narrow(20, 0, 0), 0.9, 0.03, 75),
        (narrow(200, 10, 0), 0.9, 0.0, 150),
        (narrow(20, 20, 10), 0.8, 0.08, 1000),
        (narrow(200, 100, 0), 0.7, 0.02, 1000),
        (narrow(200, 200, 0), 0.4, 0.02, 1000),
        (narrow(200, 0, 20), 0.85, 0.02, 1000),
        (reordering, 0.3, 0.05, 1000),
    ];
    let mut failed = Vec::new();
    for (conditions, least_used, most_overflowed, longest) in cases {
        tell(&format!("{conditions:?}"));
        let controllers: [(&str, Arc<dyn ControllerFactory + Send + Sync>); 3] = [
            ("quinn", Arc::new(congestion::BbrConfig::default())),
            ("cubic", Arc::new(CubicConfig::default())),
            ("ours", Arc::new(BbrConfig { seed: 1 })),
        ];
        for (name, controller) in controllers {
            let upload = upload(controller, conditions, LEN);
            let used = LEN as f64 / upload.time.as_secs_f64() / 1_250_000.0;
            let overflowed = upload.overflowed as f64 / upload.sent as f64;
            let (sent, round_trip) = (upload.sent, upload.round_trip.as_millis());
            tell(&format!(
                "  {name}: {used:.2} used, {sent} sent, {overflowed:.3} overflowed, {round_trip} ms"
            ));
            let is_good =
                used >= least_used && overflowed <= most_overflowed && round_trip <= longest;
            if name == "ours" && !is_good {
                failed.push(conditions);
            }
        }
    }
    assert!(failed.is_empty(), "{failed:#?}");
}

#[test]
fn bbr_follows_a_path_that_changes() {
    let mut world = World::new(Setup {
        conditions: narrow(100, 0, 0),
        congestion: Some(Arc::new(BbrConfig { seed: 1 })),
        ..Setup::default()
    });
    world.mute();
    world.connect();
    let start = world.now;
    let mut marks = Vec::new();
    // Ten seconds of 10 Mbit/s, ten of 2, then 10 again: 25.6 s at best.
    world.echo(&pattern(22_000_000), 60 * SECOND, |world, _| {
        let second = (world.now - start).as_secs();
        let rate = if (10..20).contains(&second) {
            250_000
        } else {
            1_250_000
        };
        world.conditions.narrow = Some((rate, Duration::from_millis(100)));
        if marks.len() as u64 <= second {
            marks.push((world.sent.0, world.overflowed));
        }
    });
    let time = world.now - start;
    tell(&format!(
        "a changing path: {time:?}, sent and overflowed by the second {marks:?}"
    ));
    assert!(time < 29 * SECOND);
    let (sent, overflowed) = (world.sent.0 as f64, world.overflowed as f64);
    assert!(overflowed / sent < 0.05, "{overflowed} of {sent}");
}

#[test]
fn bbr_does_not_stop_a_call_to_measure() {
    let mut world = World::new(Setup {
        congestion: Some(Arc::new(BbrConfig { seed: 1 })),
        ..Setup::default()
    });
    world.connect();
    let start = world.now;
    let mut longest = Duration::ZERO;
    // 50 packets a second for 30 seconds, like a voice.
    for _ in 0..1500 {
        let (now, sent) = (world.now, world.sent.0);
        world.client.send_datagram(pattern(200).into()).unwrap();
        assert!(world.run_until(SECOND, |world| world.sent.0 > sent));
        longest = longest.max(world.now - now);
        let next = now + Duration::from_millis(20);
        world.run_for(next.saturating_duration_since(world.now));
    }
    tell(&format!(
        "the longest wait of a call {longest:?}, {:?}",
        world.now - start
    ));
    assert!(longest < Duration::from_millis(5));
}

type Congestion = Arc<dyn ControllerFactory + Send + Sync>;

/// Eight uploads leave just before all datagrams disappear for `pause`. How long after the last
/// word of the server it is heard again, and when all the echoes are here.
fn heard_after_a_pause(
    seed: u64,
    pause: Duration,
    congestion: Congestion,
    (patience, reminds, delay): (Duration, bool, u64),
) -> Result<(Duration, Duration), String> {
    let mut world = World::new(Setup {
        seed,
        conditions: Conditions {
            delay: Duration::from_millis(delay),
            jitter: Duration::from_millis(5),
            narrow: Some((400_000, SECOND)),
            ..Conditions::default()
        },
        congestion: Some(congestion),
        patience,
        ..Setup::default()
    });
    world.connect();
    if !reminds {
        world.client.never_remind();
    }
    assert_eq!(world.echo(b"warm", SECOND, |_, _| {}), b"warm");
    world.run_for(5 * SECOND);
    let data = pattern(40_000);
    let streams: Vec<_> = (0..8)
        .map(|_| {
            let stream = world.client.open_bi().unwrap();
            assert_eq!(world.client.write(stream, &data), Write::Accepted(40_000));
            world.client.finish(stream);
            world.run_for(Duration::from_millis(10));
            stream
        })
        .collect();
    world.with_env(|client, env| client.check(env));
    world.conditions.blocked = true;
    let mut story = vec![format!("the break: {}", world.state())];
    // What is on its way still arrives.
    world.run_for(SECOND);
    let last = world.client.heard_at().unwrap();
    world.run_for(pause.saturating_sub(SECOND));
    world.conditions.blocked = false;
    story.push(format!(
        "{:?}, the end: {}",
        world.now - last,
        world.state()
    ));
    let is_heard = |world: &World| world.client.heard_at() > Some(last);
    if !world.run_until(60 * SECOND, is_heard) {
        story.push(format!("never heard, {}", world.state()));
        story.push(format!("{:?}", world.failure()));
        return Err(story.join("\n"));
    }
    let heard = world.now - last;
    let mut left = 8 * data.len();
    let limit = world.now + 60 * SECOND;
    let mut told = last;
    loop {
        for stream in &streams {
            while let Read::Data(bytes) = world.client.read(*stream, 64 * 1024) {
                left -= bytes.len();
            }
        }
        if left == 0 {
            return Ok((heard, world.now - last));
        }
        if world.now >= told + SECOND / 2 && story.len() < 40 {
            told = world.now;
            let state = world.state();
            story.push(format!("{:?}: {left} left, {state}", world.now - last));
        }
        if !world.step(limit) {
            let state = world.state();
            story.push(format!("heard after {heard:?}, {left} left, {state}"));
            story.push(format!("{:?}", world.failure()));
            return Err(story.join("\n"));
        }
    }
}

/// How a client decides how fast to send.
enum Sender {
    By(Congestion),
    /// Hysteria's fixed rate, bytes a second, over our BBR.
    At(u64),
}

impl Sender {
    fn build(&self) -> (Congestion, Option<Arc<AtomicU64>>) {
        match self {
            Self::By(congestion) => (congestion.clone(), None),
            Self::At(bytes) => {
                let rate = Rate::default();
                rate.agree(Some(*bytes));
                let pace = rate.pace();
                let fixed = BrutalConfig {
                    rate,
                    ordinary: Arc::new(BbrConfig { seed: 1 }),
                    tuning: Tuning::default(),
                };
                (Arc::new(Recovering(Arc::new(fixed))), Some(pace))
            }
        }
    }
}

/// All there are. The line of the tests with a pause takes 1 MB/s: less and more than that.
fn senders() -> Vec<(&'static str, Sender)> {
    let mut all: Vec<_> = controllers(true)
        .into_iter()
        .map(|(name, congestion)| (name, Sender::By(congestion)))
        .collect();
    all.push(("fixed 0.8 MB/s", Sender::At(800_000)));
    all.push(("fixed 2 MB/s", Sender::At(2_000_000)));
    all
}

/// When something left into a pause, since its start.
#[derive(Default)]
struct Moments(Vec<Duration>);

impl std::fmt::Debug for Moments {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(out, "{} moments", self.0.len())
    }
}

/// What became of an upload that was under way when the network went away.
#[derive(Debug)]
struct Cut {
    is_whole: bool,
    /// The connection ended with an error. Neither this nor whole: not over within a minute.
    is_broken: bool,
    /// Packets sent into the pause, and how many reminders there were in all.
    tried: u64,
    reminders: u64,
    /// In the pause: how many reminders were due and how many of them left at once, the longest time
    /// without a packet of ours, the most packets at one moment after its first two seconds, and at how many
    /// moments the window stayed open for a reminder.
    due: u64,
    left: u64,
    gap: Duration,
    burst: u64,
    open: u64,
    moments: Moments,
    /// See [`Quic::probes`].
    probes: [usize; 3],
    /// Since the start of the pause: when the last packet from before it reached the server, our last one in
    /// it, the first one that reached the server after it and whether it came from a new address, and when
    /// the server gave the connection up.
    heard_until: Option<Duration>,
    last_try: Option<Duration>,
    reached: Option<(Duration, bool)>,
    forgotten: Option<Duration>,
}

/// An upload without an end over a line of 1 MB/s; the network is away for `pause`, and a second after its
/// return the application says its last. The client insists or not, and the server may be mute: it reads and
/// sends nothing back.
fn upload_through_a_pause(
    seed: u64,
    pause: Duration,
    patience: Duration,
    sender: &Sender,
    (insists, is_mute): (bool, bool),
) -> Cut {
    let (congestion, paced_by) = sender.build();
    let mut world = World::new(Setup {
        seed,
        conditions: Conditions {
            delay: Duration::from_millis(40),
            jitter: Duration::from_millis(1),
            narrow: Some((1_000_000, SECOND / 2)),
            ..Conditions::default()
        },
        congestion: Some(congestion),
        patience,
        insists,
        paced_by,
        ..Setup::default()
    });
    if is_mute {
        world.mute();
    }
    world.connect();
    let stream = world.client.open_bi().unwrap();
    let data = pattern(16 * 1024);
    let (mut sent, mut back) = (0, 0);
    // By chance, or every pause would find the line's queue and the server's last word alike.
    let shift = Duration::from_millis(seed * 7919 % 2003);
    let away = world.now + 3 * SECOND + shift;
    let (returns, ends) = (away + pause, away + pause + SECOND);
    let limit = ends + 60 * SECOND;
    let mut is_over = false;
    // The client has one socket until the pause.
    let known = *world.peers().last().unwrap();
    let mut cut = Cut {
        is_whole: false,
        is_broken: false,
        tried: 0,
        reminders: 0,
        due: 0,
        left: 0,
        gap: Duration::ZERO,
        burst: 0,
        open: 0,
        moments: Moments::default(),
        probes: [0; 3],
        heard_until: None,
        last_try: None,
        reached: None,
        forgotten: None,
    };
    for (until, is_blocked) in [
        (away, false),
        (returns, true),
        (ends, false),
        (limit, false),
    ] {
        // Even a moment without the network would lose what leaves in it.
        if is_blocked && pause.is_zero() {
            continue;
        }
        world.conditions.blocked = is_blocked;
        if until == ends {
            // What was on its way when the pause began still arrived.
            cut.heard_until = world
                .reached_last
                .map(|at| at.saturating_duration_since(away));
            world.reached = None;
        }
        if until == limit {
            world.client.finish(stream);
            is_over = true;
        }
        loop {
            while !is_over && let Write::Accepted(count) = world.client.write(stream, &data) {
                sent += count;
                if count == 0 {
                    break;
                }
            }
            loop {
                match world.client.read(stream, 64 * 1024) {
                    Read::Data(bytes) => back += bytes.len(),
                    Read::End => {
                        cut.is_whole = is_over && back == if is_mute { 0 } else { sent };
                        return cut;
                    }
                    Read::Blocked | Read::Reset => break,
                }
            }
            // A step sends first and moves the time on then.
            let (before, at) = (world.sent.0, world.now);
            let is_more = world.step(until);
            if is_blocked {
                let count = world.sent.0 - before;
                let due = world.client.reminders() - cut.reminders;
                let last = away + cut.last_try.unwrap_or_default();
                cut.due += due;
                cut.open += u64::from(world.client.is_reminding());
                if count > 0 {
                    cut.tried += count;
                    cut.left += due;
                    cut.last_try = Some(at - away);
                    if cut.moments.0.last() != cut.last_try.as_ref() {
                        cut.moments.0.push(at - away);
                    }
                    if at > away + 2 * SECOND {
                        cut.burst = cut.burst.max(count);
                    }
                }
                let quiet_until = if count > 0 { at } else { world.now };
                cut.gap = cut.gap.max(quiet_until - last);
                cut.probes = world.client.probes();
            }
            cut.reminders = world.client.reminders();
            if world.now > returns {
                cut.reached = world.reached.map(|(at, from)| (at - away, from != known));
            }
            if world.is_forgotten() {
                cut.forgotten.get_or_insert(world.now - away);
            }
            if world.failure().is_some() {
                cut.is_broken = true;
                return cut;
            }
            if !is_more {
                break;
            }
        }
    }
    cut
}

/// How many uploads a pause cuts, by its length and the idle timeout of the server. With a mute server, too: a
/// full window of its own holds quinn's acknowledgements back, and there is none then.
#[test]
#[ignore = "a measurement"]
fn uploads_cut_by_a_pause() {
    for (name, sender) in senders() {
        for (patience, pauses) in [
            (10, &[0, 8, 2, 4, 5, 6, 7, 9, 15][..]),
            (30, &[0, 8, 15, 20, 24, 27][..]),
        ] {
            for pause in pauses {
                for insists in [false, true] {
                    for (is_mute, seeds) in [(false, 0..40), (false, 40..80), (true, 0..40)] {
                        let first = seeds.start;
                        let cuts: Vec<_> = seeds
                            .map(|seed| {
                                let (pause, patience) = (*pause * SECOND, patience * SECOND);
                                let how = (insists, is_mute);
                                upload_through_a_pause(seed, pause, patience, &sender, how)
                            })
                            .collect();
                        let count =
                            |is: fn(&Cut) -> bool| cuts.iter().filter(|cut| is(cut)).count();
                        tell(&format!(
                            "{name}, the server waits {patience} s, {pause} s away, insists {insists}, mute {is_mute}, from seed {first}: of 40 the server gave up {}, we {}, not over {}, whole although forgotten {}, at most {:?} packets into the pause and {:?} reminders",
                            count(|cut| cut.is_broken && cut.forgotten.is_some()),
                            count(|cut| cut.is_broken && cut.forgotten.is_none()),
                            count(|cut| !cut.is_broken && !cut.is_whole),
                            count(|cut| cut.is_whole && cut.forgotten.is_some()),
                            cuts.iter().map(|cut| cut.tried).max(),
                            cuts.iter().map(|cut| cut.reminders).max(),
                        ));
                        for (seed, cut) in (first..)
                            .zip(&cuts)
                            .filter(|(_, cut)| !cut.is_whole)
                            .take(if insists { 3 } else { 0 })
                        {
                            tell(&format!("  cut, seed {seed}: {cut:.2?}"));
                        }
                    }
                }
            }
        }
    }
}

/// The network may be away for almost as long as the server waits, if the client insists.
///
/// The limit: a server whose window is full of what it sends holds even its acknowledgement back until its
/// own next probe, if it is made with quinn. With Cubic or NewReno and 30 s that may come after our own idle
/// timeout. So those are tried with a mute server here.
#[test]
fn who_insists_gets_over_a_pause_the_server_waits_for() {
    for (name, sender) in senders() {
        for (patience, pause, most) in [
            (10, 5, 4),
            (10, 7, 5),
            (10, 8, 5),
            (30, 20, 20),
            (30, 24, 20),
        ] {
            for is_mute in [false, true] {
                if patience == 30 && !is_mute && ["cubic", "new reno"].contains(&name) {
                    continue;
                }
                for seed in 8..16 {
                    let (pause, patience) = (pause * SECOND, patience * SECOND);
                    let [before, cut] = [false, true].map(|insists| {
                        upload_through_a_pause(seed, pause, patience, &sender, (insists, is_mute))
                    });
                    let what = format!(
                        "{name}, {pause:?} of {patience:?}, mute {is_mute}, seed {seed}: {cut:.2?}, without: {before:.2?}"
                    );
                    assert!(cut.is_whole && cut.due <= most, "{what}");
                    // Twice what the line takes makes its round trips so long that none may be due yet.
                    let is_due = pause >= 7 * SECOND && name != "fixed 2 MB/s";
                    assert!(cut.due > 0 || !is_due, "{what}");
                    // Every reminder leaves, one packet each, and the window closes behind it.
                    assert!(cut.left == cut.due && cut.open == 0, "{what}");
                    assert!(cut.burst <= before.burst.max(2), "{what}");
                    // quinn puts its own probe off after every packet: ours must make up for that.
                    assert!(
                        cut.gap <= before.gap.max(Duration::from_millis(2100)),
                        "{what}"
                    );
                }
            }
        }
    }
}

/// Whoever insists sends more, but nothing later: at every moment at which a packet leaves without, one leaves.
/// Otherwise a network that returns just then would be noticed later than without reminders.
fn insisting_puts_nothing_off(seeds: std::ops::Range<u64>) {
    const LATE: Duration = Duration::from_millis(10);
    let mut wrong = Vec::new();
    for (name, sender) in senders() {
        // A ping at the same moment would do for the moments, but it does not repeat what was lost.
        let mut probes = [0; 3];
        for is_mute in [false, true] {
            for (patience, pause) in [(10, 8), (30, 14), (30, 24)] {
                let (mut count, mut missed, mut worst) = ([0, 0], Vec::new(), Duration::ZERO);
                for seed in seeds.clone() {
                    let (pause, patience) = (pause * SECOND, patience * SECOND);
                    let [before, now] = [false, true].map(|insists| {
                        let how = (insists, is_mute);
                        upload_through_a_pause(seed, pause, patience, &sender, how)
                    });
                    for (all, count) in probes.iter_mut().zip(now.probes) {
                        *all += count;
                    }
                    let [before, now] = [before, now].map(|cut| cut.moments.0);
                    for at in &before {
                        let away = now.iter().map(|other| other.abs_diff(*at)).min();
                        let away = away.unwrap_or(Duration::MAX);
                        worst = worst.max(away);
                        if away > LATE {
                            missed.push((seed, *at, away));
                        }
                    }
                    count[0] += before.len();
                    count[1] += now.len();
                }
                let more = (count[1] as f64 - count[0] as f64) / (seeds.end - seeds.start) as f64;
                let what = format!(
                    "{name}, {pause} s of {patience} s, mute {is_mute}: {} of {} moments missed, {worst:.3?} at worst, {more:.2} more in a pause",
                    missed.len(),
                    count[0]
                );
                tell(&format!("MOMENTS {what}"));
                if !missed.is_empty() || pause == 8 && more > 2.5 {
                    missed.truncate(5);
                    wrong.push(format!("{what}: {missed:.3?}"));
                }
            }
        }
        let what = format!(
            "{name}: put off and left as a probe, as a ping because another timer came first, as a ping for no reason: {probes:?}"
        );
        tell(&format!("MOMENTS {what}"));
        if probes[0] == 0 || probes[2] > 0 {
            wrong.push(what);
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// Until the server confirms the handshake quinn counts from the packets of that, too. None of ours puts those
/// probes off, so nothing is to be hurried. But they hide the probes of the rest, because quinn shows its nearest
/// timer only. So the sender that sends more than the line takes may miss one moment, by less than half a second,
/// and the others miss none.
#[test]
fn a_pause_right_after_the_handshake_loses_one_moment_at_most() {
    const LATE: Duration = Duration::from_millis(10);
    for (name, sender) in senders() {
        let [(before, _), (now, probes)] = [false, true].map(|insists| {
            let (congestion, paced_by) = sender.build();
            let mut world = World::new(Setup {
                congestion: Some(congestion),
                paced_by,
                insists,
                ..Setup::default()
            });
            world.connect();
            let stream = world.client.open_bi().unwrap();
            let taken = world.client.write(stream, &pattern(300_000));
            assert!(matches!(taken, Write::Accepted(1..)), "{name}: {taken:?}");
            world.conditions.blocked = true;
            let away = world.elapsed();
            world.run_for(25 * SECOND);
            assert!(world.failure().is_none(), "{name}: {:?}", world.failure());
            let into = |sent: &(Duration, usize)| sent.0.checked_sub(away);
            let mut moments: Vec<_> = world.trace.iter().filter_map(into).collect();
            moments.dedup();
            (moments, world.client.probes())
        });
        let away = |at: &Duration| now.iter().map(|other| other.abs_diff(*at)).min();
        let missed: Vec<_> = before
            .iter()
            .map(|at| (*at, away(at).unwrap_or(Duration::MAX)))
            .filter(|missed| missed.1 > LATE)
            .collect();
        let gap = now.windows(2).map(|pair| pair[1] - pair[0]).max();
        let what = format!("{name}: missed {missed:.3?}, the longest gap {gap:.3?}, {probes:?}");
        tell(&format!("EARLY {what}"));
        let most = usize::from(matches!(sender, Sender::At(2_000_000)));
        assert!(
            missed.len() <= most && missed.iter().all(|missed| missed.1 < SECOND / 2),
            "{what}"
        );
        assert!(gap <= Some(2 * SECOND + LATE), "{what}");
        assert_eq!(probes[0], 0, "{what}");
    }
}

/// To have a probe leave that our reminders have put off, quinn is told the time of its timer before it has come.
/// After that it hears earlier times again.
#[test]
fn a_probe_that_leaves_before_its_timer_harms_nothing() {
    for (name, sender) in senders() {
        for returns in [true, false] {
            let [before, now] = [false, true].map(|insists| {
                let (congestion, paced_by) = sender.build();
                let mut world = World::new(Setup {
                    congestion: Some(congestion),
                    paced_by,
                    insists,
                    ..Setup::default()
                });
                world.connect();
                // Until the server confirms the handshake nothing is put off.
                world.run_for(SECOND);
                let stream = world.client.open_bi().unwrap();
                let data = pattern(300_000);
                let Write::Accepted(count) = world.client.write(stream, &data) else {
                    panic!("{name}: nothing taken");
                };
                world.conditions.blocked = true;
                let away = world.now;
                let limit = away + 20 * SECOND;
                while insists && world.client.hurried().is_empty() && world.now < limit {
                    // The client is called once more at the end of each.
                    world.run_for(Duration::from_millis(1));
                }
                if insists {
                    let (at, timer) = world.client.hurried()[0];
                    assert!(at < timer, "{name}: the timer had come");
                    // It has left at the real time, and the client has been called again before the timer.
                    let left = world.trace.iter().filter(|sent| sent.0 == at - world.start);
                    assert!(left.count() > 0, "{name}: nothing left");
                    assert!(world.now < timer, "{name}: no earlier time was told");
                }
                world.run_for(limit - world.now);
                assert!(world.failure().is_none(), "{name}: {:?}", world.failure());
                if !returns {
                    // The connection is given up neither earlier nor later.
                    while world.failure().is_none() && world.step(limit + 60 * SECOND) {}
                    assert!(world.failure().is_some(), "{name}: it never ends");
                    return world.now - away;
                }
                world.conditions.blocked = false;
                let (mut back, mut is_over) = (0, false);
                while back < count && !is_over {
                    while let Read::Data(bytes) = world.client.read(stream, 64 * 1024) {
                        back += bytes.len();
                    }
                    is_over = !world.step(limit + 30 * SECOND);
                }
                let what = format!(
                    "{name}, reminders: {insists}: {back} of {count} back in {:.3?}, {:?}",
                    world.now - limit,
                    world.failure()
                );
                tell(&format!("RETURN {what}"));
                if insists {
                    assert!(back >= count && world.failure().is_none(), "{what}");
                } else {
                    // The next probe comes too late: the server has given the connection up already.
                    assert!(back == 0 && world.is_forgotten(), "{what}");
                }
                Duration::ZERO
            });
            assert!(
                before.abs_diff(now) <= Duration::from_millis(10),
                "{name}: given up after {now:?}, without reminders after {before:?}"
            );
        }
    }
}

/// On a way so slow that already the first probe comes after the keep-alive, nobody can tell when it would have
/// left: quinn shows its nearest timer only. One moment may be missed then, by less than 2 s, and no other in the
/// 30 s that the connection lives: the second probe comes later than that.
#[test]
fn a_first_probe_after_the_keep_alive_is_missed_once_at_most() {
    const KEEP_ALIVE: Duration = Duration::from_secs(10);
    const LATE: Duration = Duration::from_millis(10);
    let (mut wrong, mut count_slow) = (Vec::new(), 0);
    for (name, sender) in senders() {
        for round_trip in [4000, 4400, 4800] {
            for settled in [1, 5, 9] {
                let [before, now] = [false, true].map(|insists| {
                    let (congestion, paced_by) = sender.build();
                    let mut world = World::new(Setup {
                        conditions: Conditions {
                            delay: Duration::from_millis(round_trip / 2),
                            ..Conditions::default()
                        },
                        congestion: Some(congestion),
                        paced_by,
                        insists,
                        ..Setup::default()
                    });
                    world.connect();
                    let stream = world.client.open_bi().unwrap();
                    let taken = world.client.write(stream, &pattern(4_000_000));
                    assert!(matches!(taken, Write::Accepted(1..)), "{name}: {taken:?}");
                    world.run_for(settled * SECOND);
                    world.conditions.blocked = true;
                    let away = world.elapsed();
                    world.run_for(29 * SECOND);
                    assert!(world.failure().is_none(), "{name}: {:?}", world.failure());
                    let into = |sent: &(Duration, usize)| sent.0.checked_sub(away);
                    let mut moments: Vec<_> = world.trace.iter().filter_map(into).collect();
                    moments.dedup();
                    moments
                });
                // With room in the window the keep-alive leaves, and there is nothing to mistake.
                let is_slow = before
                    .windows(2)
                    .any(|pair| pair[1] - pair[0] > KEEP_ALIVE + LATE);
                count_slow += u32::from(is_slow);
                let away = |at: &Duration| now.iter().map(|other| other.abs_diff(*at)).min();
                let missed: Vec<_> = before
                    .iter()
                    .map(|at| (*at, away(at).unwrap_or(Duration::MAX)))
                    .filter(|missed| missed.1 > LATE)
                    .collect();
                let what = format!(
                    "{name}, {round_trip} ms, {settled} s: slow {is_slow}, without {before:.2?}, with {now:.2?}, missed {missed:.2?}"
                );
                tell(&format!("SLOW {what}"));
                if missed.len() > usize::from(is_slow)
                    || missed.iter().any(|missed| missed.1 >= 2 * SECOND)
                {
                    wrong.push(what);
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
    assert!(count_slow >= 5, "only {count_slow} were slow enough");
}

/// How long quinn waits for its next probe is remembered for one silence only. The next one would begin with the
/// long time at the end of the last, and its first probe would not count as one.
#[test]
fn an_answer_ends_what_is_remembered_of_the_probes() {
    for (name, sender) in senders() {
        let (congestion, paced_by) = sender.build();
        let mut world = World::new(Setup {
            congestion: Some(congestion),
            paced_by,
            insists: true,
            ..Setup::default()
        });
        world.connect();
        // Until the server confirms the handshake nothing is put off.
        world.run_for(SECOND);
        let stream = world.client.open_bi().unwrap();
        let data = pattern(300_000);
        for pause in 1..=2 {
            let Write::Accepted(count) = world.client.write(stream, &data) else {
                panic!("{name}: nothing taken");
            };
            assert!(
                world.client.probe_after().is_none(),
                "{name}, pause {pause}: {:?} is remembered",
                world.client.probe_after()
            );
            world.conditions.blocked = true;
            let limit = world.now + 20 * SECOND;
            let hurried = world.client.hurried().len();
            for step in [Step::Again, Step::Probe] {
                while world.client.last_step() != Some(step) && world.now < limit {
                    world.run_for(Duration::from_millis(1));
                }
            }
            // The first that was put off left as a probe of quinn, not as a mere reminder.
            assert!(
                world.client.hurried().len() == hurried + 1,
                "{name}, pause {pause}"
            );
            assert!(
                world.client.probe_after().is_some(),
                "{name}, pause {pause}"
            );
            world.conditions.blocked = false;
            let limit = world.now + 30 * SECOND;
            let mut back = 0;
            while back < count {
                while let Read::Data(bytes) = world.client.read(stream, 64 * 1024) {
                    back += bytes.len();
                }
                assert!(
                    world.step(limit) || back >= count,
                    "{name}, pause {pause}: {back} of {count}"
                );
            }
        }
    }
}

#[test]
fn insisting_puts_nothing_off_in_a_few_pauses() {
    insisting_puts_nothing_off(0..6);
}

#[test]
#[ignore = "takes minutes"]
fn insisting_puts_nothing_off_in_many_pauses() {
    insisting_puts_nothing_off(0..80);
}

/// The server goes on sending while what we send gets lost: all of it, or all but acknowledgements. It is not
/// silent then, although it acknowledges nothing.
#[test]
fn nobody_reminds_a_server_that_talks() {
    let is_lossless = |world: &World| world.loses_from.is_none();
    let (mut wrong, mut count_due) = (Vec::new(), 0);
    for (name, sender) in senders() {
        for round_trip in [300, 600, 1000] {
            for loses_from in [0, 100] {
                let (congestion, paced_by) = sender.build();
                let mut world = World::new(Setup {
                    conditions: Conditions {
                        delay: Duration::from_millis(round_trip / 2),
                        narrow: Some((250_000, SECOND)),
                        ordered: true,
                        ..Conditions::default()
                    },
                    congestion: Some(congestion),
                    paced_by,
                    insists: true,
                    ..Setup::default()
                });
                world.answer(pattern(12_000_000));
                world.connect();
                let download = world.client.open_bi().unwrap();
                let asked = world.client.write(download, b"all of it");
                assert_eq!(asked, Write::Accepted(9));
                let lost_at = world.now + 5 * SECOND;
                let ends = lost_at + 30 * SECOND;
                let (mut reminded, mut back, mut quiet) = (Vec::new(), 0, Duration::MAX);
                // The longest silence, and the round trip that was known when it began. Whether one was long enough.
                let (mut longest, mut is_due) = ((Duration::ZERO, Duration::ZERO), false);
                let mut known = (lost_at, Duration::ZERO);
                loop {
                    let until = if is_lossless(&world) { lost_at } else { ends };
                    let before = world.client.reminders();
                    let (at, heard_at) = (world.now, world.client.heard_at());
                    let is_more = world.step(until);
                    if world.client.reminders() > before {
                        let is_common = world.client.last_step() == Some(Step::Once);
                        reminded.push((at.saturating_duration_since(lost_at), is_common));
                        quiet = quiet.min(at - heard_at.unwrap());
                    }
                    if !is_lossless(&world) && world.failure().is_none() {
                        let silence = world.now - known.0;
                        longest = longest.max((silence, known.1));
                        // One is due after two round trips and 2 s.
                        is_due |= silence > (known.1 * 2).max(2 * SECOND) + SECOND;
                    }
                    if is_lossless(&world) || world.client.heard_at() != heard_at {
                        known = (world.now, world.client.usual_round_trip());
                    }
                    while let Read::Data(bytes) = world.client.read(download, 64 * 1024) {
                        back += if is_lossless(&world) { 0 } else { bytes.len() };
                    }
                    if !is_more && is_lossless(&world) {
                        world.loses_from = Some(loses_from);
                        let upload = world.client.open_bi().unwrap();
                        let sent = world.client.write(upload, &pattern(1000));
                        assert_eq!(sent, Write::Accepted(1000));
                    } else if !is_more {
                        break;
                    }
                }
                let what = format!(
                    "{name}, {round_trip} ms, lost from {loses_from} bytes on, {back} bytes came: {reminded:.2?}, silent for {quiet:.2?} at least, the longest silence and the round trip before it {longest:.2?}, one is due: {is_due}"
                );
                tell(&format!("TALKS {what}"));
                // Acknowledgements that get through leave nothing to wait for.
                let is_due = is_due && loses_from == 0;
                count_due += u32::from(is_due);
                // Only the one that everybody sends may come shortly after another.
                let is_apart = |pair: &[(Duration, bool)]| {
                    let least = if pair[1].1 { 300 } else { 1300 };
                    pair[1].0 - pair[0].0 >= Duration::from_millis(least)
                };
                let is_right = back > 0
                    && (!reminded.is_empty() || !is_due)
                    && quiet >= 2 * SECOND
                    && reminded.len() <= 20
                    && reminded.windows(2).all(is_apart);
                if !is_right {
                    wrong.push(what);
                }
            }
        }
    }
    tell(&format!("TALKS due in {count_due} of 15"));
    assert!(wrong.is_empty(), "{wrong:#?}");
    // Or the network here never leaves the server silent for long enough to show one.
    assert!(count_due >= 12, "one was due in {count_due} of 15");
}

/// A reminder with nothing to carry, because the server takes no more on the stream, and one that is due when the
/// client moves to another network. If the first packet is lost there, the connection ends after a second, with
/// reminders and without.
#[test]
fn a_reminder_leaves_the_window_as_it_was() {
    enum Case {
        /// The server takes so little.
        Takes(u32),
        /// Whether the other network works.
        Moves(bool),
    }
    for (name, sender) in senders() {
        for case in [Case::Takes(20_000), Case::Moves(false), Case::Moves(true)] {
            let (what, takes, works) = match case {
                Case::Takes(count) => ("the server takes little", Some(count), None),
                Case::Moves(false) => ("moved, nothing gets through", None, Some(false)),
                Case::Moves(true) => ("moved", None, Some(true)),
            };
            let (congestion, paced_by) = sender.build();
            let mut world = World::new(Setup {
                congestion: Some(congestion),
                paced_by,
                insists: true,
                takes_each: takes,
                ..Setup::default()
            });
            world.connect();
            let stream = world.client.open_bi().unwrap();
            let data = pattern(300_000);
            let Write::Accepted(count) = world.client.write(stream, &data) else {
                panic!("{name}: nothing taken");
            };
            world.conditions.blocked = true;
            if let Some(works) = works {
                // One has left, and the next is to leave at this very moment.
                let limit = world.now + 9 * SECOND;
                while !(world.client.reminders() > 0 && world.client.is_reminder_due(world.now)) {
                    assert!(world.step(limit), "{name}: none was due");
                }
                world.conditions.blocked = !works;
                world.with_env(|client, env| client.network_changed(env));
                world.run_for(SECOND / 5);
                assert!(!world.client.is_reminding(), "{name}, {what}");
            } else {
                for second in 1..=9 {
                    world.run_for(SECOND);
                    assert!(!world.client.is_reminding(), "{name}, {what}, {second} s");
                }
            }
            assert!(world.client.reminders() > 0, "{name}, {what}");
            if works == Some(false) {
                continue;
            }
            world.conditions.blocked = false;
            let mut back = 0;
            let limit = world.now + 30 * SECOND;
            while back < count {
                while let Read::Data(bytes) = world.client.read(stream, 64 * 1024) {
                    back += bytes.len();
                }
                assert!(
                    world.step(limit) || back >= count,
                    "{name}, {what}: {back} of {count}, {:?}",
                    world.failure()
                );
            }
        }
    }
}

/// An upload as [`way`] makes it: what happened to its window, when.
fn follow(seed: u64, sender: &Sender, round_trip: u64, loss: u32, len: usize, insists: bool) {
    let (congestion, paced_by) = sender.build();
    let mut world = World::new(Setup {
        seed,
        conditions: Conditions {
            delay: Duration::from_millis(round_trip / 2),
            ..narrow(200, loss, 0)
        },
        congestion: Some(congestion),
        insists,
        paced_by,
        ..Setup::default()
    });
    world.mute();
    world.connect();
    let start = world.now;
    let mut last = (0, 0, (0, 0));
    world.echo(&pattern(len), 3000 * SECOND, |world, _| {
        let now = (world.client.reminders(), world.client.lost_packets(), world.client.resets());
        if now != last {
            tell(&format!(
                "  FOLLOW seed {seed}, insists {insists}, {:.2?}: {} reminders, {} lost, afresh {:?}; {}",
                world.now - start,
                now.0,
                now.1,
                now.2,
                world.client.state()
            ));
            last = now;
        }
    });
    tell(&format!(
        "  FOLLOW seed {seed}, insists {insists}: all in {:.2?}",
        world.now - start
    ));
}

/// Reminders due and reminders that left, for a comparison of two versions.
#[test]
#[ignore = "a measurement"]
fn reminders_that_leave() {
    for (name, sender) in senders() {
        for insists in [false, true] {
            for is_mute in [false, true] {
                let cuts: Vec<_> = (0..40)
                    .map(|seed| {
                        let how = (insists, is_mute);
                        upload_through_a_pause(seed, 8 * SECOND, 10 * SECOND, &sender, how)
                    })
                    .collect();
                let sum = |of: fn(&Cut) -> u64| cuts.iter().map(of).sum::<u64>();
                tell(&format!(
                    "LEAVE {name}, insists {insists}, mute {is_mute}: due {}, left {}, moments with an open window {}, the longest gap {:.2?}, the most at once {:?}, broken {}",
                    sum(|cut| cut.due),
                    sum(|cut| cut.left),
                    sum(|cut| cut.open),
                    cuts.iter().map(|cut| cut.gap).max().unwrap(),
                    cuts.iter().map(|cut| cut.burst).max(),
                    sum(|cut| u64::from(cut.is_broken)),
                ));
            }
        }
    }
}

/// What insisting costs where there is no pause but packets get lost.
#[test]
#[ignore = "a measurement"]
fn insisting_without_a_pause() {
    for (name, sender) in senders() {
        for (round_trip, loss, len) in [
            (50, 0, 4_000_000),
            (50, 30, 2_000_000),
            (300, 30, 1_000_000),
            (1000, 30, 300_000),
            (2000, 200, 30_000),
            // Once more with others by chance, and twice as many.
            (1000, 30, 300_001),
        ] {
            let seeds = if len == 300_001 { 80..240 } else { 0..80 };
            let (mut slower, mut faster) = ([0; 2], [0; 2]);
            let (mut ratios, mut slow) = (Vec::new(), Vec::new());
            let mut times = [Duration::ZERO; 2];
            let mut dead = [0; 2];
            let mut reminders = 0;
            for seed in seeds {
                let [before, now] = [false, true].map(|insists| {
                    way(seed, &sender, (round_trip, round_trip, loss), len, insists)
                });
                dead[0] += u32::from(before.is_none());
                dead[1] += u32::from(now.is_none());
                if let (Some(before), Some(now)) = (before, now) {
                    times = [times[0] + before.0, times[1] + now.0];
                    ratios.push(now.0.as_secs_f64() / before.0.as_secs_f64());
                    reminders += now.3;
                    slow.push((now.0.as_secs_f64() / before.0.as_secs_f64(), seed));
                    // Without a reminder, and with one.
                    let place = usize::from(now.3 > 0);
                    slower[place] += u32::from(now.0 > before.0);
                    faster[place] += u32::from(now.0 < before.0);
                }
            }
            ratios.sort_by(f64::total_cmp);
            tell(&format!(
                "INSISTING {name}, {round_trip} ms, loss {} %: all {:.3} of the time without, the middle one {:.3}, from {:.3} to {:.3}, dead {dead:?}, {reminders} reminders in {} uploads; slower without a reminder and with one {slower:?}, faster {faster:?}",
                loss / 10,
                times[1].as_secs_f64() / times[0].as_secs_f64(),
                ratios[ratios.len() / 2],
                ratios[0],
                ratios[ratios.len() - 1],
                ratios.len(),
            ));
            if (round_trip, loss) == (1000, 30) {
                slow.sort_by(|one, other| other.0.total_cmp(&one.0));
                for (_, seed) in slow.into_iter().filter(|slow| slow.0 > 1.1).take(3) {
                    for insists in [false, true] {
                        follow(seed, &sender, round_trip, loss, len, insists);
                    }
                }
            }
        }
    }
}

/// What the network sees of a client in a pause: every datagram with its time and size, as one number. Printed
/// to compare two versions of the machine.
#[test]
#[ignore = "a measurement"]
fn datagrams_in_a_pause() {
    for (name, congestion) in controllers(true) {
        for (patience, pause) in [(10, 8), (10, 9), (30, 20), (30, 27)] {
            for seed in 0..40 {
                let mut world = World::new(Setup {
                    seed,
                    conditions: Conditions {
                        delay: Duration::from_millis(40),
                        jitter: Duration::from_millis(1),
                        narrow: Some((1_000_000, SECOND / 2)),
                        ..Conditions::default()
                    },
                    congestion: Some(congestion.clone()),
                    patience: patience * SECOND,
                    ..Setup::default()
                });
                world.connect();
                let stream = world.client.open_bi().unwrap();
                let data = pattern(16 * 1024);
                for (time, is_away) in [
                    (
                        3 * SECOND + Duration::from_millis(seed * 7919 % 2003),
                        false,
                    ),
                    (pause * SECOND, true),
                    (10 * SECOND, false),
                ] {
                    world.conditions.blocked = is_away;
                    let until = world.now + time;
                    loop {
                        while let Write::Accepted(1..) = world.client.write(stream, &data) {}
                        while let Read::Data(_) = world.client.read(stream, 64 * 1024) {}
                        if !world.step(until) {
                            break;
                        }
                    }
                }
                let mut sum = 0_u64;
                for (at, size) in &world.trace {
                    for part in [at.as_nanos() as u64, *size as u64] {
                        sum = (sum ^ part).wrapping_mul(0x0100_0000_01b3).rotate_left(23);
                    }
                }
                let count = world.trace.len();
                tell(&format!(
                    "TRACE {name} {patience} {pause} {seed}: {count} {sum:016x}"
                ));
            }
        }
    }
}

/// The work of an upload without a pause, for a comparison of two versions of the machine by turns.
#[test]
#[ignore = "a measurement"]
fn work_without_a_pause() {
    for (name, congestion) in controllers(true) {
        let mut world = World::new(Setup {
            conditions: Conditions {
                delay: Duration::from_millis(20),
                narrow: Some((20_000_000, SECOND / 5)),
                ..Conditions::default()
            },
            congestion: Some(congestion),
            insists: std::env::var_os("INSISTS").is_some(),
            ..Setup::default()
        });
        world.mute();
        world.connect();
        let stream = world.client.open_bi().unwrap();
        let data = pattern(64 * 1024);
        let begun = Instant::now();
        let seconds = std::env::var("WORK_SECONDS").map_or(10, |seconds| seconds.parse().unwrap());
        let until = world.now + seconds * SECOND;
        loop {
            while let Write::Accepted(1..) = world.client.write(stream, &data) {}
            if !world.step(until) {
                break;
            }
        }
        let (took, sent) = (begun.elapsed(), world.sent.1);
        let each = took.as_secs_f64() * 1e9 / sent as f64;
        tell(&format!("WORK {name}: {sent} bytes, {each:.4} ms a MB"));
    }
}

/// While the server answers there is nothing to remind it of, also when packets get lost.
#[test]
fn a_server_that_answers_is_not_reminded() {
    for (name, congestion) in controllers(true) {
        for loss in [0, 30] {
            let [before, now] = [false, true].map(|reminds| {
                let mut world = World::new(Setup {
                    conditions: Conditions {
                        delay: Duration::from_millis(40),
                        narrow: Some((1_000_000, SECOND / 2)),
                        loss,
                        ..Conditions::default()
                    },
                    congestion: Some(congestion.clone()),
                    patience: 10 * SECOND,
                    insists: true,
                    ..Setup::default()
                });
                world.connect();
                if !reminds {
                    world.client.never_remind();
                }
                let begun = world.now;
                let data = pattern(4_000_000);
                assert!(world.echo(&data, 120 * SECOND, |_, _| {}) == data);
                assert_eq!(world.client.reminders(), 0, "{name}, loss {loss}");
                (world.now - begun, world.sent)
            });
            assert_eq!(before, now, "{name}, loss {loss}");
        }
    }
}

/// Once all is acknowledged, a quiet connection sends nothing for a reminder: not for a lost probe of the packet
/// size either, nor for what was lost and sent again.
#[test]
fn a_quiet_connection_is_not_reminded() {
    for (name, sender) in senders() {
        for (loses_from, loss) in [(None, 0), (Some(1300), 0), (None, 200)] {
            for seed in 0..5 {
                let [before, now] = [false, true].map(|reminds| {
                    let (congestion, paced_by) = sender.build();
                    let mut world = World::new(Setup {
                        seed,
                        congestion: Some(congestion),
                        paced_by,
                        insists: true,
                        ..Setup::default()
                    });
                    world.loses_from = loses_from;
                    world.connect();
                    world.conditions.loss = loss;
                    for len in [5, 200, 20_000] {
                        let data = pattern(len);
                        assert!(world.echo(&data, 60 * SECOND, |_, _| {}) == data);
                    }
                    world.conditions.loss = 0;
                    world.run_for(10 * SECOND);
                    if !reminds {
                        world.client.never_remind();
                    }
                    let (reminders, sent) = (world.client.reminders(), world.sent);
                    world.run_for(60 * SECOND);
                    assert_eq!(
                        world.client.reminders(),
                        reminders,
                        "{name}, {loses_from:?}, {loss}, {seed}"
                    );
                    (world.sent.0 - sent.0, world.sent.1 - sent.1)
                });
                assert_eq!(before, now, "{name}, {loses_from:?}, {loss}, {seed}");
            }
        }
    }
}

/// quinn's Cubic and NewReno and our BBR, each with [`Recovering`] if `is_new`.
fn controllers(is_new: bool) -> [(&'static str, Congestion); 3] {
    let cubic: Congestion = Arc::new(CubicConfig::default());
    let reno: Congestion = Arc::new(NewRenoConfig::default());
    let bbr: Congestion = Arc::new(BbrConfig { seed: 1 });
    [("cubic", cubic), ("new reno", reno), ("bbr", bbr)].map(|(name, congestion)| {
        if is_new {
            (name, Arc::new(Recovering(congestion)) as Congestion)
        } else {
            (name, congestion)
        }
    })
}

/// How many of `seeds` got stuck and their stories, and the times of the others.
fn after_pauses(
    congestion: &Congestion,
    pause: u32,
    seeds: u64,
) -> (Vec<String>, Vec<(Duration, Duration)>) {
    let mut stories = Vec::new();
    let mut times = Vec::new();
    for seed in 0..seeds {
        match heard_after_a_pause(
            seed,
            pause * SECOND,
            congestion.clone(),
            (30 * SECOND, true, 40),
        ) {
            Ok(time) => times.push(time),
            Err(story) => stories.push(format!("{pause} s, seed {seed}\n{story}")),
        }
    }
    let longest = |time: fn(&(Duration, Duration)) -> Duration| times.iter().map(time).max();
    let (heard, back) = (longest(|time| time.0), longest(|time| time.1));
    tell(&format!(
        "  {pause} s: {} of {seeds} stuck, heard after {heard:?} at most, all back after {back:?}",
        stories.len()
    ));
    (stories, times)
}

fn pauses_are_survived(name: &str, congestion: &Congestion) {
    for pause in [2, 3, 5, 8, 10, 12, 14, 15] {
        let seeds = if pause < 12 { 5 } else { 40 };
        let (stories, times) = after_pauses(congestion, pause, seeds);
        assert!(stories.is_empty(), "{name}: {}", stories.join("\n\n"));
        // QUIC gives a connection up after 30 s of silence. The probes come ever more rarely, so there
        // must be something left.
        let is_late = |(heard, _): &(Duration, Duration)| *heard >= 25 * SECOND;
        assert!(!times.iter().any(is_late), "{name}, {pause} s: {times:?}");
    }
}

#[test]
fn cubic_survives_a_pause_of_the_network() {
    let [cubic, _, _] = controllers(true);
    tell("cubic");
    pauses_are_survived(cubic.0, &cubic.1);
}

#[test]
fn new_reno_survives_a_pause_of_the_network() {
    let [_, reno, _] = controllers(true);
    tell("new reno");
    pauses_are_survived(reno.0, &reno.1);
}

#[test]
fn bbr_survives_a_pause_of_the_network() {
    let [_, _, bbr] = controllers(true);
    tell("bbr");
    pauses_are_survived(bbr.0, &bbr.1);
}

/// Some servers give a client up after 10 s of silence. quinn's own probes may miss all of the time
/// between the return of the network and that moment.
#[test]
fn an_impatient_server_is_reminded_in_time() {
    for (name, congestion) in controllers(true) {
        let lost = [false, true].map(|reminds| {
            let (mut stories, mut times) = (Vec::new(), Vec::new());
            for delay in (40..90).step_by(2) {
                for pause in [5, 6, 7].map(|pause| pause * SECOND) {
                    let (seed, how) = (delay, (10 * SECOND, reminds, delay));
                    match heard_after_a_pause(seed, pause, congestion.clone(), how) {
                        Ok(time) => times.push(time),
                        Err(story) => stories.push(format!("{pause:?}, {delay} ms\n{story}")),
                    }
                }
            }
            let count = u32::try_from(times.len()).unwrap().max(1);
            let heard = times.iter().map(|time| time.0).sum::<Duration>() / count;
            let back = times.iter().map(|time| time.1).sum::<Duration>() / count;
            tell(&format!(
                "{name}, reminders {reminds}: heard again {heard:.2?} after the last word, all back after {back:.2?}, on average"
            ));
            stories
        });
        let [before, now] = lost.each_ref().map(Vec::len);
        tell(&format!(
            "{name}, a server that waits 10 s: lost {before} of 75 without reminders, {now} with them"
        ));
        assert!(before > 0, "{name}: this shows nothing");
        // BBR sends more into the pause, and then the server has heard us but says nothing before a probe of
        // its own, which comes after the shorter idle timeout.
        let is_bbr = name == "bbr";
        assert!(
            now == 0 || is_bbr && now <= before,
            "{name}: {}",
            lost[1].join("\n\n")
        );
    }
}

/// The price where the network does not come back: packets in 60 s, and none after our own timeout.
#[test]
fn reminders_are_few_and_have_an_end() {
    for (name, congestion) in controllers(true) {
        for (is_waiting, insists, most) in [
            (false, false, 0),
            (true, false, 2),
            (false, true, 0),
            (true, true, 20),
        ] {
            let [before, now] = [false, true].map(|reminds| {
                let mut world = World::new(Setup {
                    congestion: Some(congestion.clone()),
                    insists,
                    ..Setup::default()
                });
                world.connect();
                if !reminds {
                    world.client.never_remind();
                }
                world.run_for(SECOND);
                if is_waiting {
                    let stream = world.client.open_bi().unwrap();
                    let data = pattern(300_000);
                    assert!(matches!(
                        world.client.write(stream, &data),
                        Write::Accepted(_)
                    ));
                }
                world.conditions.blocked = true;
                world.run_for(SECOND);
                let early = world.sent.0;
                world.run_for(39 * SECOND);
                let middle = world.sent.0;
                world.run_for(20 * SECOND);
                assert_eq!(world.sent.0, middle, "{name}: it goes on after the end");
                middle - early
            });
            tell(&format!(
                "{name}, 60 s without the network, data under way: {is_waiting}, insists: {insists}: {before} packets without reminders, {now} with them"
            ));
            assert!(now <= before + most, "{name}");
        }
    }
}

/// What the machine does after a pause is worth something: without it some get stuck.
#[test]
fn without_recovery_a_pause_is_not_always_survived() {
    for (name, congestion) in controllers(false) {
        tell(&format!("{name} as before"));
        let stuck: usize = [12, 14, 15]
            .map(|pause| after_pauses(&congestion, pause, 40).0.len())
            .iter()
            .sum();
        assert!(name != "cubic" || stuck > 0);
    }
}

#[test]
fn every_pause_costs_a_few_packets_at_most() {
    const PAUSES: u64 = 20;
    for (name, congestion) in controllers(true) {
        let mut world = World::new(Setup {
            conditions: Conditions {
                narrow: Some((400_000, SECOND)),
                ..Conditions::default()
            },
            congestion: Some(congestion),
            ..Setup::default()
        });
        world.connect();
        let before = world.client.moves();
        let stream = world.client.open_bi().unwrap();
        let data = pattern(64 * 1024);
        let (mut received, mut last) = (0, 0);
        let (mut seen, mut slowest) = (0, Duration::ZERO);
        for _ in 0..PAUSES {
            for is_away in [false, true] {
                world.conditions.blocked = is_away;
                let until = world.now + if is_away { 3 * SECOND } else { 5 * SECOND };
                while world.now < until {
                    while let Write::Accepted(1..) = world.client.write(stream, &data) {}
                    world.run_for(Duration::from_millis(1));
                    if world.client.resets().1 > seen {
                        seen = world.client.resets().1;
                        slowest = slowest.max(world.client.usual_round_trip());
                    }
                    while let Read::Data(bytes) = world.client.read(stream, 64 * 1024) {
                        received += bytes.len();
                    }
                }
            }
            assert!(received > last, "{name}: nothing came between two pauses");
            last = received;
        }
        let above = world.client.above();
        tell(&format!(
            "{name}: {PAUSES} pauses, {received} bytes, {above} above the window"
        ));
        assert!(above > 0 && above <= PAUSES * 8 * 1500, "{name}: {above}");
        let (starts, olds) = world.client.resets();
        tell(&format!(
            "{name}: {starts} fresh starts, {olds} old answers, the usual round trip after them {slowest:?} at most"
        ));
        // At most 1 s in the queue and 0.1 s on the way. With a pause in it, the next pause would have
        // to be ten times as long to be noticed.
        assert!(slowest < 2 * SECOND, "{name}: {slowest:?}");
        assert!(
            starts <= PAUSES && olds <= PAUSES,
            "{name}: {starts}, {olds}"
        );
        // For the server the client has not moved.
        assert_eq!(world.client.moves(), before, "{name}");
        assert!(!world.state().contains("2 peers"), "{}", world.state());
    }
}

/// An upload over 10 Mbit/s: its time, the datagrams, and how often the path was started afresh and
/// forgotten because of an old packet. From a third of it on the way takes `later`. `None`: the
/// connection did not survive it.
fn way(
    seed: u64,
    sender: &Sender,
    (round_trip, later, loss): (u64, u64, u32),
    len: usize,
    insists: bool,
) -> Option<(Duration, u64, (u64, u64), u64)> {
    let (congestion, paced_by) = sender.build();
    let one_way = |round_trip| Duration::from_millis(round_trip / 2);
    let mut world = World::new(Setup {
        seed,
        conditions: Conditions {
            delay: one_way(round_trip),
            ..narrow(200, loss, 0)
        },
        congestion: Some(congestion),
        insists,
        paced_by,
        ..Setup::default()
    });
    let run = std::panic::AssertUnwindSafe(move || {
        world.mute();
        world.connect();
        let (start, before) = (world.now, world.sent.0);
        world.echo(&pattern(len), 3000 * SECOND, |world, back| {
            if back >= len / 3 {
                world.conditions.delay = one_way(later);
            }
        });
        (
            world.now - start,
            world.sent.0 - before,
            world.client.resets(),
            world.client.reminders(),
        )
    });
    std::panic::catch_unwind(run).ok()
}

/// Where the network does not go away nothing gets worse, whatever the path.
fn no_pause(place: usize) {
    let (name, old) = controllers(false)[place].clone();
    let old = Sender::By(old);
    let (_, new) = controllers(true)[place].clone();
    let new = Sender::By(new);
    let mut worse = Vec::new();
    let paths = [50, 300, 1000, 2000].into_iter().flat_map(|round_trip| {
        let losses = [(0, 2_000_000), (10, 300_000), (50, 100_000), (200, 30_000)];
        losses.map(|(loss, len)| ((round_trip, round_trip, loss), len))
    });
    for (path, len) in paths.chain([((50, 1500, 0), 5_000_000)]) {
        let [old, new] = [&old, &new].map(|sender| {
            let all = (0..4).map(|seed| way(seed, sender, path, len, false));
            all.collect::<Vec<_>>()
        });
        let (mut times, mut sent) = ([Duration::ZERO; 2], [0; 2]);
        let (mut starts, mut olds, mut dead, mut reminders) = (0, 0, [0; 2], 0);
        for (old, new) in old.iter().zip(&new) {
            dead[0] += u32::from(old.is_none());
            dead[1] += u32::from(new.is_none());
            if let Some(new) = new {
                starts = starts.max(new.2.0);
                olds = olds.max(new.2.1);
                reminders += new.3;
            }
            // Only what got through both ways can be compared.
            if let (Some(old), Some(new)) = (old, new) {
                times = [times[0] + old.0, times[1] + new.0];
                sent = [sent[0] + old.1, sent[1] + new.1];
            }
        }
        let (round_trip, later, loss) = path;
        let line = format!(
            "{name}, {round_trip} ms, then {later}, loss {} %: {:.2?}, {} sent, {} dead; with recovery {:.2?}, {} sent, {} dead, at most {starts} starts, {olds} old, {reminders} reminders",
            loss / 10,
            times[0],
            sent[0],
            dead[0],
            times[1],
            sent[1],
            dead[1]
        );
        tell(&line);
        let is_jump = round_trip != later;
        // Many losses in a row look like a pause. With 200 seeds for each controller that was so in up to 32
        // runs of 200 from 1 s there and back with 5 % loss on, never twice in one run, and in none of
        // the 1800 runs with 300 ms or 1 % loss.
        let is_rough = round_trip >= 1000 && loss >= 50;
        if times[1] > times[0].mul_f64(1.1)
            || sent[1] * 100 > sent[0] * 105
            || dead[1] > dead[0]
            || olds > starts
            || starts > u64::from(is_jump || is_rough)
        {
            worse.push(line);
        }
    }
    assert!(worse.is_empty(), "{}", worse.join("\n"));
}

#[test]
fn cubic_without_a_pause_is_as_before() {
    no_pause(0);
}

#[test]
fn new_reno_without_a_pause_is_as_before() {
    no_pause(1);
}

#[test]
fn bbr_without_a_pause_is_as_before() {
    no_pause(2);
}

/// Once every late answer started the path afresh, and this took 273 s instead of 6.
#[test]
fn a_slow_path_with_losses_is_not_started_afresh() {
    let [(_, cubic), ..] = controllers(true);
    let (time, _, resets, _) =
        way(0, &Sender::By(cubic), (1000, 1000, 10), 200_000, false).unwrap();
    assert!(time < 20 * SECOND, "{time:?}");
    assert_eq!(resets, (0, 0));
}

/// What the client is told about its queue.
#[derive(Clone, Copy, Debug)]
enum Keep {
    /// Nothing: quinn keeps 10 MB by itself.
    Default,
    Short(u64),
    Room(u64),
    /// So much and no room.
    Most(u64),
}

impl Keep {
    fn tell(self, client: &mut Quic) {
        match self {
            Self::Default => {}
            Self::Short(most) => client.keep_queue_short(most),
            Self::Room(most) => client.keep_room(most),
            Self::Most(most) => client.keep_most(most),
        }
    }
}

/// Two uploads, the second written as soon as all of the first is taken. When each has come back.
fn one_after_another(seed: u64, conditions: Conditions, keep: Keep, len: usize) -> [Duration; 2] {
    let mut world = World::new(Setup {
        seed,
        conditions,
        congestion: Some(Arc::new(Recovering(Arc::new(CubicConfig::default())))),
        ..Setup::default()
    });
    world.connect();
    keep.tell(&mut world.client);
    let (data, start) = (pattern(len), world.now);
    let streams = [(); 2].map(|()| world.client.open_bi().unwrap());
    let (mut sent, mut ends) = ([0; 2], [None; 2]);
    while ends.contains(&None) {
        for (place, stream) in streams.into_iter().enumerate() {
            while sent[place] < len
                && let Write::Accepted(count) = world.client.write(stream, &data[sent[place]..])
            {
                sent[place] += count;
                if sent[place] == len {
                    world.client.finish(stream);
                }
            }
            if sent[place] < len {
                break;
            }
        }
        for (end, stream) in ends.iter_mut().zip(streams) {
            while end.is_none() {
                match world.client.read(stream, 64 * 1024) {
                    Read::Data(_) => {}
                    Read::Blocked => break,
                    Read::End => *end = Some(world.now - start),
                    Read::Reset => panic!("reset"),
                }
            }
        }
        assert!(world.step(start + 600 * SECOND), "{}", world.state());
    }
    ends.map(Option::unwrap)
}

#[test]
fn with_a_short_queue_uploads_arrive_in_their_order() {
    for longest in [200, 2_000] {
        let conditions = Conditions {
            narrow: Some((1_000_000, Duration::from_millis(longest))),
            ..Conditions::default()
        };
        let long = one_after_another(1, conditions, Keep::Default, 512 * 1024);
        let short = one_after_another(1, conditions, Keep::Short(10_000_000), 512 * 1024);
        println!("queue {longest} ms: long {long:?}, short {short:?}");
        assert!(short[0] < short[1].mul_f64(0.75), "{short:?}");
        assert!(short[1] < long[1].mul_f64(1.05), "{long:?}, {short:?}");
    }
}

/// An acknowledgement always finds something to send. Lost packets make single runs differ by much,
/// so there are many of them.
#[test]
fn neither_a_short_queue_nor_room_costs_speed() {
    let mut wrong = false;
    for (rate, delay, loss, len, seeds) in [
        (10_000_000, 10, 0, 5_000_000, 1),
        (10_000_000, 25, 0, 5_000_000, 1),
        (10_000_000, 150, 0, 5_000_000, 1),
        (100_000, 50, 0, 100_000, 1),
        (10_000_000, 25, 10, 500_000, 60),
        (2_000_000, 150, 10, 300_000, 60),
        (100_000, 300, 50, 100_000, 100),
    ] {
        let conditions = Conditions {
            delay: Duration::from_millis(delay),
            loss,
            narrow: Some((rate, Duration::from_millis(200))),
            ..Conditions::default()
        };
        let kinds = [
            Keep::Default,
            Keep::Short(10_000_000),
            Keep::Room(10_000_000),
        ];
        let [long, short, room] = kinds.map(|keep| {
            let all = (0..seeds).map(|seed| one_after_another(seed, conditions, keep, len)[1]);
            all.sum::<Duration>() / u32::try_from(seeds).unwrap()
        });
        println!(
            "{rate} B/s, {delay} ms, loss {loss}: long {long:?}, short {short:?}, room {room:?}"
        );
        wrong |= short > long.mul_f64(if loss == 0 { 1.03 } else { 1.1 });
        wrong |= room > long.mul_f64(1.02);
    }
    assert!(!wrong, "see the times above");
}

/// The network takes far more than may be unconfirmed, so that limit alone sets the speed. The room
/// comes on top of it.
#[test]
fn room_is_not_taken_from_an_upload() {
    const MOST: u64 = 1024 * 1024;
    let conditions = Conditions {
        delay: Duration::from_millis(150),
        narrow: Some((100_000_000, Duration::from_millis(200))),
        ..Conditions::default()
    };
    let kinds = [
        Keep::Default,
        Keep::Most(MOST),
        Keep::Most(MOST * 7 / 8),
        Keep::Room(MOST),
    ];
    let times = kinds.map(|keep| one_after_another(1, conditions, keep, 10_000_000)[1]);
    println!("{times:?}");
    let [free, most, less, room] = times;
    assert!(free < most.mul_f64(0.7), "the limit does not matter here");
    assert!(less > most.mul_f64(1.05), "less would not show");
    assert!(room < most.mul_f64(1.02));
}

/// So long a small request waits for its answer in [`beside_uploads`]; then it counts as so long.
const PATIENCE: Duration = Duration::from_secs(10);

/// Beside uploads that never end: how long small requests take, on a stream of their own and
/// on one that stays, so many of each, on average and at worst. For the time of `alone` there are
/// only the uploads.
fn beside_uploads(
    setup: Setup,
    keep: Keep,
    (uploads, alone): (usize, Duration),
    count: u32,
) -> [(Duration, Duration); 2] {
    let mut world = World::new(Setup {
        congestion: Some(Arc::new(Recovering(Arc::new(CubicConfig::default())))),
        ..setup
    });
    world.connect();
    keep.tell(&mut world.client);
    let uploads: Vec<_> = (0..uploads)
        .map(|_| world.client.open_bi().unwrap())
        .collect();
    let kept = world.client.open_bi().unwrap();
    let block = pattern(64 * 1024);
    let go_on = |world: &mut World| {
        for upload in &uploads {
            while matches!(world.client.write(*upload, &block), Write::Accepted(_)) {}
            while matches!(world.client.read(*upload, 64 * 1024), Read::Data(_)) {}
        }
    };
    let start = world.now + alone;
    while world.now < start {
        go_on(&mut world);
        world.step(start);
    }
    [false, true].map(|is_kept| {
        let (mut all, mut worst, mut unanswered) = (Duration::ZERO, Duration::ZERO, 0);
        // Of all requests of the stream that stays, of one request elsewhere.
        let (mut asked, mut sent, mut got) = (0, 0, 0);
        for _ in 0..count {
            let begun = world.now;
            let stream = if is_kept {
                kept
            } else {
                (asked, sent, got) = (0, 0, 0);
                world.client.open_bi().unwrap()
            };
            asked += 300;
            let mut took = None;
            while took.is_none() || world.now < begun + SECOND / 2 {
                // The uploads always have the first word.
                go_on(&mut world);
                if sent < asked
                    && let Write::Accepted(count) = world.client.write(stream, &block[sent..asked])
                {
                    sent += count;
                }
                while let Read::Data(bytes) = world.client.read(stream, 1_000) {
                    got += bytes.len();
                }
                if got == asked && took.is_none() {
                    took = Some(world.now - begun);
                }
                if !world.step(begun + PATIENCE) {
                    break;
                }
            }
            unanswered += u32::from(took.is_none());
            let took = took.unwrap_or(PATIENCE);
            all += took;
            worst = worst.max(took);
        }
        if unanswered > 0 {
            println!("{unanswered} of {count} without an answer, kept {is_kept}");
        }
        (all / count, worst)
    })
}

#[test]
fn a_short_queue_does_not_delay_small_requests() {
    let mut wrong = false;
    for (delay, loss) in [(25, 0), (150, 0), (25, 10)] {
        let conditions = Conditions {
            delay: Duration::from_millis(delay),
            loss,
            narrow: Some((1_000_000, Duration::from_millis(200))),
            ..Conditions::default()
        };
        // On average, and the worst of all.
        let [long, short] = [Keep::Default, Keep::Short(10_000_000)].map(|keep| {
            let mut sums = [(Duration::ZERO, Duration::ZERO); 2];
            for seed in 0..4 {
                for (sum, one) in sums.iter_mut().zip(beside_uploads(
                    Setup {
                        seed,
                        conditions,
                        ..Setup::default()
                    },
                    keep,
                    (1, Duration::ZERO),
                    40,
                )) {
                    *sum = (sum.0 + one.0 / 4, sum.1.max(one.1));
                }
            }
            sums
        });
        println!("{delay} ms, loss {loss}: long {long:?}, short {short:?}");
        for (long, short) in long.iter().zip(&short) {
            wrong |= short.0 > long.0.mul_f64(1.05) + Duration::from_millis(5);
        }
    }
    assert!(!wrong, "see the times above");
}

fn can_write(world: &World, stream: StreamId) -> bool {
    let mut events = world.events.iter();
    events.any(|event| matches!(event, Event::Writable(id) if *id == stream))
}

#[test]
fn a_stopped_stream_is_reset() {
    let mut world = World::new(Setup::default());
    world.connect();
    world.refuse();
    let stopped = world.client.open_bi().unwrap();
    let data = [1; 5000];
    assert_eq!(world.client.write(stopped, &data), Write::Accepted(5000));
    assert!(
        world.run_until(5 * SECOND, |world| world.resets_seen() == 1),
        "the server waits for the end of the stream; {:?}",
        world.events
    );
    assert!(can_write(&world, stopped));
}

#[test]
fn a_writer_hears_of_a_stop_when_there_is_no_room() {
    let mut world = World::new(Setup::default());
    world.connect();
    world.refuse();
    let stopped = world.client.open_bi().unwrap();
    let data = [1; 5000];
    assert_eq!(world.client.write(stopped, &data), Write::Accepted(5000));
    let is_told = |world: &World| can_write(world, stopped);
    assert!(world.run_until(5 * SECOND, is_told), "{:?}", world.events);
    world.client.keep_queue_short(1);
    let other = world.client.open_bi().unwrap();
    // Without a reset the stopped stream itself may take all the room.
    let _ = world.client.write(other, b"12");
    assert_eq!(world.client.write(other, b"2"), Write::Blocked);
    assert_eq!(world.client.write(stopped, b"more"), Write::Stopped);
}

/// Servers do that once they have answered in full.
#[test]
fn a_stop_after_our_end_leaves_the_answer_whole() {
    let mut world = World::new(Setup::default());
    world.connect();
    world.refuse();
    let stream = world.client.open_bi().unwrap();
    let data = pattern(100_000);
    assert_eq!(world.client.write(stream, &data), Write::Accepted(100_000));
    world.client.finish(stream);
    let limit = world.now + 5 * SECOND;
    let mut answer = Vec::new();
    loop {
        match world.client.read(stream, 1024) {
            Read::Data(data) => answer.extend_from_slice(&data),
            Read::Blocked => assert!(world.step(limit), "{:?}", world.events),
            Read::End => break,
            Read::Reset => panic!("the answer is lost; {:?}", world.events),
        }
    }
    assert_eq!(answer, REFUSAL);
    assert!(world.run_until(5 * SECOND, |world| world.resets_seen() == 1));
    assert!(world.failure().is_none());
}

/// Small requests, each on a stream of its own: none is remembered when it is over.
#[test]
fn finished_streams_are_forgotten() {
    let mut world = World::new(Setup::default());
    world.connect();
    world.client.keep_room(4 * 1024 * 1024);
    let data = pattern(300);
    for number in 0..2_000 {
        let stream = world.client.open_bi().unwrap();
        assert_eq!(world.client.write(stream, &data), Write::Accepted(300));
        assert_eq!(world.client.remembered(), 1, "request {number}");
        let is_finished = number % 2 == 0;
        if is_finished {
            world.client.finish(stream);
        }
        let (mut got, limit) = (0, world.now + 60 * SECOND);
        // To the end, or all of the answer and then a reset.
        while is_finished || got < 300 {
            match world.client.read(stream, 1_000) {
                Read::Data(bytes) => got += bytes.len(),
                Read::Blocked => assert!(world.step(limit), "{}", world.state()),
                Read::End => break,
                Read::Reset => panic!("reset"),
            }
        }
        assert_eq!(got, 300);
        if !is_finished {
            world.client.reset(stream, 0_u32.into());
            world.client.stop(stream, 0_u32.into());
        }
        assert_eq!(world.client.remembered(), 0, "request {number}");
    }
}

/// However little may be kept, a long upload goes on.
#[test]
fn a_small_limit_does_not_stop_an_upload() {
    let mut world = World::new(Setup::default());
    world.connect();
    world.client.keep_queue_short(8 * 1024);
    let (stream, data) = (world.client.open_bi().unwrap(), pattern(300_000));
    let (mut sent, mut got, limit) = (0, 0, world.now + 600 * SECOND);
    while got < data.len() {
        while sent < data.len()
            && let Write::Accepted(count) = world.client.write(stream, &data[sent..])
        {
            sent += count;
        }
        while let Read::Data(bytes) = world.client.read(stream, 64 * 1024) {
            got += bytes.len();
        }
        assert!(got == data.len() || world.step(limit), "{sent} {got}");
    }
}

/// The slowest of small requests beside so many uploads, over a network that takes more than may be
/// kept: so many bytes per second, and what would wait for more than 200 ms is dropped.
fn slowest_beside(
    keep: Keep,
    uploads: impl IntoIterator<Item = usize>,
    alone: Duration,
    (rate, takes): (u64, Option<u32>),
) -> Duration {
    let conditions = Conditions {
        delay: Duration::from_millis(100),
        narrow: Some((rate, Duration::from_millis(200))),
        ..Conditions::default()
    };
    let mut slowest = Duration::ZERO;
    for uploads in uploads {
        let setup = Setup {
            conditions,
            takes,
            ..Setup::default()
        };
        // The start is over after a few.
        let count = if alone.is_zero() { 10 } else { 40 };
        let times = beside_uploads(setup, keep, (uploads, alone), count);
        println!(
            "{keep:?}, {rate} B/s, server {takes:?}, {uploads} uploads for {alone:?}: on average and at worst {times:?}"
        );
        slowest = times
            .iter()
            .fold(slowest, |slowest, time| slowest.max(time.1));
    }
    slowest
}

const NARROW: (u64, Option<u32>) = (4_000_000, None);
const UPLOADS: [usize; 5] = [1, 3, 8, 16, 64];

#[test]
fn a_short_queue_leaves_room_beside_uploads() {
    for alone in [Duration::ZERO, 5 * SECOND] {
        let keep = Keep::Short(512 * 1024);
        assert!(slowest_beside(keep, UPLOADS, alone, NARROW) < SECOND);
    }
}

#[test]
fn room_is_left_beside_uploads() {
    for alone in [Duration::ZERO, 5 * SECOND] {
        let keep = Keep::Room(512 * 1024);
        assert!(slowest_beside(keep, UPLOADS, alone, NARROW) < SECOND);
    }
}

/// With as much as is kept in earnest, when all uploads begin at once.
#[test]
fn room_is_left_when_uploads_begin() {
    let keep = Keep::Room(4 * 1024 * 1024);
    let wide = (100_000_000, None);
    assert!(slowest_beside(keep, UPLOADS, Duration::ZERO, wide) < SECOND);
    // Here the uploads overfill the network itself, and requests are lost in it: with 3 uploads it
    // took 1.22 s before there was any room, too. A quarter more is allowed.
    let slowest = slowest_beside(keep, UPLOADS, Duration::ZERO, NARROW);
    assert!(slowest < Duration::from_millis(1_520));
}

/// On a slow line: small streams fill the room, one more finds none, and then a long upload is
/// refused at its lower limit. The small one hears of room as soon as there is some for it.
#[test]
fn a_refused_upload_does_not_delay_the_wake_of_a_small_stream() {
    let mut world = World::new(Setup {
        conditions: Conditions {
            narrow: Some((100_000, 60 * SECOND)),
            ..Conditions::default()
        },
        ..Setup::default()
    });
    let is_woken = |world: &World, stream| {
        let mut events = world.events.iter();
        events.any(|event| matches!(event, Event::Writable(id) if *id == stream))
    };
    world.connect();
    world.client.keep_room(512 * 1024);
    let block = pattern(64 * 1024);
    let upload = world.client.open_bi().unwrap();
    let start = world.now + 30 * SECOND;
    while world.now < start {
        while matches!(world.client.write(upload, &block), Write::Accepted(_)) {}
        while matches!(world.client.read(upload, 64 * 1024), Read::Data(_)) {}
        world.step(start);
    }
    let waits = loop {
        let stream = world.client.open_bi().unwrap();
        if world.client.write(stream, &block[..4_096]) == Write::Blocked {
            break stream;
        }
    };
    assert_eq!(world.client.write(upload, &block), Write::Blocked);
    world.events.clear();
    let begun = world.now;
    while !is_woken(&world, waits) {
        assert!(world.step(begun + 60 * SECOND), "{}", world.state());
    }
    let took = world.now - begun;
    println!("a small stream is woken after {took:?}");
    // The whole room takes 1.3 s here.
    assert!(took < Duration::from_millis(300), "{took:?}");
    // The upload is woken with it, refused again and then left in peace: its own limit is far off.
    let end = world.now + SECOND / 2;
    assert_eq!(world.client.write(upload, &block), Write::Blocked);
    world.events.clear();
    while world.step(end) {}
    assert!(!is_woken(&world, upload));
    // What a stream gives up makes room without a word from the network.
    let mut last = world.client.open_bi().unwrap();
    let waits = loop {
        let stream = world.client.open_bi().unwrap();
        if world.client.write(stream, &block[..4_096]) == Write::Blocked {
            break stream;
        }
        last = stream;
    };
    assert_eq!(world.client.write(upload, &block), Write::Blocked);
    world.events.clear();
    world.client.reset(last, 0_u32.into());
    world.settle();
    assert!(is_woken(&world, waits));
}

/// A small stream that the server takes no more of is not a reason to wake uploads that wait for our
/// own room: without news from the network everybody comes to rest.
#[test]
fn a_stream_the_server_holds_back_does_not_wake_the_others_for_ever() {
    let mut world = World::new(Setup {
        takes_each: Some(16 * 1024),
        ..Setup::default()
    });
    world.connect();
    world.client.keep_room(8 * 1024);
    let block = pattern(64 * 1024);
    let uploads = [(); 8].map(|()| world.client.open_bi().unwrap());
    let start = world.now + 5 * SECOND;
    while world.now < start {
        for upload in uploads {
            while matches!(world.client.write(upload, &block), Write::Accepted(_)) {}
            while matches!(world.client.read(upload, 64 * 1024), Read::Data(_)) {}
        }
        world.step(start);
    }
    for upload in uploads {
        while matches!(world.client.write(upload, &block), Write::Accepted(_)) {}
    }
    let held = world.client.open_bi().unwrap();
    let mut taken = 0;
    while let Write::Accepted(count) = world.client.write(held, &block) {
        taken += count;
    }
    assert_eq!(taken, 16 * 1024, "the server's limit, not ours");
    // Time stands still, nothing arrives; everybody tries again at every event.
    let mut rounds = 0;
    loop {
        world.events.clear();
        world.settle();
        let is_woken = world
            .events
            .iter()
            .any(|event| matches!(event, Event::Writable(_)));
        if !is_woken {
            break;
        }
        rounds += 1;
        assert!(rounds < 100, "no end");
        for stream in uploads.into_iter().chain([held]) {
            assert_eq!(world.client.write(stream, &block), Write::Blocked);
        }
    }
    println!("at rest after {rounds} rounds");
    assert!(rounds <= 3, "{rounds}");
}

/// Our room is no help where the server is the one that takes no more.
#[test]
#[ignore = "known: no small request is answered"]
fn a_server_that_takes_little() {
    let keep = Keep::Room(4 * 1024 * 1024);
    let little = (4_000_000, Some(512 * 1024));
    for alone in [Duration::ZERO, 5 * SECOND] {
        assert!(slowest_beside(keep, UPLOADS, alone, little) < SECOND);
    }
}

/// Asks for echoes of `len` bytes that nobody reads.
fn leave_unread(world: &mut World, count: usize, len: usize) -> Vec<StreamId> {
    let data = pattern(len);
    let streams: Vec<_> = (0..count)
        .map(|_| {
            let stream = world.client.open_bi().unwrap();
            assert_eq!(world.client.write(stream, &data), Write::Accepted(len));
            stream
        })
        .collect();
    world.run_for(3 * SECOND);
    streams
}

fn read_all(world: &mut World, stream: StreamId) -> usize {
    let mut count = 0;
    while let Read::Data(data) = world.client.read(stream, usize::MAX) {
        count += data.len();
    }
    count
}

#[test]
fn unread_answers_leave_the_others_their_room() {
    const KIB: u32 = 1024;
    let setup = || Setup {
        holds: Some([150 * KIB, 60 * KIB]),
        ..Setup::default()
    };
    // Without more room nobody gets anything.
    let mut world = World::new(setup());
    world.connect();
    leave_unread(&mut world, 3, 100 * 1024);
    world.client.note_unread(3);
    assert_eq!(world.ask(10 * SECOND), None);
    assert_eq!(world.client.lent(), 0);

    let mut world = World::new(setup());
    world.connect();
    world.client.lend_room(150 * KIB, 60 * KIB, 300 * KIB);
    let unread = leave_unread(&mut world, 3, 100 * 1024);
    world.client.note_unread(3);
    assert_eq!(world.client.lent(), 150 * 1024);
    let time = world.ask(10 * SECOND).expect("an answer");
    assert!(time < SECOND, "{time:?}");
    // Given up: what lies of them pays for the room they had.
    world.client.note_unread(0);
    assert_eq!(world.client.lent(), 150 * 1024);
    for stream in unread {
        world.client.stop(stream, 0_u32.into());
        world.client.reset(stream, 0_u32.into());
    }
    assert_eq!(world.client.lent(), 0);
    let data = pattern(400 * 1024);
    assert!(world.echo(&data, 60 * SECOND, |_, _| {}) == data);
    let time = world.ask(10 * SECOND).expect("an answer");
    assert!(time < SECOND, "{time:?}");
}

/// Many short clips one after another, each looked at for a moment. They are given up before the window is
/// smaller, so the debt is as large as it can be.
#[test]
fn answers_given_up_do_not_let_the_server_send_ever_more() {
    const KIB: u32 = 1024;
    let mut world = World::new(Setup {
        holds: Some([150 * KIB, 60 * KIB]),
        ..Setup::default()
    });
    world.connect();
    world.client.lend_room(150 * KIB, 60 * KIB, 300 * KIB);
    for _ in 0..20 {
        let stream = leave_unread(&mut world, 1, 50 * 1024)[0];
        world.client.note_unread(1);
        world.client.stop(stream, 0_u32.into());
        world.client.reset(stream, 0_u32.into());
        world.client.note_unread(0);
        assert!(world.client.lent() <= 150 * 1024, "{}", world.client.lent());
    }
    // As much as may ever come lies unread now, and no byte more.
    let unread = leave_unread(&mut world, 8, 100 * 1024);
    world.client.note_unread(8);
    world.run_for(3 * SECOND);
    let count: usize = unread.iter().map(|id| read_all(&mut world, *id)).sum();
    println!("{count} bytes came");
    assert!((250 * 1024..=300 * 1024).contains(&count), "{count}");
}

/// A client that takes 150 KiB, 60 on a stream and 300 with what is lent.
fn lending() -> World {
    const KIB: u32 = 1024;
    let mut world = World::new(Setup {
        holds: Some([150 * KIB, 60 * KIB]),
        ..Setup::default()
    });
    world.connect();
    world.client.lend_room(150 * KIB, 60 * KIB, 300 * KIB);
    world
}

/// Our count of what quinn allows the server, against what the server then sends: quinn does not tell. Another version may
/// pay a debt off otherwise than this one.
#[test]
fn the_server_may_send_what_is_counted() {
    let mut world = lending();
    // A debt as large as can be, and half of it paid.
    for count in [8, 0, 8] {
        world.client.note_unread(count);
    }
    assert_eq!(world.client.lent(), 150 * 1024);
    let data = pattern(75 * 1024);
    let echo = world.echo(&data, 10 * SECOND, |world, _| world.client.note_unread(8));
    assert!(echo == data);
    world.client.note_unread(8);
    let counted = 150 * 1024 + usize::try_from(world.client.lent()).unwrap();
    let unread = leave_unread(&mut world, 8, 100 * 1024);
    let count: usize = unread.iter().map(|id| read_all(&mut world, *id)).sum();
    println!("{count} bytes came, {counted} are counted");
    // Quinn tells the server of more room only when it is an eighth of the window.
    let least = counted - 300 * 1024 / 8;
    assert!((least..=counted).contains(&count), "{count}");
}

/// Four videos on pause, played to the end, and four others on pause.
#[test]
fn a_download_beside_answers_left_unread_again_goes_on() {
    let mut world = lending();
    let first = leave_unread(&mut world, 4, 100 * 1024);
    world.client.note_unread(4);
    let mut count = 0;
    for _ in 0..20 {
        world.run_for(SECOND);
        count += first
            .iter()
            .map(|id| read_all(&mut world, *id))
            .sum::<usize>();
    }
    assert_eq!(count, 400 * 1024);
    world.client.note_unread(0);
    assert_eq!(world.client.lent(), 150 * 1024);
    world.client.note_unread(4);
    leave_unread(&mut world, 4, 100 * 1024);
    let data = pattern(400 * 1024);
    let echo = world.echo(&data, 20 * SECOND, |world, _| world.client.note_unread(4));
    assert!(echo == data);
}

/// An answer that the server breaks off counts as read once, whoever gives it up after that.
#[test]
fn answers_broken_off_do_not_widen_the_window() {
    const KIB: u32 = 1024;
    let may_come = |rounds: usize, is_lent: bool| {
        let mut world = World::new(Setup {
            holds: Some([150 * KIB, 60 * KIB]),
            ..Setup::default()
        });
        world.connect();
        if is_lent {
            world.client.lend_room(150 * KIB, 60 * KIB, 300 * KIB);
        }
        for _ in 0..rounds {
            let stream = leave_unread(&mut world, 1, 10 * 1024)[0];
            world.client.note_unread(1);
            world.break_off();
            world.run_for(SECOND);
            world.client.stop(stream, 0_u32.into());
            world.client.reset(stream, 0_u32.into());
            world.client.note_unread(0);
        }
        let unread = leave_unread(&mut world, 8, 100 * 1024);
        world.client.note_unread(8);
        world.run_for(3 * SECOND);
        let read = unread.iter().map(|id| read_all(&mut world, *id));
        read.sum::<usize>()
    };
    for is_lent in [false, true] {
        let (fresh, later) = (may_come(0, is_lent), may_come(100, is_lent));
        println!("lent: {is_lent}, {fresh} bytes may come, after 100 answers {later}");
        // The server hears of new room only when it is an eighth of the window.
        let window = 150 * 1024;
        let most = if is_lent { 2 * window } else { window };
        for count in [fresh, later] {
            assert!((window * 7 / 8..=most).contains(&count), "{count}");
        }
    }
}
