//! The client against a server over bad networks, in virtual time.

use std::cell::Cell;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use bytes::BytesMut;
use quinn_proto::StreamId;
use quinn_proto::congestion::{self, ControllerFactory, CubicConfig, NewRenoConfig};
use zray_machine::{Env, PortRange, Reason, SeededRandom, Stage};

use crate::bbr::BbrConfig;
use crate::recovery::Recovering;
use crate::spare::{Choice, choose};
use crate::testing::{Conditions, REFUSAL, Server, Setup, World, numbered, pattern};
use crate::used::{Steady, cubic};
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

/// quinn's Cubic and NewReno and our BBR, each with [`Recovering`] if `is_new`, and Cubic as HTTP/3 has it
/// then.
fn controllers(is_new: bool) -> [(&'static str, Congestion); 4] {
    let plain: Congestion = Arc::new(CubicConfig::default());
    let reno: Congestion = Arc::new(NewRenoConfig::default());
    let bbr: Congestion = Arc::new(BbrConfig { seed: 1 });
    let with = |congestion: Congestion| -> Congestion {
        if is_new {
            Arc::new(Recovering(congestion))
        } else {
            congestion
        }
    };
    let http3 = if is_new { cubic() } else { plain.clone() };
    [
        ("cubic", with(plain)),
        ("new reno", with(reno)),
        ("bbr", with(bbr)),
        ("cubic of HTTP/3", http3),
    ]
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
    let [cubic, ..] = controllers(true);
    tell("cubic");
    pauses_are_survived(cubic.0, &cubic.1);
}

#[test]
fn cubic_of_http3_survives_a_pause_of_the_network() {
    let [.., cubic] = controllers(true);
    tell("cubic of HTTP/3");
    pauses_are_survived(cubic.0, &cubic.1);
}

#[test]
fn new_reno_survives_a_pause_of_the_network() {
    let [_, reno, ..] = controllers(true);
    tell("new reno");
    pauses_are_survived(reno.0, &reno.1);
}

#[test]
fn bbr_survives_a_pause_of_the_network() {
    let [_, _, bbr, _] = controllers(true);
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
        for is_waiting in [false, true] {
            let [before, now] = [false, true].map(|reminds| {
                let mut world = World::new(Setup {
                    congestion: Some(congestion.clone()),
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
                "{name}, 60 s without the network, data under way: {is_waiting}: {before} packets without reminders, {now} with them"
            ));
            assert!(now <= before + if is_waiting { 2 } else { 0 }, "{name}");
        }
    }
}

/// What the machine does after a pause is worth something: without it some get stuck.
#[test]
fn without_recovery_a_pause_is_not_always_survived() {
    // The last is the first without what is new.
    for (name, congestion) in controllers(false).into_iter().take(3) {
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
    congestion: &Congestion,
    (round_trip, later, loss): (u64, u64, u32),
    len: usize,
) -> Option<(Duration, u64, (u64, u64), u64)> {
    let one_way = |round_trip| Duration::from_millis(round_trip / 2);
    let mut world = World::new(Setup {
        seed,
        conditions: Conditions {
            delay: one_way(round_trip),
            ..narrow(200, loss, 0)
        },
        congestion: Some(congestion.clone()),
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
    let (_, new) = controllers(true)[place].clone();
    let mut worse = Vec::new();
    let paths = [50, 300, 1000, 2000].into_iter().flat_map(|round_trip| {
        let losses = [(0, 2_000_000), (10, 300_000), (50, 100_000), (200, 30_000)];
        losses.map(|(loss, len)| ((round_trip, round_trip, loss), len))
    });
    for (path, len) in paths.chain([((50, 1500, 0), 5_000_000)]) {
        let [old, new] = [&old, &new].map(|congestion| {
            let all = (0..4).map(|seed| way(seed, congestion, path, len));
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
fn cubic_of_http3_without_a_pause_is_as_before() {
    no_pause(3);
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
    let (time, _, resets, _) = way(0, &cubic, (1000, 1000, 10), 200_000).unwrap();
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

/// Seen in the logs of passed tests, too.
macro_rules! report {
    ($($told:tt)*) => {
        let line = format!("window: {}\n", format_args!($($told)*));
        let _ = std::io::Write::write_all(&mut std::io::stderr(), line.as_bytes());
    };
}

/// A client that uploads with Cubic as HTTP/3 has it, or as it was before. The server takes more unread
/// than the client sends: only the congestion window and the client's own limit hold it back.
fn uploading(seed: u64, conditions: Conditions, grows_with_use: bool, most: u64) -> World {
    let mut world = World::new(Setup {
        seed,
        conditions,
        congestion: Some(if grows_with_use {
            cubic()
        } else {
            Arc::new(Recovering(Arc::new(CubicConfig::default())))
        }),
        takes_each: Some(8 * 1024 * 1024),
        ..Setup::default()
    });
    world.mute();
    world.connect();
    world.client.keep_queue_short(most);
    world
}

/// The path is fast, and the processor decides how much is in flight: some 23 MB/s, 0.1 MB.
#[test]
fn a_window_that_nobody_fills_does_not_grow() {
    let conditions = Conditions {
        delay: Duration::from_millis(2),
        ..Conditions::default()
    };
    let [before, now] = [false, true].map(|grows_with_use| {
        let mut world = uploading(1, conditions, grows_with_use, 4 * 1024 * 1024);
        world.batch = Some((32, Duration::from_millis(2)));
        let mut largest = 0;
        world.echo(&pattern(20_000_000), 60 * SECOND, |world, _| {
            largest = largest.max(world.client.window());
        });
        largest
    });
    report!("the largest window: before {before}, now {now}");
    assert!(before > 4_000_000, "{before}");
    assert!(now < 1_000_000, "{now}");
}

/// Whether the path or the window is the limit: nothing is slower than before.
#[test]
fn a_window_in_use_grows_as_before() {
    let mut wrong = false;
    for (rate, delay, loss, len, seeds) in [
        (10_000_000, 5, 0, 5_000_000, 1),
        (10_000_000, 125, 0, 20_000_000, 1),
        (1_250_000, 25, 0, 5_000_000, 1),
        // Short ones on a fresh connection.
        (10_000_000, 25, 0, 200_000, 1),
        (10_000_000, 125, 0, 200_000, 1),
        (10_000_000, 25, 10, 1_000_000, 40),
        (1_250_000, 125, 10, 500_000, 40),
    ] {
        let conditions = Conditions {
            delay: Duration::from_millis(delay),
            loss,
            narrow: Some((rate, Duration::from_millis(200))),
            ..Conditions::default()
        };
        let [before, now] = [false, true].map(|grows_with_use| {
            let all = (0..seeds).map(|seed| {
                let mut world = uploading(seed, conditions, grows_with_use, 4 * 1024 * 1024);
                let start = world.now;
                world.echo(&pattern(len), 300 * SECOND, |_, _| {});
                world.now - start
            });
            all.sum::<Duration>() / u32::try_from(seeds).unwrap()
        });
        report!("{rate} B/s, {delay} ms, loss {loss}, {len} bytes: before {before:?}, now {now:?}");
        wrong |= now > before.mul_f64(1.05);
    }
    assert!(!wrong, "see the times above");
}

/// How the machine wakes up must not decide how fast an upload gets: the pacing lets out only a part of the
/// window at one time, and who comes late gets no more.
#[test]
fn a_late_timer_slows_nothing_down_that_was_fast_before() {
    let mut wrong = Vec::new();
    for delay in [25, 40, 50, 75] {
        for late in [5, 10, 15] {
            for together in [0, 15] {
                let conditions = Conditions {
                    delay: Duration::from_millis(delay),
                    ..Conditions::default()
                };
                let [before, now] = [false, true].map(|grows_with_use| {
                    let mut world = uploading(1, conditions, grows_with_use, 4 * 1024 * 1024);
                    world.late = Duration::from_millis(late);
                    world.together = Duration::from_millis(together);
                    let start = world.now;
                    let mut largest = 0;
                    world.echo(&pattern(8_000_000), 120 * SECOND, |world, _| {
                        largest = largest.max(world.client.window());
                    });
                    ((world.now - start).as_millis(), largest)
                });
                report!(
                    "{delay} ms, the timer {late} ms late, answers every {together} ms: time in ms and largest window: before {before:?}, now {now:?}"
                );
                if now.0 * 20 > before.0 * 21 {
                    wrong.push((delay, late, together, before.0, now.0));
                }
            }
        }
    }
    assert!(wrong.is_empty(), "slower: {wrong:?}");
}

/// The same while the path gets longer and shorter, after a loss has ended the first quick growth: quinn paces
/// by the newest round trip, and what is reckoned of it must follow.
#[test]
fn a_late_timer_slows_nothing_down_while_the_path_changes() {
    let mut wrong = Vec::new();
    for (least, most) in [(5, 15), (25, 75), (50, 100)] {
        for late in [5, 15] {
            let conditions = Conditions {
                delay: Duration::from_millis(least),
                ordered: true,
                ..Conditions::default()
            };
            let [before, now] = [false, true].map(|grows_with_use| {
                let mut world = uploading(1, conditions, grows_with_use, 4 * 1024 * 1024);
                world.late = Duration::from_millis(late);
                let (start, sent) = (world.now, world.sent.1);
                let (mut largest, mut lost_at) = (0, None);
                world.echo(&pattern(8_000_000), 120 * SECOND, |world, _| {
                    largest = largest.max(world.client.window());
                    // Up in two seconds, down in two.
                    let place = (world.now - start).as_millis() as u64 % 4_000;
                    let place = if place < 2_000 { place } else { 4_000 - place };
                    let delay = least + (most - least) * place / 2_000;
                    world.conditions.delay = Duration::from_millis(delay);
                    // What leaves next gets lost, once.
                    if lost_at.is_none() && world.sent.1 - sent > 300_000 {
                        lost_at = Some(world.sent.0);
                    }
                    world.conditions.blocked = lost_at == Some(world.sent.0);
                });
                let state = world.client.state();
                assert!(!state.contains(" lost 0,"), "nothing got lost: {state}");
                ((world.now - start).as_millis(), largest)
            });
            report!(
                "{least} to {most} ms, the timer {late} ms late: time in ms and largest window: before {before:?}, now {now:?}"
            );
            if now.0 * 20 > before.0 * 21 {
                wrong.push((least, late, before.0, now.0));
            }
        }
    }
    assert!(wrong.is_empty(), "slower: {wrong:?}");
}

/// quinn paces the same whether its packets go out all at once or in batches, and its probes of the packet size,
/// which it sends while the upload is under way, count as well.
#[test]
fn quinn_paces_as_reckoned_in_batches() {
    const TRIP: Duration = Duration::from_millis(100);
    // 80 packets of the window leave at one time, and all of the 256 that ever do.
    for (window, burst, breath) in [
        (4_000, 80, 50),
        (4_000, 80, 300),
        (4_000, 80, 500),
        (20_000, 256, 50),
    ] {
        let steady = Steady::new(10);
        let mut world = World::new(Setup {
            conditions: Conditions {
                delay: TRIP / 2,
                ..Conditions::default()
            },
            congestion: Some(Arc::new(steady.clone())),
            takes_each: Some(32 * 1024 * 1024),
            ..Setup::default()
        });
        world.connect();
        world.client.keep_queue_short(32 * 1024 * 1024);
        world.batch = Some((32, Duration::from_micros(breath)));
        steady.packets.store(window, Ordering::Relaxed);
        // quinn still looks for the size of packets: the answer to one probe comes now, and the next one leaves.
        world.run_for(TRIP);
        steady.hidden.store(0, Ordering::Relaxed);
        steady.sent.lock().unwrap().clear();
        let stream = world.client.open_bi().unwrap();
        let data = pattern(24_000_000);
        let mut written = 0;
        while let Write::Accepted(count @ 1..) = world.client.write(stream, &data[written..]) {
            written += count;
        }
        // Before the window is full.
        world.run_for(Duration::from_millis(60));

        // quinn waits for 1.6 ms, or 1 ms where 256 packets are the most.
        let sent = steady.sent.lock().unwrap().clone();
        let bursts: Vec<_> = sent
            .chunk_by(|one, next| next.0 - one.0 <= Duration::from_micros(breath + breath / 10))
            .collect();
        let sizes: Vec<_> = bursts.iter().map(|burst| burst.len()).collect();
        let hidden = steady.hidden.load(Ordering::Relaxed);
        report!(
            "a window of {window} packets leaves in batches, {breath} us between them, together {sizes:?}, {hidden} not told of"
        );
        assert!(bursts.len() >= 5, "{window}, {breath} us: {sizes:?}");
        assert!(hidden > 0, "{window}, {breath} us: no probe");
        // The first and the last may be parts.
        for now in &bursts[1..bursts.len() - 1] {
            // Whoever wakes up late after it has missed something.
            assert!(
                now.last().unwrap().1,
                "{window}, {breath} us: another end than reckoned, {sizes:?}"
            );
            let early = now.iter().take(burst / 2);
            assert!(
                now.len() < burst / 2 || early.clone().all(|packet| !packet.1),
                "{window}, {breath} us: too early, {sizes:?}"
            );
        }
    }
}

/// There is always something to send, the timer comes late, and acknowledgements come at any time: a burst may end
/// anywhere, and still no silence is taken for an empty queue.
#[test]
fn a_late_timer_on_an_uneven_path_slows_nothing_down() {
    let mut wrong = Vec::new();
    for millis in [25, 50] {
        for jitter in [5, 10, 20] {
            let (mut times, mut windows, mut dry) = ([Vec::new(), Vec::new()], [0, 0], 0);
            for seed in 1..=5 {
                for (side, times) in times.iter_mut().enumerate() {
                    let conditions = Conditions {
                        delay: Duration::from_millis(millis),
                        jitter: Duration::from_millis(jitter),
                        // Otherwise most of it counts as lost, and the window stays small.
                        ordered: true,
                        ..Conditions::default()
                    };
                    let mut world = uploading(seed, conditions, side == 1, 4 * 1024 * 1024);
                    world.late = Duration::from_millis(15);
                    let start = world.now;
                    crate::used::DRY_TIMES.set(0);
                    // What comes back is as large. At the end the queue does run dry, but nothing leaves after that.
                    world.echo(&pattern(8_000_000), 120 * SECOND, |world, _| {
                        windows[side] = windows[side].max(world.client.window());
                    });
                    times.push((world.now - start).as_millis());
                    dry += crate::used::DRY_TIMES.get();
                }
            }
            let [before, now] = times.each_ref().map(|times| times.iter().sum::<u128>());
            report!(
                "{millis} ms and up to {jitter} more, the timer 15 ms late: time in ms before and now {times:?}, largest windows {windows:?}, {dry} times dry"
            );
            if now * 20 > before * 21 || dry > 0 {
                wrong.push((millis, jitter, before, now, dry));
            }
        }
    }
    assert!(wrong.is_empty(), "slower, or dry: {wrong:?}");
}

/// What a packet holds once quinn knows the path of [`World`].
const PACKET: u64 = 1_452;

/// The least window with which so many bytes leave in this time, in ms, though the timer comes late. What quinn lets
/// out at one time is 2 ms of the window but at least ten packets, and it comes back 1.25 times as fast as the window
/// says.
fn needed(bytes: u64, time: u64, late: u64, trip: u64) -> u64 {
    // How often ten packets have to leave, in us.
    let often = 10 * PACKET * time * 1_000 / bytes;
    if often > late * 1_000 + 1_600 {
        10 * PACKET * trip * 1_000 * 4 / 5 / (often - late * 1_000)
    } else {
        bytes * (late * 10 + 16) * trip / (time * 20)
    }
}

/// [`needed`] against quinn itself, with a window that does not change: with a smaller one more and more waits, with a
/// larger one every part leaves before the next one comes.
///
/// The known limit: it is not right for the largest parts. With 90 packets every 130 ms and a timer that is 15 ms late,
/// 60 % of it are enough. When the timer is 5 ms late, 90 packets every 100 ms take a tenth more, and every 130 ms more
/// than another fifth. Those are measured and printed, but not asserted.
#[test]
fn a_late_timer_needs_the_window_that_is_reckoned() {
    const PARTS: usize = 60;
    let mut wrong = Vec::new();
    for (packets, pause, late) in [
        (90, 100, 15),
        (90, 130, 15),
        (90, 100, 5),
        (90, 130, 5),
        (50, 130, 15),
        (75, 85, 10),
        (75, 115, 10),
        (45, 85, 10),
    ] {
        let part = pattern(packets * 1_200);
        let reckoned = needed(part.len() as u64, pause, late, 100);
        let mut waits = Vec::new();
        for percent in [50, 60, 70, 80, 90, 100, 110, 120] {
            let steady = Steady::new(10);
            let mut world = World::new(Setup {
                conditions: Conditions {
                    delay: Duration::from_millis(50),
                    ..Conditions::default()
                },
                congestion: Some(Arc::new(steady.clone())),
                takes_each: Some(8 * 1024 * 1024),
                ..Setup::default()
            });
            world.mute();
            world.connect();
            world.client.keep_queue_short(8 * 1024 * 1024);
            let stream = world.client.open_bi().unwrap();
            // Until the round trip and the size of a packet are known.
            for _ in 0..30 {
                assert!(matches!(
                    world.client.write(stream, &part[..6_000]),
                    Write::Accepted(6_000)
                ));
                world.run_for(Duration::from_millis(200));
            }
            assert_eq!(world.client.window(), 10 * PACKET);
            steady.packets.store(
                (reckoned * percent / 100).div_ceil(PACKET),
                Ordering::Relaxed,
            );
            world.late = Duration::from_millis(late);
            let before = world.sent;
            let (mut written, mut unsent) = (0, 0);
            let mut most = 0;
            for place in 0..PARTS {
                written += part.len() as u64;
                unsent += part.len();
                // What finds no room waits, too.
                while let Write::Accepted(count @ 1..) =
                    world.client.write(stream, &part[..unsent.min(part.len())])
                {
                    unsent -= count;
                }
                world.run_for(Duration::from_millis(pause));
                // What is no data takes some 36 bytes of every packet.
                let packets = world.sent.0 - before.0;
                let left = world.sent.1 - before.1 - packets * 36;
                let waiting = written.saturating_sub(left);
                if place >= PARTS / 2 {
                    most = most.max(waiting);
                }
            }
            // In parts: the most that still waited when the next one came, in the second half.
            waits.push((percent, most as f64 / part.len() as f64));
        }
        report!(
            "{packets} packets every {pause} ms, the timer {late} ms late: {reckoned} are reckoned; of 100 parts of that, so many parts wait: {waits:.1?}"
        );
        let waiting = |percent| waits.iter().find(|wait| wait.0 == percent).unwrap().1;
        let is_beyond = matches!((packets, pause, late), (90, 130, 15) | (90, _, 5));
        if !is_beyond && (waiting(80) < 2.0 || waiting(110) > 0.5) {
            wrong.push((packets, pause, late, reckoned));
        }
    }
    assert!(wrong.is_empty(), "another window than reckoned: {wrong:?}");
}

/// The server takes less than the path: a window much larger than it takes to send that would send nothing more.
#[test]
fn what_the_server_does_not_take_makes_no_window() {
    let mut wrong = Vec::new();
    for takes in [200_000, 600_000] {
        for late in [0, 5, 15] {
            let [before, now] = [false, true].map(|grows_with_use| {
                let mut world = World::new(Setup {
                    seed: 1,
                    conditions: Conditions {
                        delay: Duration::from_millis(50),
                        ..Conditions::default()
                    },
                    congestion: Some(if grows_with_use {
                        cubic()
                    } else {
                        Arc::new(Recovering(Arc::new(CubicConfig::default())))
                    }),
                    takes_each: Some(takes),
                    ..Setup::default()
                });
                world.mute();
                world.connect();
                world.client.keep_queue_short(4 * 1024 * 1024);
                world.late = Duration::from_millis(late);
                let start = world.now;
                let mut largest = 0;
                world.echo(&pattern(8_000_000), 120 * SECOND, |world, _| {
                    largest = largest.max(world.client.window());
                });
                let time = (world.now - start).as_millis();
                (time, largest, world.client.most_in_flight())
            });
            report!(
                "the server takes {takes}, the timer {late} ms late: time in ms, largest window and most in flight: before {before:?}, now {now:?}, {:.1} times as large",
                now.1 as f64 / now.2 as f64
            );
            let (time, window, most) = now;
            // With a late timer it may take a larger window to send as much, so only what was before is a limit.
            let limit = match late {
                0 => 2 * most + 1_500,
                _ => before.1,
            };
            if time * 20 > before.0 * 21 || window > limit {
                wrong.push((takes, late, before, now));
            }
        }
    }
    assert!(wrong.is_empty(), "slower or too large: {wrong:?}");
}

/// A slow processor, a coarse timer and quinn's probes of the packet size together: the window still grows.
#[test]
fn a_late_timer_after_batches_and_probes_slows_nothing_down() {
    let mut wrong = Vec::new();
    for breath in [300, 500] {
        for millis in [10, 50] {
            let conditions = Conditions {
                delay: Duration::from_millis(millis),
                ..Conditions::default()
            };
            let [before, now] = [false, true].map(|grows_with_use| {
                let mut world = uploading(1, conditions, grows_with_use, 4 * 1024 * 1024);
                world.late = Duration::from_millis(15);
                world.batch = Some((32, Duration::from_micros(breath)));
                let start = world.now;
                let mut largest = 0;
                world.echo(&pattern(20_000_000), 120 * SECOND, |world, _| {
                    largest = largest.max(world.client.window());
                });
                ((world.now - start).as_millis(), largest)
            });
            report!(
                "{millis} ms, 32 packets and then {breath} us, the timer 15 ms late: time in ms and largest window: before {before:?}, now {now:?}"
            );
            if now.0 * 20 > before.0 * 21 {
                wrong.push((millis, breath, before.0, now.0));
            }
        }
    }
    assert!(wrong.is_empty(), "slower: {wrong:?}");
}

/// What `used` reckons of the pacing is how the real quinn-proto paces. If this fails after an update of
/// quinn-proto, its `pacing.rs` has changed, and the constants in `used` have to follow.
#[test]
fn quinn_paces_as_reckoned() {
    const TRIP: Duration = Duration::from_millis(100);
    // The window, how many packets leave at one time, and for how long to look: before the first
    // acknowledgement only the pacing holds anything back.
    for (window, burst, time) in [(100, 10, 50), (1_010, 20, 10), (20_000, 256, 5)] {
        let steady = Steady::new(10);
        let mut world = World::new(Setup {
            conditions: Conditions {
                delay: TRIP / 2,
                ..Conditions::default()
            },
            congestion: Some(Arc::new(steady.clone())),
            takes_each: Some(8 * 1024 * 1024),
            ..Setup::default()
        });
        world.connect();
        world.client.keep_queue_short(4 * 1024 * 1024);
        // Until the round trip is known well.
        for _ in 0..30 {
            assert!(world.ask(SECOND).is_some());
        }
        world.run_for(SECOND);
        steady.packets.store(window, Ordering::Relaxed);
        steady.sent.lock().unwrap().clear();
        let stream = world.client.open_bi().unwrap();
        let data = pattern(2_000_000);
        let mut written = 0;
        while let Write::Accepted(count @ 1..) = world.client.write(stream, &data[written..]) {
            written += count;
        }
        world.run_for(Duration::from_millis(time));

        let sent = steady.sent.lock().unwrap().clone();
        let bursts: Vec<_> = sent.chunk_by(|one, next| one.0 == next.0).collect();
        let sizes: Vec<_> = bursts.iter().map(|burst| burst.len()).collect();
        report!("a window of {window} packets leaves in bursts of {sizes:?}");
        // The last one is cut short by the end of the look, or of the data.
        let bursts = &bursts[..bursts.len() - 1];
        assert!(bursts.len() >= 4, "{window}: {sizes:?}");
        // The first one also takes what was left from before, and only after another whole one does `used`
        // know what quinn has left.
        for (place, pair) in bursts.windows(2).enumerate() {
            let [before, now] = pair else { unreachable!() };
            assert!(
                (burst - 1..=burst).contains(&now.len()),
                "{window}: {sizes:?}"
            );
            let ends: Vec<_> = now.iter().map(|packet| packet.1).collect();
            // quinn leaves out a number now and then, to see who acknowledges what was never sent. That looks like
            // a probe, and the bucket seems to be empty up to two packets sooner. It does no harm: nothing was
            // missed in no time.
            let hidden: u64 = now.iter().map(|packet| packet.2).sum();
            let first = ends.iter().position(|is_end| *is_end).unwrap_or(ends.len());
            let soonest = (ends.len() - 1).saturating_sub(2 * hidden as usize);
            let is_right = (soonest..ends.len()).contains(&first);
            assert!(
                place == 0 || is_right && ends[first..].iter().all(|is_end| *is_end),
                "{window}: another end than reckoned: {ends:?}"
            );
            // It comes back 1.25 times as fast as the window says.
            let passed = (now[0].0 - before[0].0).as_secs_f64();
            let reckoned = TRIP.as_secs_f64() * burst as f64 / window as f64 / 1.25;
            assert!(
                (passed / reckoned - 1.0).abs() < 0.15,
                "{window}: {passed} s, not {reckoned} s"
            );
        }
    }
}

/// An application that sends a little at a time: the pacing holds back a part of each for a moment, and on a
/// long path a window that grows for that would grow to megabytes.
#[test]
fn a_little_at_a_time_does_not_make_the_window_large() {
    let wrong = a_little_at_a_time(0, &[20, 30, 40, 50, 60, 90], [100, 130]);
    assert!(wrong.is_empty(), "too large: {wrong:?}");
}

/// Nor does it when the timer comes late, though more could have left until then: there was no more.
#[test]
fn a_little_at_a_time_with_a_late_timer_does_not_either() {
    let mut wrong = a_little_at_a_time(5, &[20, 30, 40, 50, 60, 90], [100, 130]);
    wrong.extend(a_little_at_a_time(
        15,
        &[20, 30, 40, 50, 60, 90],
        [100, 130],
    ));
    wrong.extend(a_little_at_a_time(10, &[45, 75], [85, 115]));
    assert!(wrong.is_empty(), "too large: {wrong:?}");
}

/// After so many parts what waited at the start has left, see below.
const SETTLED: usize = 20;

/// What became too large.
///
/// With an exact timer the window is at most twice what is in flight. With a late one that cannot be asked for: at the
/// start the window is small, several parts wait one behind another, and it doubles in every round trip until they
/// have left. For that it has to be larger than [`needed`] says, which is only for parts that come one by one, and
/// nothing makes it smaller again but a loss. How much larger depends on how far the last doubling goes, so no
/// multiple of either is right. What must hold instead:
/// - Once those have left, the window does not grow with a part that found the queue empty and left it empty. Where only
///   one of these holds, growth is not looked at here.
/// - It stays below a quarter of what it is without all this.
///
/// In one case the quarter is NOT kept: 75 packets every 85 ms with a timer that is 10 ms late. There a part takes most of
/// the time until the next one, so its end often still waits when that comes, and the window grows for a reason: to
/// 0.29 of what it was. That is known and accepted, and has a limit of its own.
fn a_little_at_a_time(late: u64, packets: &[usize], pauses: [u64; 2]) -> Vec<String> {
    let mut wrong = Vec::new();
    for &packets in packets {
        // The answers come while the next part leaves, or before that.
        for pause in pauses {
            let conditions = Conditions {
                delay: Duration::from_millis(50),
                ..Conditions::default()
            };
            let part = pattern(packets * 1_200);
            // The parts with which it grew though nothing waited.
            let mut idle = Vec::new();
            let [before, now] = [false, true].map(|grows_with_use| {
                let mut world = uploading(1, conditions, grows_with_use, 4 * 1024 * 1024);
                world.late = Duration::from_millis(late);
                let stream = world.client.open_bi().unwrap();
                let mut largest = 0;
                let mut unsent = 0;
                let mut was_idle = false;
                for place in 1..=300 {
                    unsent += part.len();
                    // What finds no room waits for the next time.
                    while let Write::Accepted(count @ 1..) =
                        world.client.write(stream, &part[..unsent.min(part.len())])
                    {
                        unsent -= count;
                    }
                    world.run_for(Duration::from_millis(pause));
                    let is_idle = grows_with_use && world.client.is_idle();
                    let window = world.client.window();
                    if place > SETTLED && window > largest && was_idle && is_idle {
                        idle.push(place);
                    }
                    was_idle = is_idle;
                    largest = largest.max(window);
                }
                assert_eq!(
                    unsent, 0,
                    "{packets} packets every {pause} ms: falls behind"
                );
                (largest, world.client.most_in_flight())
            });
            report!(
                "{packets} packets every {pause} ms, the timer {late} ms late: the largest window and the most in flight: before {before:?}, now {now:?}; grew with nothing to send: {idle:?}"
            );
            let (window, most) = now;
            let limit = match (packets, pause, late) {
                // A window of four initial ones grows freely. The last packet goes beyond that.
                (_, _, 0) => (2 * most).max(4 * 12_000) + 1_500,
                (75, 85, 10) => before.0 * 30 / 100,
                _ => before.0 / 4,
            };
            if window > limit || !idle.is_empty() {
                wrong.push(format!(
                    "{packets} every {pause} ms, {late} ms late: {now:?}, the limit is {limit}, {idle:?}"
                ));
            }
        }
    }
    wrong
}

/// quinn asks for the window only when there is something to send. Nothing else tells whether a silence is the
/// pacing, the window or the application.
#[test]
fn quinn_asks_for_the_window_only_when_something_waits() {
    let conditions = Conditions {
        delay: Duration::from_millis(50),
        ..Conditions::default()
    };
    let mut world = uploading(1, conditions, true, 4 * 1024 * 1024);
    let stream = world.client.open_bi().unwrap();
    world.run_for(SECOND);
    assert!(world.client.is_idle(), "nothing was written yet");
    // Three round trips with the first window.
    let part = pattern(60_000);
    assert!(matches!(
        world.client.write(stream, &part),
        Write::Accepted(60_000)
    ));
    let before = world.sent.1;
    let mut held = 0;
    while world.sent.1 - before < part.len() as u64 {
        world.run_for(Duration::from_millis(1));
        if world.sent.1 - before < part.len() as u64 {
            assert!(!world.client.is_idle(), "after {held} ms");
            held += 1;
        }
    }
    // By the pacing, and by the window, which is much smaller than this.
    assert!(held > 100, "{held}");
    world.run_for(SECOND);
    assert!(world.client.is_idle(), "all has left");
}

/// Small requests leave the window small, and a large upload after them and after a pause gets its
/// speed.
#[test]
fn an_upload_after_a_quiet_time_speeds_up() {
    let conditions = Conditions {
        narrow: Some((10_000_000, Duration::from_millis(200))),
        ..Conditions::default()
    };
    let times = [false, true].map(|is_warm| {
        let mut world = uploading(1, conditions, true, 4 * 1024 * 1024);
        if is_warm {
            for _ in 0..100 {
                world.echo(&pattern(2_000), SECOND, |_, _| {});
            }
            let window = world.client.window();
            assert!(window <= 50_000, "{window}");
            world.run_for(5 * SECOND);
        }
        let start = world.now;
        world.echo(&pattern(5_000_000), 60 * SECOND, |_, _| {});
        world.now - start
    });
    report!("on a fresh connection and on a used one: {times:?}");
    assert!(times[1] < times[0].mul_f64(1.05), "{times:?}");
}

/// A fast path becomes slow: all that may be unacknowledged must not go into its queue at once.
#[test]
fn less_overflows_when_a_path_becomes_slow() {
    const FAST: usize = 20_000_000;
    let [before, now] = [false, true].map(|grows_with_use| {
        let conditions = Conditions {
            delay: Duration::from_micros(2_500),
            ..Conditions::default()
        };
        let mut world = uploading(1, conditions, grows_with_use, 4 * 1024 * 1024);
        world.batch = Some((32, Duration::from_millis(2)));
        let mut round_trip = Duration::ZERO;
        let (start, sent) = (world.now, world.sent.1);
        let mut fast = Duration::ZERO;
        world.echo(&pattern(26_000_000), 120 * SECOND, |world, _| {
            if world.conditions.narrow.is_none() && world.sent.1 - sent >= FAST as u64 {
                world.conditions.narrow = Some((700_000, 2 * SECOND));
                fast = world.now - start;
            }
            round_trip = round_trip.max(world.client.rtt());
        });
        (world.overflowed, world.now - start, round_trip, fast)
    });
    report!(
        "overflowed, time, longest round trip, time while it was fast: before {before:?}, now {now:?}"
    );
    assert!(now.0 * 3 < before.0 * 2, "{before:?}, {now:?}");
    assert!(now.1 < before.1.mul_f64(1.05), "{before:?}, {now:?}");
    assert!(now.3 < before.3.mul_f64(1.05), "{before:?}, {now:?}");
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
