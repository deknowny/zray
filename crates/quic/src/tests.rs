//! The client against a server over bad networks, in virtual time.

use std::time::{Duration, Instant};

use bytes::BytesMut;
use zray_machine::{PortRange, Reason, Stage};

use crate::Event;
use crate::testing::{Conditions, Setup, World, numbered, pattern};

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
