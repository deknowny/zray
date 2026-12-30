//! What strangers send to a VLESS server, the file with its users and requests to change them.
#![no_main]

use std::time::{Duration, Instant};

use libfuzzer_sys::fuzz_target;
use rock::sha2::sha256;
use zray_machine::{Duplex, Pipe};
use zray_server::control::Command;
use zray_server::datagrams;
use zray_server::mux::Reader;
use zray_server::request::{Order, Refusal, read_order, read_user};
use zray_server::sessions::{Ask, Limits, Patience, Sessions};
use zray_server::users::{Origin, User, UserId, Users};

type Outcome = Result<Option<(UserId, Order)>, Refusal>;

/// Reads what is there, and what is left behind the request.
fn read(from: &mut Pipe, user: &mut Option<UserId>) -> Outcome {
    if user.is_none() {
        *user = read_user(from)?;
    }
    let Some(user) = *user else {
        return Ok(None);
    };
    Ok(read_order(from)?.map(|order| (user, order)))
}

fuzz_target!(|data: &[u8]| {
    let mut whole = Pipe::default();
    whole.push_slice(data);
    let expected = read(&mut whole, &mut None);

    // The same bytes one by one mean the same.
    let (mut pieces, mut user, mut outcome) = (Pipe::default(), None, Ok(None));
    let mut taken = 0;
    for byte in data {
        if outcome != Ok(None) {
            break;
        }
        pieces.push_slice(&[*byte]);
        taken += 1;
        outcome = read(&mut pieces, &mut user);
    }
    assert_eq!(outcome, expected);
    if let Ok(Some(_)) = outcome {
        // Not a byte behind the request is touched.
        assert!(pieces.is_empty());
        assert_eq!(whole.len(), data.len() - taken);
    }

    // Whatever is said in it, a Mux connection holds no more than it may and does not stop for good.
    let limits = Limits {
        sessions: 3,
        from_session: 300,
        together: 500,
    };
    let patience = Patience {
        stuck: Duration::from_secs(1),
        idle: Duration::from_secs(9),
        idle_udp: Duration::from_secs(5),
        after_client: Duration::from_secs(1),
    };
    let mut sessions = Sessions::new(limits, patience);
    let mut stream = Duplex::default();
    // It comes in pieces: the first byte says how long they are.
    let size = usize::from(data.first().copied().unwrap_or(0)) + 1;
    let mut pieces = data.chunks(size);
    let (mut now, mut rounds) = (Instant::now(), 0);
    loop {
        match pieces.next() {
            Some(piece) if stream.up.room() >= piece.len() => stream.up.push_slice(piece),
            Some(_) => break,
            None => stream.up.finish(),
        }
        if sessions.advance(now, &mut stream).is_err() {
            break;
        }
        assert!(sessions.held() <= limits.together && sessions.len() <= limits.sessions);
        while let Some(ask) = sessions.next_ask() {
            // Every other session has a target that takes something.
            if let Ask::Open { key, target, .. } = ask
                && target.port % 2 == 0
                && let Some(pipe) = sessions.stream(key)
            {
                pipe.skip(100);
                sessions.opened(now, key);
            }
        }
        stream.down.skip(usize::MAX);
        if stream.down.is_ended() {
            break;
        }
        for key in sessions.turns(&stream) {
            while sessions.datagram(key).is_some() {}
        }
        now = sessions.wake_at().map_or(now, |at| at.max(now));
        rounds += 1;
        assert!(rounds <= 100 + 2 * data.len());
    }

    let mut from = Pipe::default();
    from.push_slice(data);
    let mut datagrams = datagrams::Reader::default();
    while datagrams.next(&mut from).is_some() {}

    if let Err(fault) = Command::parse(data) {
        assert!(fault.reply().ends_with("}\n"));
    }

    let mut from = Pipe::default();
    from.push_slice(data);
    from.finish();
    let mut reader = Reader::default();
    while let Ok(Some(frame)) = reader.frame(&mut from) {
        // An odd session is read as a stream.
        while reader.expects_data() {
            let read = if frame.session % 2 == 0 {
                reader.datagram(&mut from)
            } else {
                reader.data(&mut from, 7)
            };
            if read.is_err() {
                return;
            }
        }
    }

    check_list(data);
    // Nobody finds the sum of a file by chance, so here is a right one for whatever stands before it.
    let mut users = Users::default();
    let email = String::from_utf8_lossy(data);
    let id = "3f9d2b61-7c05-4e8a-b1d4-6a7e90c2f358";
    if let Ok(user) = User::new(&email, id) {
        users.add(vec![user]).unwrap();
        check_list(users.snapshot().save("in").as_bytes());
    }
    let sum: String = sha256(data)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    check_list(&[data, b"sha256 ", sum.as_bytes(), b"\n"].concat());
});

/// The list in a file that is taken for undamaged can be written and read again.
fn check_list(file: &[u8]) {
    if let Ok((users, Origin::Loaded)) = Users::load("in", [], Some(file)) {
        // The file may spell the same list in another way, so the lists are compared.
        let file = users.snapshot().save("in");
        let (again, origin) = Users::load("in", [], Some(file.as_bytes())).unwrap();
        assert_eq!(origin, Origin::Loaded);
        assert_eq!(again.snapshot().save("in"), file);
    }
}
