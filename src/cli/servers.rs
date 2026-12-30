//! The servers of a file of links behind one [`Outbound`]: when the one in use does not answer, the
//! next one that does takes its place.

use std::fmt::Debug;
use std::future::{Future, poll_fn};
use std::pin::pin;
use std::sync::Arc;
use std::task::Poll;
use std::time::{Duration, Instant};

use tokio::sync::{Mutex, MutexGuard, watch};
use zray_outbound::{
    BoxFuture, BoxStream, DialError, Opening, Outbound, Reason, Stage, Target, UdpSession,
};

use crate::client::HANDSHAKES;

/// How long the server in use may take before others are asked as well.
const PATIENCE: Duration = Duration::from_secs(8);
/// How long the one in use may take while another is known to answer.
const HEAD_START: Duration = Duration::from_secs(1);
/// How long the one in use stays the first to be asked after another answered in its place. When
/// the network comes back, TCP repeats an old try later than a young one, up to 8 s later.
const GRACE: Duration = Duration::from_secs(8);
/// How long nobody may have asked before the silence of the one in use begins anew: it may have
/// come back meanwhile, and what is silent now may be the network.
const FORGET: Duration = Duration::from_secs(30);
/// Who is silent every one of so many times, each forgotten before the next, is not coming back.
const SPELLS: u32 = 3;
/// How long another server is alone before the next one is asked beside it.
const NEXT_AFTER: Duration = Duration::from_secs(1);
/// Servers asked in one search. Without a network nobody answers, and a long list would mean a
/// crowd of connections every time. The next search goes on where this one ended.
const MOST: usize = 4;

/// A server and what is known of its link.
#[derive(Debug)]
pub(super) struct Server {
    /// The number of the link in the file.
    pub number: usize,
    pub outbound: Arc<dyn Outbound>,
    /// An opened UDP session means that the server was there. Shadowsocks only opens a socket of
    /// ours, which works without a network too.
    pub answers_udp: bool,
}

/// A server that answers while the one in use is silent. It takes over unless that one answers
/// within [`GRACE`].
#[derive(Clone, Copy, Debug)]
struct Spare {
    place: usize,
    /// The one in use is silent since then.
    since: tokio::time::Instant,
    /// The last answer in its place.
    last: tokio::time::Instant,
    /// How many times it was found silent, see [`SPELLS`].
    spells: u32,
}

#[derive(Clone, Copy, Debug)]
struct Choice {
    /// The server in use.
    current: usize,
    spare: Option<Spare>,
}

impl Choice {
    /// The server to ask instead of the one at `place`.
    fn instead_of(&self, place: usize) -> Option<usize> {
        if self.current == place {
            self.spare.map(|spare| spare.place)
        } else {
            Some(self.current)
        }
    }
}

/// Servers in the order to try.
///
/// The one that answered stays in use until it falls silent itself. An answer is an opened
/// connection: most protocols do not tell whether the server knows the user until data flows.
#[derive(Debug)]
pub(super) struct Servers {
    list: Vec<Server>,
    choice: watch::Sender<Choice>,
    /// Held by the one request that looks for another server; the others wait for what it finds.
    /// Inside: how many places after the current one the search begins.
    search: Mutex<usize>,
}

#[derive(Clone, Copy)]
enum Wanted<'a> {
    Tcp(&'a Target),
    Udp(&'a Target, [u8; 8]),
}

enum Opened {
    Tcp(BoxStream),
    Udp(UdpSession),
}

type Answer = Result<Opened, DialError>;

/// What another server answered.
struct Found<'a> {
    place: usize,
    opened: Opened,
    /// Whoever searches next must know of this one already.
    _search: Option<MutexGuard<'a, usize>>,
}

/// Another server may do better.
const fn is_the_servers(error: &DialError) -> bool {
    match error.reason {
        Reason::Local
        | Reason::Unread
        | Reason::NoRoom
        | Reason::Unsupported
        | Reason::Unverified => false,
        Reason::Auth => true,
        _ => !matches!(error.stage, Stage::Proxy | Stage::Target),
    }
}

fn nobody() -> DialError {
    DialError::new(Stage::Connect, Reason::Timeout, "no server answers")
}

impl Servers {
    /// `list` is not empty.
    pub fn new(list: Vec<Server>) -> Self {
        Self {
            list,
            choice: watch::Sender::new(Choice {
                current: 0,
                spare: None,
            }),
            search: Mutex::new(0),
        }
    }

    /// An opening at this server tells that it is there.
    fn tells(&self, place: usize, wanted: Wanted<'_>) -> bool {
        matches!(wanted, Wanted::Tcp(_)) || self.list[place].answers_udp
    }

    async fn ask(&self, place: usize, wanted: Wanted<'_>, opening: &Opening) -> Answer {
        let outbound = &self.list[place].outbound;
        match wanted {
            Wanted::Tcp(target) => outbound.connect_tcp(target, opening).await.map(Opened::Tcp),
            Wanted::Udp(first, resume) => {
                let opened = outbound.open_udp(first, resume, opening).await;
                opened.map(Opened::Udp)
            }
        }
    }

    async fn ask_anew(&self, place: usize, wanted: Wanted<'_>, deadline: Instant) -> Answer {
        let opening = Opening::silent(deadline, HANDSHAKES);
        self.ask(place, wanted, &opening).await
    }

    async fn open(&self, wanted: Wanted<'_>, opening: &Opening) -> Answer {
        let mut choice = self.choice.subscribe();
        let begun = tokio::time::Instant::now();
        let now = *choice.borrow_and_update();
        let place = now.current;
        let known = |choice: Choice| {
            let other = choice.instead_of(place);
            other.filter(|&other| self.tells(other, wanted))
        };
        let mut spare = known(now);
        let mut own = pin!(async {
            let answer = self.ask(place, wanted, opening).await;
            if answer.is_ok() && self.tells(place, wanted) {
                self.choice.send_if_modified(|choice| {
                    choice.current == place && choice.spare.take().is_some()
                });
            }
            answer
        });
        if self.list.len() == 1 {
            return own.await;
        }
        let mut failure = None;
        loop {
            let patience = if spare.is_some() {
                HEAD_START
            } else {
                PATIENCE
            };
            tokio::select! {
                biased;
                answer = &mut own => match answer {
                    Err(error) if is_the_servers(&error) => {
                        failure = Some(error);
                        break;
                    }
                    answer => return answer,
                },
                // Somebody found another one: no need to wait as long as they did.
                _ = choice.changed() => spare = known(*choice.borrow_and_update()),
                () = tokio::time::sleep_until(begun + patience) => break,
            }
        }
        let mut other = pin!(async {
            if let Some(spare) = spare {
                let asking = self.ask_anew(spare, wanted, opening.deadline);
                if let Ok(Ok(opened)) = tokio::time::timeout(NEXT_AFTER, asking).await {
                    return Ok(Found {
                        place: spare,
                        opened,
                        _search: None,
                    });
                }
            }
            self.elsewhere(place, choice, wanted, opening.deadline)
                .await
        });
        if failure.is_none() {
            // It is still waited for: when the network was away, it comes back with it.
            tokio::select! {
                biased;
                answer = &mut own => match answer {
                    Err(error) if is_the_servers(&error) => failure = Some(error),
                    answer => return answer,
                },
                answer = &mut other => return match answer {
                    Ok(found) => {
                        self.found(place, found.place, begun, false);
                        Ok(found.opened)
                    }
                    Err(_) => own.await,
                },
            }
        }
        if let Some(error) = &failure
            && !(0..self.list.len()).any(|other| other != place && self.tells(other, wanted))
        {
            return Err(error.clone());
        }
        match other.await {
            Ok(found) => {
                let is_silent = failure.is_none_or(|error| error.reason == Reason::Timeout);
                self.found(place, found.place, begun, !is_silent);
                Ok(found.opened)
            }
            // What was wrong with the server in use says more than what was wrong with the others.
            Err(error) => Err(failure.unwrap_or(error)),
        }
    }

    /// The server at `found` answered a request that came at `begun` instead of the one in use at
    /// `place`.
    fn found(&self, place: usize, found: usize, begun: tokio::time::Instant, has_failed: bool) {
        self.choice.send_if_modified(|choice| {
            if choice.current != place {
                return false; // Somebody else has decided already.
            }
            let now = tokio::time::Instant::now();
            let before = choice.spare;
            let (since, spells) = match before {
                Some(spare) if begun.duration_since(spare.last) < FORGET => {
                    (spare.since, spare.spells)
                }
                Some(spare) => (now, spare.spells + 1),
                None => (now, 1),
            };
            if has_failed || spells >= SPELLS || now.duration_since(since) >= GRACE {
                let (old, new) = (self.list[place].number, self.list[found].number);
                eprintln!("zray: link {old} does not answer, link {new} is used now");
                *choice = Choice {
                    current: found,
                    spare: None,
                };
                return true;
            }
            // It is the silence of the one in use that counts, whoever answers instead.
            choice.spare = Some(Spare {
                place: found,
                since,
                last: now,
                spells,
            });
            before.is_none_or(|before| before.place != found)
        });
    }

    /// Opens through another server than the one at `place`: the one somebody found meanwhile, or
    /// the first that answers. Ends with an error when there is nobody to ask, but waits for what
    /// others find while the server in use is waited for as well.
    async fn elsewhere(
        &self,
        place: usize,
        mut choice: watch::Receiver<Choice>,
        wanted: Wanted<'_>,
        deadline: Instant,
    ) -> Result<Found<'_>, DialError> {
        let count = self.list.len();
        let others: Vec<_> = (1..count)
            .map(|step| (place + step) % count)
            .filter(|&other| self.tells(other, wanted))
            .collect();
        let mut begin = loop {
            tokio::select! {
                biased;
                // The sender lives as long as `self`.
                _ = choice.changed() => {
                    let found = choice.borrow_and_update().instead_of(place);
                    if let Some(found) = found.filter(|&found| self.tells(found, wanted)) {
                        let opened = self.ask_anew(found, wanted, deadline).await?;
                        return Ok(Found {
                            place: found,
                            opened,
                            _search: None,
                        });
                    }
                }
                begin = self.search.lock(), if !others.is_empty() => break begin,
                () = tokio::time::sleep_until(deadline.into()) => return Err(nobody()),
            }
        };
        let first = *begin;
        let mut waiting =
            (0..others.len().min(MOST)).map(|step| others[(first + step) % others.len()]);
        let mut running = Vec::new();
        let mut next_at = Box::pin(tokio::time::sleep(Duration::ZERO));
        let mut failure = None;
        loop {
            let event = poll_fn(|cx| {
                for index in 0..running.len() {
                    let (_, asking): &mut (usize, BoxFuture<'_, Answer>) = &mut running[index];
                    if let Poll::Ready(answer) = asking.as_mut().poll(cx) {
                        let (place, _) = running.swap_remove(index);
                        return Poll::Ready(Some((place, answer)));
                    }
                }
                if waiting.len() > 0 && next_at.as_mut().poll(cx).is_ready() {
                    return Poll::Ready(None);
                }
                Poll::Pending
            })
            .await;
            match event {
                Some((found, Ok(opened))) => {
                    *begin = 0;
                    return Ok(Found {
                        place: found,
                        opened,
                        _search: Some(begin),
                    });
                }
                Some((_, Err(error))) => failure = Some(error),
                None => {}
            }
            if let Some(next) = waiting.next() {
                *begin = (*begin + 1) % others.len();
                running.push((next, Box::pin(self.ask_anew(next, wanted, deadline))));
                next_at
                    .as_mut()
                    .reset(tokio::time::Instant::now() + NEXT_AFTER);
            } else if running.is_empty() {
                return Err(failure.unwrap_or_else(nobody));
            }
        }
    }
}

impl Outbound for Servers {
    fn connect_tcp<'a>(
        &'a self,
        target: &'a Target,
        opening: &'a Opening,
    ) -> BoxFuture<'a, Result<BoxStream, DialError>> {
        Box::pin(async move {
            match self.open(Wanted::Tcp(target), opening).await? {
                Opened::Tcp(stream) => Ok(stream),
                Opened::Udp(_) => unreachable!("a stream was asked for"),
            }
        })
    }

    fn open_udp<'a>(
        &'a self,
        first: &'a Target,
        resume: [u8; 8],
        opening: &'a Opening,
    ) -> BoxFuture<'a, Result<UdpSession, DialError>> {
        Box::pin(async move {
            match self.open(Wanted::Udp(first, resume), opening).await? {
                Opened::Udp(session) => Ok(session),
                Opened::Tcp(_) => unreachable!("a session was asked for"),
            }
        })
    }

    fn network_changed(&self) {
        for server in &self.list {
            server.outbound.network_changed();
        }
    }

    fn revive(&self) {
        for server in &self.list {
            server.outbound.revive();
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use bytes::Bytes;
    use zray_outbound::{Host, UdpReceiver, UdpSender};

    use super::*;

    /// Another server would do no better with an application that does not read.
    #[test]
    fn an_answer_that_nobody_read_is_not_the_servers_fault() {
        assert!(!is_the_servers(&DialError::unread()));
        assert!(!is_the_servers(&DialError::no_room()));
        let closed = DialError::new(DialError::unread().stage, Reason::Closed, "");
        assert!(is_the_servers(&closed));
    }

    #[derive(Clone, Copy, Debug)]
    enum Mood {
        Answers,
        /// Answers this long after the start of the test.
        AnswersAt(Duration),
        /// Answers only who asks this long after the start of the test.
        AnswersAskedAfter(Duration),
        /// Away twice, from one second to another. Whoever asks meanwhile is answered this many
        /// seconds after the end.
        AwayTwice([(u64, u64); 2], u64),
        Silent,
        /// Silent, but UDP opens without it, as with Shadowsocks.
        OpensUdpAlways,
        Refuses,
        TargetRefuses,
    }

    #[derive(Debug)]
    struct Fake {
        mood: Mood,
        start: tokio::time::Instant,
        asked: AtomicUsize,
    }

    impl Outbound for Fake {
        fn connect_tcp<'a>(
            &'a self,
            _target: &'a Target,
            opening: &'a Opening,
        ) -> BoxFuture<'a, Result<BoxStream, DialError>> {
            self.asked.fetch_add(1, Ordering::Relaxed);
            let at = match self.mood {
                Mood::Answers => Duration::ZERO,
                Mood::AnswersAt(at) => at,
                Mood::AwayTwice(pauses, later) => {
                    let now = self.start.elapsed().as_secs();
                    let pause = pauses.iter().find(|(from, to)| (*from..*to).contains(&now));
                    pause.map_or(Duration::ZERO, |(_, to)| Duration::from_secs(to + later))
                }
                Mood::AnswersAskedAfter(at) if self.start.elapsed() >= at => Duration::ZERO,
                Mood::AnswersAskedAfter(_) | Mood::OpensUdpAlways | Mood::Silent => Duration::MAX,
                Mood::Refuses => {
                    let error = DialError::new(Stage::Connect, Reason::Refused, "refused");
                    return Box::pin(async { Err(error) });
                }
                Mood::TargetRefuses => {
                    let error = DialError::new(Stage::Target, Reason::Refused, "target");
                    return Box::pin(async { Err(error) });
                }
            };
            Box::pin(async move {
                let left = at.saturating_sub(self.start.elapsed());
                let limit = opening.deadline.saturating_duration_since(Instant::now());
                match tokio::time::timeout(limit, tokio::time::sleep(left)).await {
                    Ok(()) => Ok(Box::new(tokio::io::empty()) as BoxStream),
                    Err(_) => Err(DialError::new(Stage::Connect, Reason::Timeout, "silent")),
                }
            })
        }

        fn open_udp<'a>(
            &'a self,
            first: &'a Target,
            _resume: [u8; 8],
            opening: &'a Opening,
        ) -> BoxFuture<'a, Result<UdpSession, DialError>> {
            Box::pin(async move {
                if !matches!(self.mood, Mood::OpensUdpAlways) {
                    self.connect_tcp(first, opening).await?;
                }
                Ok(UdpSession {
                    sender: Box::new(Nothing),
                    receiver: Box::new(Nothing),
                })
            })
        }
    }

    struct Nothing;

    impl UdpSender for Nothing {
        fn send_to<'a>(
            &'a mut self,
            _payload: Bytes,
            _target: &'a Target,
        ) -> BoxFuture<'a, Result<(), DialError>> {
            unreachable!()
        }
    }

    impl UdpReceiver for Nothing {
        fn recv_from(&mut self) -> BoxFuture<'_, Result<Option<(Bytes, Target)>, DialError>> {
            unreachable!()
        }
    }

    struct Lab {
        fakes: Vec<Arc<Fake>>,
        servers: Servers,
        target: Target,
    }

    impl Lab {
        fn new(moods: &[Mood]) -> Self {
            let start = tokio::time::Instant::now();
            let fake = |&mood: &Mood| {
                Arc::new(Fake {
                    mood,
                    start,
                    asked: AtomicUsize::new(0),
                })
            };
            let fakes: Vec<_> = moods.iter().map(fake).collect();
            let list = fakes.iter().cloned().enumerate();
            let server = |(number, fake): (usize, Arc<Fake>)| Server {
                number,
                answers_udp: !matches!(fake.mood, Mood::OpensUdpAlways),
                outbound: fake,
            };
            Self {
                servers: Servers::new(list.map(server).collect()),
                fakes,
                target: Target::new(Host::Domain("a.example".to_owned()), 443),
            }
        }

        /// How it ended and after how many whole seconds.
        async fn open(&self) -> (Result<(), Reason>, u64) {
            let start = tokio::time::Instant::now();
            let opening = Opening::silent(Instant::now() + Duration::from_secs(30), HANDSHAKES);
            let answer = self.servers.connect_tcp(&self.target, &opening).await;
            let answer = answer.map(drop).map_err(|error| error.reason);
            (answer, start.elapsed().as_secs())
        }

        async fn open_udp(&self) -> (Result<(), Reason>, u64) {
            let start = tokio::time::Instant::now();
            let opening = Opening::silent(Instant::now() + Duration::from_secs(30), HANDSHAKES);
            let answer = self.servers.open_udp(&self.target, [0; 8], &opening).await;
            let answer = answer.map(drop).map_err(|error| error.reason);
            (answer, start.elapsed().as_secs())
        }

        /// The server that answered instead of the silent one takes over after a while.
        async fn takes_over(&self, place: usize) {
            assert_eq!(self.servers.choice.borrow().current, 0);
            tokio::time::sleep(GRACE).await;
            assert_eq!(self.open().await, (Ok(()), 1));
            assert_eq!(self.servers.choice.borrow().current, place);
            assert_eq!(self.open().await, (Ok(()), 0));
        }

        fn asked(&self) -> Vec<usize> {
            let asked = self.fakes.iter();
            asked
                .map(|fake| fake.asked.load(Ordering::Relaxed))
                .collect()
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_dead_server_gives_way_to_a_living_one() {
        let lab = Lab::new(&[Mood::Silent, Mood::Silent, Mood::Answers]);
        assert_eq!(lab.open().await, (Ok(()), 9));
        assert_eq!(lab.asked(), [1, 1, 1]);
        // The one in use may still come back, but nobody waits long for it.
        assert_eq!(lab.open().await, (Ok(()), 1));
        assert_eq!(lab.asked(), [2, 1, 2]);
        lab.takes_over(2).await;
        assert_eq!(lab.asked(), [3, 1, 4]);
    }

    #[tokio::test(start_paused = true)]
    async fn a_refusal_gives_way_at_once() {
        let lab = Lab::new(&[Mood::Refuses, Mood::Answers]);
        assert_eq!(lab.open().await, (Ok(()), 0));
        assert_eq!(lab.servers.choice.borrow().current, 1);
        let lab = Lab::new(&[Mood::Refuses, Mood::Refuses]);
        assert_eq!(lab.open().await, (Err(Reason::Refused), 0));
    }

    /// It is the target that refused: every server would say the same.
    #[tokio::test(start_paused = true)]
    async fn a_refusal_of_the_target_is_told() {
        let lab = Lab::new(&[Mood::TargetRefuses, Mood::Answers]);
        assert_eq!(lab.open().await, (Err(Reason::Refused), 0));
        assert_eq!(lab.asked(), [1, 0]);
    }

    #[tokio::test(start_paused = true)]
    async fn a_crowd_looks_for_another_server_once() {
        let lab = Lab::new(&[Mood::Silent, Mood::Silent, Mood::Answers]);
        let (a, b, c) = tokio::join!(lab.open(), lab.open(), lab.open());
        assert_eq!([a, b, c], [(Ok(()), 9); 3]);
        assert_eq!(lab.asked(), [3, 1, 3]);
    }

    /// Nobody answers while the network is away. The server in use stays, and the others are not
    /// flooded.
    #[tokio::test(start_paused = true)]
    async fn a_pause_of_the_network_is_waited_out() {
        let back = Mood::AnswersAt(Duration::from_secs(20));
        let lab = Lab::new(&[back; 8]);
        let (a, b, c) = tokio::join!(lab.open(), lab.open(), lab.open());
        assert_eq!([a, b, c], [(Ok(()), 20); 3]);
        assert_eq!(lab.servers.choice.borrow().current, 0);
        assert_eq!(lab.asked(), [3, 1, 1, 1, 1, 0, 0, 0]);
    }

    /// Another server comes back first for one request, but the one in use has answered others.
    #[tokio::test(start_paused = true)]
    async fn a_server_that_answers_somebody_stays_in_use() {
        let lab = Lab::new(&[
            Mood::AnswersAskedAfter(Duration::from_secs(20)),
            Mood::AnswersAt(Duration::from_secs(23)),
        ]);
        let later = async {
            tokio::time::sleep(Duration::from_secs(21)).await;
            lab.open().await
        };
        let (first, second, later) = tokio::join!(lab.open(), lab.open(), later);
        // The second searches when the first has ended, and knows of the answer as well.
        assert_eq!([first, second], [(Ok(()), 23); 2]);
        assert_eq!(later, (Ok(()), 0));
        assert_eq!(lab.asked(), [3, 2]);
        assert_eq!(lab.open().await, (Ok(()), 0));
        assert!(lab.servers.choice.borrow().spare.is_none());
        assert_eq!(lab.servers.choice.borrow().current, 0);
    }

    /// A socket of ours is no answer: it opens without a network too.
    #[tokio::test(start_paused = true)]
    async fn udp_that_opens_always_chooses_no_server() {
        let back = Mood::AnswersAt(Duration::from_secs(20));
        let lab = Lab::new(&[back, Mood::OpensUdpAlways]);
        assert_eq!(lab.open_udp().await, (Ok(()), 20));
        assert_eq!(lab.servers.choice.borrow().current, 0);

        // In use and dead: it opens, and TCP finds the living one all the same.
        let lab = Lab::new(&[Mood::OpensUdpAlways, Mood::Answers]);
        assert_eq!(lab.open_udp().await, (Ok(()), 0));
        assert_eq!(lab.open().await, (Ok(()), 8));
        lab.takes_over(1).await;

        // Nobody to ask: a refusal is told at once.
        let lab = Lab::new(&[Mood::Refuses, Mood::OpensUdpAlways]);
        assert_eq!(lab.open_udp().await, (Err(Reason::Refused), 0));
    }

    #[tokio::test(start_paused = true)]
    async fn udp_finds_another_server_too() {
        let lab = Lab::new(&[Mood::Silent, Mood::OpensUdpAlways, Mood::Answers]);
        assert_eq!(lab.open_udp().await, (Ok(()), 8));
        lab.takes_over(2).await;
        // Or takes the one that somebody else found.
        let lab = Lab::new(&[Mood::Silent, Mood::Answers]);
        let (tcp, udp) = tokio::join!(lab.open(), lab.open_udp());
        assert_eq!([tcp, udp], [(Ok(()), 8); 2]);
    }

    /// The old try of the server in use is answered later than the young one of another server.
    #[tokio::test(start_paused = true)]
    async fn a_server_that_comes_back_later_stays_in_use() {
        let answers_at = |at| Mood::AnswersAt(Duration::from_secs(at));
        let lab = Lab::new(&[answers_at(22), answers_at(15)]);
        assert_eq!(lab.open().await, (Ok(()), 15));
        assert_eq!(lab.open().await, (Ok(()), 1));
        tokio::time::sleep(Duration::from_secs(6)).await;
        assert_eq!(lab.open().await, (Ok(()), 0));
        let choice = *lab.servers.choice.borrow();
        assert!(choice.current == 0 && choice.spare.is_none());
    }

    /// The silence of an hour ago says nothing about the one in use.
    #[tokio::test(start_paused = true)]
    async fn an_old_silence_is_forgotten() {
        let pauses = [(0, 15), (3600, 3615)];
        let lab = Lab::new(&[Mood::AwayTwice(pauses, 2), Mood::AwayTwice(pauses, 0)]);
        assert_eq!(lab.open().await, (Ok(()), 15));
        tokio::time::sleep(Duration::from_secs(3585)).await;
        assert!(matches!(lab.open().await, (Ok(()), 14 | 15)));
        assert_eq!(lab.servers.choice.borrow().current, 0);
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert_eq!(lab.open().await, (Ok(()), 0));
        let choice = *lab.servers.choice.borrow();
        assert!(choice.current == 0 && choice.spare.is_none());
    }

    /// A dead one is left even if somebody asks once a minute only.
    #[tokio::test(start_paused = true)]
    async fn rare_requests_find_another_server_too() {
        let lab = Lab::new(&[Mood::Silent, Mood::Answers]);
        for seconds in [8, 1, 1, 0] {
            assert_eq!(lab.open().await, (Ok(()), seconds));
            tokio::time::sleep(Duration::from_secs(60)).await;
        }
        assert_eq!(lab.servers.choice.borrow().current, 1);
    }

    /// Whoever waits goes to the server that was found, but gives the one in use its second.
    #[tokio::test(start_paused = true)]
    async fn who_waits_learns_of_another_server() {
        let lab = Lab::new(&[Mood::Silent, Mood::Answers]);
        let after = |tenths: u64| {
            let lab = &lab;
            async move {
                tokio::time::sleep(Duration::from_millis(tenths * 100)).await;
                lab.open().await
            }
        };
        let answers = tokio::join!(after(0), after(30), after(60), after(75));
        let answered = |seconds| (Ok(()), seconds);
        assert_eq!(
            answers,
            (answered(8), answered(5), answered(2), answered(1))
        );
        assert_eq!(lab.asked(), [4, 4]);
        assert_eq!(lab.servers.choice.borrow().current, 0);
    }

    /// Both are dead: a third one is found.
    #[tokio::test(start_paused = true)]
    async fn a_spare_that_falls_silent_is_replaced() {
        let lab = Lab::new(&[Mood::Silent, Mood::Silent, Mood::Answers]);
        let since = tokio::time::Instant::now();
        lab.servers.choice.send_modify(|choice| {
            choice.spare = Some(Spare {
                place: 1,
                since,
                last: since,
                spells: 1,
            });
        });
        assert_eq!(lab.open().await, (Ok(()), 3));
        assert_eq!(lab.servers.choice.borrow().current, 0);
        // The time of the one in use does not begin again.
        tokio::time::sleep(Duration::from_secs(5)).await;
        assert_eq!(lab.open().await, (Ok(()), 1));
        assert_eq!(lab.servers.choice.borrow().current, 2);
    }

    #[tokio::test(start_paused = true)]
    async fn the_next_search_goes_on_where_the_last_one_ended() {
        let mut moods = [Mood::Refuses; 8];
        moods[7] = Mood::Answers;
        let lab = Lab::new(&moods);
        assert_eq!(lab.open().await, (Err(Reason::Refused), 0));
        assert_eq!(lab.open().await, (Ok(()), 0));
        assert_eq!(lab.asked(), [2, 1, 1, 1, 1, 1, 1, 1]);
    }

    #[tokio::test(start_paused = true)]
    async fn one_server_is_waited_for() {
        let lab = Lab::new(&[Mood::AnswersAt(Duration::from_secs(25))]);
        assert_eq!(lab.open().await, (Ok(()), 25));
    }
}
