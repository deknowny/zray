//! The pilot picks a working way to a proxy server and leaves it when it goes silent.
//!
//! A pure state machine: the driver tells it what happened and when, it answers with
//! [`Action`]s and the time of its next wake-up. It opens no sockets and knows no protocol.
//!
//! ```text
//! open(need) ──> Dial ──> connected ──> secured ──> proven ──> Use
//!                 │           │ silence     │ silence   │ owes an answer, silent
//!                 └───────────┴─────────────┴───────────┴──> the next way, then Use again
//! ```
//!
//! - A *way* is a route (one server of the subscription) with one of the hellos its link allows.
//!   Only the shape of the hello varies; what proves the server's identity never does.
//! - A way is good only when the *target* answered through it. TCP, TLS and the proxy's own
//!   answer prove nothing: this is the "ping is fine, nothing loads" failure.
//! - A silent connection is not dropped at once: another way is tried beside it, and whichever
//!   answers first is used.
//! - Handshakes to one door (address, port, name) are as many as a browser's, until a network
//!   punishes a crowd of them. There they are few and spaced from then on.
//!
//! # Shared connections
//!
//! XHTTP, gRPC and Hysteria2 carry many streams over one connection, so a driver keeps one
//! `Outbound` for a way and gives it to every attempt. Two rules go with that:
//!
//! - When a flow that already has an attempt gets another [`Action::Dial`], what it has is silent.
//!   Forget the outbound of the silent attempt: this dial and all later ones, of other flows too,
//!   start with a new one. Streams that still use the old one keep it. Otherwise a new request
//!   may wait on the silent connection until the pilot tries another way.
//! - `Outbound::network_changed` is not for that. It is only for a real change of network, and then
//!   every outbound hears it, together with [`Pilot::set_network`].
//!
//! Not even so is a connection known to be dead when its last answer came within the last second:
//! a request goes there, and the pilot tries another way after [`Policy::silence_min`].

#![forbid(unsafe_code)]

mod memory;
mod policy;

use std::collections::{BTreeMap, VecDeque};
use std::time::{Duration, Instant};

use zray_machine::{Env, Reason, Stage};

pub use memory::{Cap, Memory, NetworkMemory, Penalty, RouteMemory};
pub use policy::Policy;

/// A connection that stopped after this much from the server looks like the censor's limit
/// (about 25 packets; 14 to 34 KB were seen).
const CAP_WINDOW: std::ops::RangeInclusive<u64> = 4 * 1024..=40 * 1024;

/// A connection that served this long was a good one.
const LASTED: Duration = Duration::from_secs(10);

/// A ClientHello a link and its server allow.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hello {
    /// Stable name (`chrome`, `firefox`, `qq`): the key of what is remembered about it.
    pub name: String,
    /// Does not fit one TCP segment (it carries a post-quantum key share).
    pub big: bool,
}

/// One server of the subscription.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Route {
    /// Stable and free of secrets: the key in [`Memory`].
    pub key: String,
    /// Address, port and name: what a censor counts handshakes by.
    pub door: String,
    /// Allowed hellos, the link's own first. Empty for a protocol without one.
    pub hellos: Vec<Hello>,
    /// Can carry a call.
    pub udp: bool,
}

/// What a flow is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Need {
    /// The long-lived session: chats, sending, updates.
    Chat,
    /// Photos and videos: many bytes.
    Media,
    /// Voice: datagrams, silence is heard at once.
    Call,
}

/// Something the application wants connected, however often the connection under it changes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FlowId(pub u64);

/// One connection, from the dial to its end.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AttemptId(pub u64);

/// What the driver must do.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    /// Connect through `route` (an index into the routes given) with `hello` (an index into its
    /// hellos), and send the target a request that it must answer. If the flow has an attempt
    /// already, see "Shared connections" above.
    Dial {
        attempt: AttemptId,
        flow: FlowId,
        route: usize,
        hello: usize,
    },
    /// The flow's data goes here from now on. If it went elsewhere before, repeat what was not
    /// answered there. `budget`: connections on this way stop after about this many bytes from
    /// the server; ask for less at a time.
    Use {
        flow: FlowId,
        attempt: AttemptId,
        budget: Option<u64>,
    },
    /// Ask the target for a small answer on this connection: is it still alive?
    Check { attempt: AttemptId },
    /// Close it; no event about it is expected any more.
    Drop { attempt: AttemptId },
    /// Every way was tried and none works; the pilot goes on trying.
    Stuck { flow: FlowId, cause: Cause },
    /// The flow's deadline passed and it never had a connection: tell the application. The pilot
    /// goes on trying until the flow is closed.
    Expired { flow: FlowId, cause: Cause },
}

/// Why nothing works, as far as it can be told from the outside.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Cause {
    /// The device has no network.
    Offline,
    /// Names of the servers do not resolve.
    Dns,
    /// The addresses do not answer at all: blocked, or the servers are off.
    AddressSilent,
    /// The addresses refuse the port.
    PortClosed,
    /// The address accepts a connection, any hello after it is left without an answer.
    HelloSilenced,
    /// This network loses big hellos, and the server takes no other.
    BigHelloCut,
    /// The server answers as somebody else: the link's key is old or wrong.
    KeyRefused,
    /// The server's certificate cannot be trusted. Never connected past this.
    Certificate,
    /// The server does not know the user.
    UserRefused,
    /// The server is reached, the target behind it does not answer.
    TargetSilent,
    /// Anything else.
    Other,
}

/// The state of an attempt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    Dialing,
    Connected,
    Secured,
    Proven,
}

#[derive(Debug)]
struct Attempt {
    flow: FlowId,
    route: usize,
    hello: usize,
    phase: Phase,
    started: Instant,
    /// When the current phase began, or the last byte came.
    progress: Instant,
    rtt: Option<Duration>,
    /// The longest recent wait for an answer: a slow target is not a silent one.
    slowest: Duration,
    received: u64,
    /// The target owes an answer.
    awaiting: bool,
    /// Silent for too long, or not trusted after a network change.
    suspect: bool,
    /// Silence of a connection that lost its network says nothing about the route.
    unscored: bool,
    /// Moving away before the budget ends.
    renewing: bool,
    /// More handshakes were under way at the door than a strict network allows.
    crowded: bool,
}

#[derive(Debug)]
struct Flow {
    need: Need,
    current: Option<AttemptId>,
    spare: Option<AttemptId>,
    used_since: Instant,
    /// Ways tried in this round.
    tried: Vec<(usize, usize)>,
    failures: Vec<(usize, bool, Stage, Reason)>,
    rounds: usize,
    /// No start before this.
    not_before: Instant,
    reported: Option<Cause>,
    /// Until when the application waits for the first connection.
    deadline: Option<Instant>,
}

/// When a door that punished a crowd may be tried again, and the pause after that.
#[derive(Clone, Copy, Debug)]
struct Punished {
    next: Instant,
    wait: Duration,
}

/// The pilot.
#[derive(Debug)]
pub struct Pilot {
    policy: Policy,
    routes: Vec<Route>,
    memory: Memory,
    network: Option<String>,
    active: bool,
    left_at: Option<Instant>,
    flows: BTreeMap<FlowId, Flow>,
    attempts: BTreeMap<AttemptId, Attempt>,
    /// Recent handshake starts by door.
    doors: BTreeMap<String, VecDeque<Instant>>,
    /// Last answered handshake by door.
    answered: BTreeMap<String, Instant>,
    /// Doors that punished a crowd and have not answered since.
    punished: BTreeMap<String, Punished>,
    actions: VecDeque<Action>,
    next_id: u64,
    /// `unix` seconds at `epoch`: memory outlives the process, `Instant` does not.
    epoch: Instant,
    unix: i64,
    wake: Option<Instant>,
}

impl Pilot {
    /// `network` is the host's opaque key of the current network, `None` while offline.
    #[must_use]
    pub fn new(
        policy: Policy,
        mut memory: Memory,
        network: Option<String>,
        now: Instant,
        unix: i64,
    ) -> Self {
        memory.forget_old(unix);
        Self {
            policy,
            routes: Vec::new(),
            memory,
            network,
            active: true,
            left_at: None,
            flows: BTreeMap::new(),
            attempts: BTreeMap::new(),
            doors: BTreeMap::new(),
            answered: BTreeMap::new(),
            punished: BTreeMap::new(),
            actions: VecDeque::new(),
            next_id: 0,
            epoch: now,
            unix,
            wake: None,
        }
    }

    /// What to keep for the next run.
    #[must_use]
    pub const fn memory(&self) -> &Memory {
        &self.memory
    }

    /// Replaces the subscription. Connections on routes that stay go on.
    pub fn set_routes(&mut self, now: Instant, routes: Vec<Route>) {
        let old = std::mem::replace(&mut self.routes, routes);
        let place = |key: &str| self.routes.iter().position(|route| route.key == key);
        let mut gone = Vec::new();
        for (id, attempt) in &mut self.attempts {
            match place(&old[attempt.route].key) {
                Some(index) if attempt.hello < self.routes[index].hellos.len().max(1) => {
                    attempt.route = index;
                }
                _ => gone.push(*id),
            }
        }
        for id in gone {
            self.drop_attempt(id);
        }
        for flow in self.flows.values_mut() {
            flow.restart(now);
        }
    }

    /// The network changed (another key), appeared or went away. Open connections are asked
    /// whether they survived while new ones are made beside them.
    pub fn set_network(&mut self, now: Instant, network: Option<String>) {
        if self.network == network {
            return;
        }
        self.network = network;
        self.doors.clear();
        self.answered.clear();
        self.punished.clear();
        self.distrust(now);
    }

    /// The application went to the background or came back.
    pub fn set_active(&mut self, now: Instant, active: bool) {
        if self.active == active {
            return;
        }
        self.active = active;
        if !active {
            self.left_at = Some(now);
            // Whatever is not carrying anything yet would only keep the radio on.
            let idle: Vec<AttemptId> = self
                .attempts
                .iter()
                .filter(|(id, attempt)| {
                    let flow = &self.flows[&attempt.flow];
                    flow.need != Need::Call && flow.current != Some(**id)
                })
                .map(|(id, _)| *id)
                .collect();
            for id in idle {
                self.drop_attempt(id);
            }
        } else if self
            .left_at
            .take()
            .is_some_and(|left| now.duration_since(left) >= self.policy.nap)
        {
            self.distrust(now);
        } else {
            // The time away is nobody's silence.
            for attempt in self.attempts.values_mut() {
                attempt.progress = now;
            }
        }
    }

    /// Opens a flow; [`Action::Use`] follows when something works.
    ///
    /// Without a connection by `deadline` there is an [`Action::Expired`] with the reason.
    pub fn open(&mut self, now: Instant, need: Need, deadline: Instant) -> FlowId {
        let id = FlowId(self.take_id());
        self.flows.insert(
            id,
            Flow {
                need,
                current: None,
                spare: None,
                used_since: now,
                tried: Vec::new(),
                failures: Vec::new(),
                rounds: 0,
                not_before: now,
                reported: None,
                deadline: Some(deadline),
            },
        );
        id
    }

    /// The application is done with a flow.
    pub fn close(&mut self, flow: FlowId) {
        let own: Vec<AttemptId> = self
            .attempts
            .iter()
            .filter(|(_, attempt)| attempt.flow == flow)
            .map(|(id, _)| *id)
            .collect();
        for id in own {
            self.drop_attempt(id);
        }
        self.flows.remove(&flow);
    }

    /// TCP is up (or QUIC's first answer came).
    pub fn connected(&mut self, now: Instant, id: AttemptId) {
        if let Some(attempt) = self.attempts.get_mut(&id) {
            let rtt = now.duration_since(attempt.started);
            attempt.phase = Phase::Connected;
            attempt.progress = now;
            attempt.rtt = Some(rtt);
        }
    }

    /// The server's identity is verified.
    pub fn secured(&mut self, now: Instant, id: AttemptId) {
        let Some(attempt) = self.attempts.get_mut(&id) else {
            return;
        };
        attempt.phase = Phase::Secured;
        attempt.progress = now;
        let (route, hello) = (attempt.route, attempt.hello);
        let door = self.routes[route].door.clone();
        self.punished.remove(&door);
        self.answered.insert(door, now);
        self.hello_answered(now, route, hello);
    }

    /// The target answered through this connection.
    pub fn proven(&mut self, now: Instant, id: AttemptId) {
        let unix = self.unix_at(now);
        let Some(attempt) = self.attempts.get_mut(&id) else {
            return;
        };
        attempt.phase = Phase::Proven;
        attempt.progress = now;
        attempt.awaiting = false;
        attempt.suspect = false;
        let (flow_id, route, hello, rtt) =
            (attempt.flow, attempt.route, attempt.hello, attempt.rtt);
        let hello_name = self.routes[route]
            .hellos
            .get(hello)
            .map(|hello| hello.name.clone());
        let key = self.routes[route].key.clone();
        if let Some(network) = self.network_memory(unix) {
            let memory = network.routes.entry(key).or_default();
            memory.penalty = Penalty::default();
            memory.good_at = unix;
            memory.seen_at = unix;
            memory.good_hello = hello_name;
            if let Some(rtt) = rtt {
                let ms = u32::try_from(rtt.as_millis()).unwrap_or(u32::MAX).max(1);
                memory.rtt_ms = if memory.rtt_ms == 0 {
                    ms
                } else {
                    memory.rtt_ms / 4 * 3 + ms / 4
                };
            }
        }
        let flow = self.flows.get_mut(&flow_id).expect("an attempt has a flow");
        if flow.current == Some(id) || flow.spare == Some(id) {
            return;
        }
        let healthy = flow
            .current
            .is_some_and(|current| !self.attempts[&current].leaving());
        if healthy {
            if self.policy.spare_after.is_some() && flow.spare.is_none() {
                flow.spare = Some(id);
            } else {
                self.drop_attempt(id);
            }
            return;
        }
        self.switch(now, flow_id, id);
    }

    /// Bytes came from the server.
    pub fn received(&mut self, now: Instant, id: AttemptId, bytes: u64) {
        let unix = self.unix_at(now);
        let Some(attempt) = self.attempts.get_mut(&id) else {
            return;
        };
        attempt.received += bytes;
        if attempt.awaiting {
            let waited = now.saturating_duration_since(attempt.progress);
            attempt.slowest = waited.max(attempt.slowest * 7 / 8);
        }
        attempt.progress = now;
        let (flow, route, total) = (attempt.flow, attempt.route, attempt.received);
        let was_suspect = std::mem::take(&mut attempt.suspect);
        attempt.unscored = false;
        let key = &self.routes[route].key;
        let network = self
            .network
            .as_ref()
            .and_then(|network| self.memory.networks.get_mut(network));
        if let Some(memory) = network.and_then(|network| network.routes.get_mut(key))
            && let Some(cap) = memory.cap
        {
            if total > cap.bytes * 2 {
                memory.cap = None;
            } else if memory.known_cap(unix).is_some() && total * 10 >= cap.bytes * 6 {
                attempt.renewing = true;
            }
        }
        if was_suspect && !attempt.renewing {
            // It was only slow: the ways tried beside it are not needed.
            self.drop_racers(flow, id);
        }
    }

    /// Whether the target owes an answer on this connection. Silence counts only then.
    pub fn awaiting(&mut self, now: Instant, id: AttemptId, awaiting: bool) {
        if let Some(attempt) = self.attempts.get_mut(&id) {
            if awaiting && !attempt.awaiting {
                attempt.progress = now;
            }
            attempt.awaiting = awaiting;
        }
    }

    /// The connection could not be made, or broke.
    pub fn failed(&mut self, now: Instant, id: AttemptId, stage: Stage, reason: Reason) {
        let unix = self.unix_at(now);
        let Some(attempt) = self.attempts.remove(&id) else {
            return;
        };
        let route = &self.routes[attempt.route];
        let (key, door) = (route.key.clone(), route.door.clone());
        let hello = route.hellos.get(attempt.hello).cloned();
        let big = hello.as_ref().is_some_and(|hello| hello.big);
        let has_big = route.hellos.iter().any(|hello| hello.big);
        let flow = self
            .flows
            .get_mut(&attempt.flow)
            .expect("an attempt has a flow");
        let was_current = flow.current == Some(id);
        if was_current {
            flow.current = None;
            if !attempt.suspect {
                flow.lost(now);
                if flow.rounds > 0 {
                    // It answers and closes at once: not again before the others.
                    flow.tried.push((attempt.route, attempt.hello));
                }
            }
        }
        if flow.spare == Some(id) {
            flow.spare = None;
        }
        if attempt.unscored {
            return;
        }
        let big_refused = flow.failures.iter().any(|&(route, big, _, reason)| {
            route == attempt.route && big && reason == Reason::RealityRejected
        });
        if attempt.phase != Phase::Proven {
            flow.failures.push((attempt.route, big, stage, reason));
            flow.not_before = flow.not_before.min(now);
        }
        let silent_hello = stage == Stage::Security && reason == Reason::Timeout;
        let refused_hello = stage == Stage::Security && reason == Reason::RealityRejected;
        if refused_hello && big {
            // The key is wrong for any hello.
            self.memory.needs_big_hello.remove(&key);
        } else if refused_hello && has_big && !big_refused {
            // Either the server wants a post-quantum hello or the key is wrong: a big hello tells.
            self.memory.needs_big_hello.insert(key.clone(), unix);
        }
        if matches!(stage, Stage::Security) && !silent_hello && reason != Reason::Closed {
            // An answer, even an unwelcome one: this hello gets through here.
            self.hello_answered(now, attempt.route, attempt.hello);
        }
        if stage == Stage::Connect {
            // The address's fault: no other hello will do better this round.
            for index in 0..self.routes.len() {
                if self.routes[index].door == door {
                    for hello in 0..self.routes[index].hellos.len().max(1) {
                        let flow = self.flows.get_mut(&attempt.flow).expect("checked above");
                        if !flow.tried.contains(&(index, hello)) {
                            flow.tried.push((index, hello));
                        }
                    }
                }
            }
        }
        let window = self.policy.door_window;
        let answers = self
            .answered
            .get(&door)
            .is_some_and(|at| now.duration_since(*at) < window);
        let crowd = silent_hello && attempt.crowded;
        if crowd && answers {
            // Others of the crowd are silent too, or this one alone was lost.
            let alone = !self.attempts.values().any(|attempt| {
                attempt.crowded
                    && matches!(attempt.phase, Phase::Dialing | Phase::Connected)
                    && self.routes[attempt.route].door == door
            });
            let wait = self.policy.door_probe;
            self.punished.entry(door).or_insert(Punished {
                next: if alone { now } else { now + wait },
                wait,
            });
        }
        let Some(network) = self.network_memory(unix) else {
            return;
        };
        if crowd {
            network.crowd_cut(unix, answers);
        }
        // Punished for the crowd it was in, the hello itself is not to blame.
        if silent_hello
            && !(crowd && answers)
            && let Some(hello) = &hello
        {
            network
                .hellos
                .entry(hello.name.clone())
                .or_default()
                .add(unix, 1.0);
        }
        let memory = network.routes.entry(key).or_default();
        memory.seen_at = unix;
        let silence = attempt.phase == Phase::Proven && attempt.suspect;
        if silence && CAP_WINDOW.contains(&attempt.received) {
            let times = memory.cap.map_or(0, |cap| cap.times) + 1;
            let bytes = memory
                .cap
                .map_or(attempt.received, |cap| cap.bytes.min(attempt.received));
            memory.cap = Some(Cap {
                bytes,
                times,
                at: unix,
            });
        }
        let amount = match (silence, silent_hello) {
            (true, _) => 3.0,
            // Mostly the hello's fault; the route gets another one.
            (_, true) => 0.5,
            _ if attempt.phase == Phase::Proven => 0.5,
            _ => 1.0,
        };
        memory.penalty.add(unix, amount);
    }

    /// Does everything that is due. Call it after any event and at [`Pilot::wake_at`], then
    /// take the actions.
    pub fn advance(&mut self, env: &mut Env<'_>) {
        let now = env.now;
        self.wake = None;
        let calls_only = !self.active;
        self.watch(now, calls_only);
        let flows: Vec<FlowId> = self.flows.keys().copied().collect();
        for id in flows {
            if calls_only && self.flows[&id].need != Need::Call {
                continue;
            }
            self.start_ways(env, id);
            self.expire(now, id);
        }
    }

    /// The application has waited long enough: whatever is known by now is the reason.
    fn expire(&mut self, now: Instant, id: FlowId) {
        let flow = &self.flows[&id];
        let Some(deadline) = flow.deadline else {
            return;
        };
        if now < deadline {
            self.wake_by(deadline);
            return;
        }
        let trying = || {
            let phases = self.attempts.values().filter(|attempt| attempt.flow == id);
            phases.map(|attempt| match attempt.phase {
                Phase::Dialing => Cause::AddressSilent,
                Phase::Connected => Cause::HelloSilenced,
                Phase::Secured | Phase::Proven => Cause::TargetSilent,
            })
        };
        let cause = self
            .cause(&flow.failures)
            .or(flow.reported)
            .or_else(|| trying().max())
            .unwrap_or(Cause::Other);
        let flow = self.flows.get_mut(&id).expect("listed by the caller");
        flow.deadline = None;
        self.actions.push_back(Action::Expired { flow: id, cause });
    }

    /// The next thing to do, in order.
    pub fn poll_action(&mut self) -> Option<Action> {
        self.actions.pop_front()
    }

    /// When to call [`Pilot::advance`] if nothing happens before. `None` in the background:
    /// the pilot never wakes a sleeping phone.
    #[must_use]
    pub const fn wake_at(&self) -> Option<Instant> {
        self.wake
    }

    /// Bytes from the server a connection of this flow may count on now.
    #[must_use]
    pub fn budget(&self, now: Instant, flow: FlowId) -> Option<u64> {
        let current = self.flows.get(&flow)?.current?;
        self.route_budget(now, self.attempts[&current].route)
    }

    fn route_budget(&self, now: Instant, route: usize) -> Option<u64> {
        let network = self.memory.networks.get(self.network.as_ref()?)?;
        let cap = network.cap(&self.routes[route].key, self.unix_at(now))?;
        Some(cap / 4 * 3)
    }

    /// Finds what has been silent for too long.
    fn watch(&mut self, now: Instant, calls_only: bool) {
        let ids: Vec<AttemptId> = self.attempts.keys().copied().collect();
        for id in ids {
            // Leaving one connection may have dropped others of the same flow.
            let Some(attempt) = self.attempts.get(&id) else {
                continue;
            };
            let need = self.flows[&attempt.flow].need;
            if calls_only && need != Need::Call {
                continue;
            }
            let proven = attempt.phase == Phase::Proven;
            if proven && (!attempt.awaiting || attempt.suspect) {
                // A suspect that never answers goes when something better is found, or here.
                if attempt.suspect {
                    let end = attempt.progress + self.policy.silence_max * 4;
                    if now >= end {
                        self.failed_silently(now, id);
                    } else {
                        self.wake_by(end);
                    }
                }
                continue;
            }
            let limit = match attempt.phase {
                Phase::Dialing => self.policy.connect,
                Phase::Proven if need == Need::Call => self.policy.call_silence,
                _ => self.silence(attempt.rtt.map(|rtt| rtt.max(attempt.slowest))),
            };
            let end = attempt.progress + limit;
            if now < end {
                self.wake_by(end);
            } else if proven {
                let attempt = self.attempts.get_mut(&id).expect("listed above");
                attempt.suspect = true;
                let flow = attempt.flow;
                self.leave(now, flow, id);
            } else {
                let stage = match attempt.phase {
                    Phase::Dialing => Stage::Connect,
                    Phase::Connected if !self.routes[attempt.route].hellos.is_empty() => {
                        Stage::Security
                    }
                    _ => Stage::Target,
                };
                self.actions.push_back(Action::Drop { attempt: id });
                self.failed(now, id, stage, Reason::Timeout);
            }
        }
    }

    fn failed_silently(&mut self, now: Instant, id: AttemptId) {
        self.actions.push_back(Action::Drop { attempt: id });
        self.failed(now, id, Stage::Target, Reason::Timeout);
    }

    /// The flow's connection is in doubt: ask it once more and look for another way.
    fn leave(&mut self, now: Instant, flow_id: FlowId, id: AttemptId) {
        let flow = self.flows.get_mut(&flow_id).expect("an attempt has a flow");
        if flow.spare == Some(id) {
            self.failed_silently(now, id);
            return;
        }
        if flow.current != Some(id) {
            return;
        }
        flow.lost(now);
        if let Some(spare) = flow.spare.take() {
            self.switch(now, flow_id, spare);
        } else {
            self.actions.push_back(Action::Check { attempt: id });
        }
    }

    /// No connection is trusted any more, and none of it is the routes' fault.
    fn distrust(&mut self, now: Instant) {
        let ids: Vec<AttemptId> = self.attempts.keys().copied().collect();
        for id in ids {
            let attempt = self.attempts.get_mut(&id).expect("listed above");
            attempt.unscored = true;
            attempt.progress = now;
            let current = self.flows[&attempt.flow].current == Some(id);
            if current {
                attempt.suspect = true;
                self.actions.push_back(Action::Check { attempt: id });
            } else {
                self.drop_attempt(id);
            }
        }
        for flow in self.flows.values_mut() {
            flow.restart(now);
        }
    }

    fn switch(&mut self, now: Instant, flow_id: FlowId, to: AttemptId) {
        let budget = self.route_budget(now, self.attempts[&to].route);
        let flow = self.flows.get_mut(&flow_id).expect("an attempt has a flow");
        let old = flow.current.replace(to);
        if flow.spare == Some(to) {
            flow.spare = None;
        }
        flow.used_since = now;
        flow.deadline = None;
        flow.reported = None;
        flow.tried.clear();
        flow.failures.clear();
        self.actions.push_back(Action::Use {
            flow: flow_id,
            attempt: to,
            budget,
        });
        if let Some(old) = old {
            if self.attempts[&old].suspect {
                self.failed_silently(now, old);
            } else {
                self.drop_attempt(old);
            }
        }
        self.drop_racers(flow_id, to);
    }

    /// Drops what the flow was trying besides its connection and spare.
    fn drop_racers(&mut self, flow_id: FlowId, keep: AttemptId) {
        let spare = self.flows[&flow_id].spare;
        let others: Vec<AttemptId> = self
            .attempts
            .iter()
            .filter(|(id, attempt)| attempt.flow == flow_id && **id != keep && Some(**id) != spare)
            .map(|(id, _)| *id)
            .collect();
        for id in others {
            self.drop_attempt(id);
        }
    }

    /// Starts the next way of a flow if it needs one and the rules allow it.
    fn start_ways(&mut self, env: &mut Env<'_>, id: FlowId) {
        let now = env.now;
        loop {
            let flow = &self.flows[&id];
            let trying: Vec<&Attempt> = self
                .attempts
                .values()
                .filter(|attempt| attempt.flow == id && attempt.phase != Phase::Proven)
                .collect();
            let current = flow.current.map(|current| &self.attempts[&current]);
            let wants_spare = match (current, self.policy.spare_after) {
                (Some(current), Some(after)) if !current.leaving() => {
                    if flow.need != Need::Chat || flow.spare.is_some() || !trying.is_empty() {
                        return;
                    }
                    let due = flow.used_since + after;
                    if now < due {
                        self.wake_by(due);
                        return;
                    }
                    true
                }
                (Some(current), _) if !current.leaving() => return,
                _ => false,
            };
            if trying.len() >= self.policy.racers {
                return;
            }
            if self.network.is_none() {
                self.report(id, Cause::Offline);
                return;
            }
            if now < flow.not_before {
                self.wake_by(flow.not_before);
                return;
            }
            let renewing = current.is_some_and(|current| current.renewing && !current.suspect);
            let Some((route, hello)) = self.pick(now, id, wants_spare, renewing) else {
                if trying.is_empty() && !wants_spare {
                    self.end_round(env, id);
                }
                return;
            };
            let beside = trying.iter().any(|attempt| {
                matches!(attempt.phase, Phase::Dialing | Phase::Connected)
                    && self.routes[attempt.route].door == self.routes[route].door
            });
            if let Err(at) = self.door_opens(now, route, beside) {
                // Handshakes of other flows at this door end or age by then.
                self.wake_by(at);
                return;
            }
            let jitter = Duration::from_millis(u64::from(env.range(0, 150)));
            let attempt = AttemptId(self.take_id());
            if let Some(door) = self.punished.get_mut(&self.routes[route].door) {
                door.next = now + door.wait;
                door.wait = (door.wait * 2).min(self.policy.door_probe_max);
            }
            self.doors
                .entry(self.routes[route].door.clone())
                .or_default()
                .push_back(now);
            self.attempts.insert(
                attempt,
                Attempt {
                    flow: id,
                    route,
                    hello,
                    phase: Phase::Dialing,
                    started: now,
                    progress: now,
                    rtt: None,
                    slowest: Duration::ZERO,
                    received: 0,
                    awaiting: false,
                    suspect: false,
                    unscored: false,
                    renewing: false,
                    crowded: false,
                },
            );
            self.mark_crowd(route);
            let flow = self.flows.get_mut(&id).expect("listed by the caller");
            flow.tried.push((route, hello));
            flow.not_before = now + self.policy.head_start + jitter;
            self.actions.push_back(Action::Dial {
                attempt,
                flow: id,
                route,
                hello,
            });
        }
    }

    /// The best way not tried in this round.
    fn pick(
        &self,
        now: Instant,
        id: FlowId,
        spare: bool,
        renewing: bool,
    ) -> Option<(usize, usize)> {
        let unix = self.unix_at(now);
        let flow = &self.flows[&id];
        let empty = NetworkMemory::default();
        let network = self
            .network
            .as_ref()
            .and_then(|network| self.memory.networks.get(network))
            .unwrap_or(&empty);
        let used: Vec<&str> = self
            .attempts
            .values()
            .filter(|attempt| attempt.flow == id)
            .map(|attempt| self.routes[attempt.route].door.as_str())
            .collect();
        let frozen: Vec<&str> = self
            .attempts
            .values()
            .filter(|attempt| attempt.flow == id && attempt.suspect && !attempt.unscored)
            .map(|attempt| self.routes[attempt.route].door.as_str())
            .collect();
        let mut best: Option<(f64, (usize, usize))> = None;
        for (index, route) in self.routes.iter().enumerate() {
            if flow.need == Need::Call && !route.udp {
                continue;
            }
            let busy = used.contains(&route.door.as_str());
            if spare && busy {
                continue;
            }
            let memory = network.routes.get(&route.key);
            let mut score = memory.map_or(0.0, |memory| memory.penalty.at(unix));
            if network.is_good(&route.key, unix) {
                score -= 2.0;
            }
            // Two seconds of round trip weigh as much as one failure.
            score += memory.map_or(0.0, |memory| f64::from(memory.rtt_ms) / 2000.0);
            if network.cap(&route.key, unix).is_some() {
                score += if flow.need == Need::Media { 4.0 } else { 1.0 };
            }
            if frozen.contains(&route.door.as_str()) {
                // More than any memory of better days: another server goes first.
                score += 4.5;
            } else if busy && !renewing {
                score += 2.5;
            }
            // The link may have changed under its key and have no big one any more.
            let needs_big = self.memory.needs_big_hello.contains_key(&route.key)
                && route.hellos.iter().any(|hello| hello.big);
            for hello in 0..route.hellos.len().max(1) {
                if flow.tried.contains(&(index, hello)) {
                    continue;
                }
                // The link's own order decides between equals.
                let mut score = score + hello as f64 * 0.3 + index as f64 * 0.01;
                if let Some(hello) = route.hellos.get(hello) {
                    // Refused by its size or by its key: another of the same size is no news.
                    let refused = flow.failures.iter().any(|&(route, big, _, reason)| {
                        route == index && big == hello.big && reason == Reason::RealityRejected
                    });
                    if refused || (needs_big && !hello.big) {
                        continue;
                    }
                    score += network.hellos.get(&hello.name).map_or(0.0, |p| p.at(unix));
                    if hello.big && network.cuts_big_hellos(unix) {
                        score += 2.0;
                    }
                    if memory.is_some_and(|m| m.good_hello.as_ref() == Some(&hello.name)) {
                        score -= 1.0;
                    }
                }
                if best.is_none_or(|(least, _)| score < least) {
                    best = Some((score, (index, hello)));
                }
            }
        }
        best.map(|(_, way)| way)
    }

    /// Handshakes under way at the route's door.
    fn shaking(&self, route: usize) -> Vec<AttemptId> {
        let door = &self.routes[route].door;
        self.attempts
            .iter()
            .filter(|(_, attempt)| {
                self.routes[attempt.route].door == *door
                    && matches!(attempt.phase, Phase::Dialing | Phase::Connected)
            })
            .map(|(id, _)| *id)
            .collect()
    }

    fn mark_crowd(&mut self, route: usize) {
        let shaking = self.shaking(route);
        if shaking.len() > self.policy.door_open {
            for id in shaking {
                self.attempts.get_mut(&id).expect("just listed").crowded = true;
            }
        }
    }

    /// Whether a handshake may start at the route's door, or when. `beside`: the flow has
    /// another one unanswered there.
    fn door_opens(&mut self, now: Instant, route: usize, beside: bool) -> Result<(), Instant> {
        let unix = self.unix_at(now);
        if let Some(starts) = self.doors.get_mut(&self.routes[route].door) {
            let window = self.policy.door_window;
            while starts
                .front()
                .is_some_and(|at| now.duration_since(*at) >= window)
            {
                starts.pop_front();
            }
        }
        let strict = self
            .network
            .as_ref()
            .and_then(|network| self.memory.networks.get(network))
            .is_some_and(|network| network.cuts_crowds(unix));
        let shaking = self.shaking(route).len();
        if let Some(&Punished { next, .. }) = self.punished.get(&self.routes[route].door) {
            return if shaking > 0 {
                Err(next.max(now + self.policy.door_gap))
            } else if next <= now {
                Ok(())
            } else {
                Err(next)
            };
        }
        let limit = if strict {
            self.policy.door_open
        } else {
            self.policy.door_free
        };
        // Silence to a crowd may be the punishment for it: adding to it would not tell.
        if shaking >= limit || (beside && shaking > self.policy.door_open) {
            return Err(now + self.policy.door_gap);
        }
        if !strict {
            return Ok(());
        }
        let Some(starts) = self.doors.get(&self.routes[route].door) else {
            return Ok(());
        };
        let next = match starts.back() {
            Some(last) if starts.len() >= self.policy.door_burst => *last + self.policy.door_gap,
            _ => now,
        };
        if next <= now { Ok(()) } else { Err(next) }
    }

    /// Everything was tried: say why, rest, begin again.
    fn end_round(&mut self, env: &mut Env<'_>, id: FlowId) {
        let flow = self.flows.get_mut(&id).expect("listed by the caller");
        let failures = std::mem::take(&mut flow.failures);
        let step = flow.rounds.min(self.policy.backoff.len().saturating_sub(1));
        let rest = self.policy.backoff.get(step).copied().unwrap_or_default();
        flow.rounds += 1;
        flow.tried.clear();
        let jitter = env.range(0, 200);
        flow.not_before = env.now + rest + Duration::from_millis(u64::from(jitter));
        let at = flow.not_before;
        self.wake_by(at);
        if let Some(cause) = self.cause(&failures) {
            self.report(id, cause);
        }
    }

    /// The failure of the way that got furthest explains most.
    fn cause(&self, failures: &[(usize, bool, Stage, Reason)]) -> Option<Cause> {
        failures
            .iter()
            .map(|&(route, big, stage, reason)| match (stage, reason) {
                (_, Reason::Certificate | Reason::Unverified) => Cause::Certificate,
                (_, Reason::Auth) => Cause::UserRefused,
                (Stage::Resolve, _) => Cause::Dns,
                (Stage::Connect, Reason::Refused) => Cause::PortClosed,
                (Stage::Connect, Reason::Unreachable) => Cause::Offline,
                (Stage::Connect, _) => Cause::AddressSilent,
                (Stage::Security, Reason::RealityRejected) if big => Cause::KeyRefused,
                (Stage::Security, Reason::RealityRejected) => {
                    if self.routes[route].hellos.iter().any(|hello| hello.big) {
                        Cause::Other
                    } else {
                        Cause::KeyRefused
                    }
                }
                (Stage::Security, Reason::Timeout | Reason::Closed) => {
                    let key = &self.routes[route].key;
                    if big && self.memory.needs_big_hello.contains_key(key) {
                        Cause::BigHelloCut
                    } else {
                        Cause::HelloSilenced
                    }
                }
                (Stage::Proxy | Stage::Target, Reason::Timeout) => Cause::TargetSilent,
                _ => Cause::Other,
            })
            .max_by_key(|cause| match cause {
                Cause::Other => 0,
                Cause::Offline => 1,
                Cause::Dns => 2,
                Cause::AddressSilent => 3,
                Cause::PortClosed => 4,
                Cause::HelloSilenced => 5,
                Cause::BigHelloCut => 6,
                Cause::KeyRefused => 7,
                Cause::Certificate => 8,
                Cause::UserRefused => 9,
                Cause::TargetSilent => 10,
            })
    }

    fn report(&mut self, id: FlowId, cause: Cause) {
        let flow = self.flows.get_mut(&id).expect("listed by the caller");
        if flow.reported != Some(cause) {
            flow.reported = Some(cause);
            self.actions.push_back(Action::Stuck { flow: id, cause });
        }
    }

    /// The server answered a hello: what that says about this network.
    fn hello_answered(&mut self, now: Instant, route: usize, hello: usize) {
        let unix = self.unix_at(now);
        let route = &self.routes[route];
        let Some(hello) = route.hellos.get(hello).cloned() else {
            return;
        };
        let big_names: Vec<String> = route
            .hellos
            .iter()
            .filter(|hello| hello.big)
            .map(|hello| hello.name.clone())
            .collect();
        let Some(network) = self.network_memory(unix) else {
            return;
        };
        network.hellos.remove(&hello.name);
        if hello.big {
            network.big_hello_cut_at = 0;
        } else if big_names.iter().any(|name| {
            network
                .hellos
                .get(name)
                .is_some_and(|penalty| penalty.at(unix) > 0.4)
        }) {
            network.big_hello_cut_at = unix;
        }
    }

    fn silence(&self, rtt: Option<Duration>) -> Duration {
        let rtt = rtt.unwrap_or(Duration::from_millis(500));
        (rtt * self.policy.silence_rtts + self.policy.silence_base)
            .clamp(self.policy.silence_min, self.policy.silence_max)
    }

    fn drop_attempt(&mut self, id: AttemptId) {
        let Some(attempt) = self.attempts.remove(&id) else {
            return;
        };
        self.actions.push_back(Action::Drop { attempt: id });
        if let Some(flow) = self.flows.get_mut(&attempt.flow) {
            if flow.current == Some(id) {
                flow.current = None;
            }
            if flow.spare == Some(id) {
                flow.spare = None;
            }
        }
    }

    fn network_memory(&mut self, unix: i64) -> Option<&mut NetworkMemory> {
        let network = self
            .memory
            .networks
            .entry(self.network.clone()?)
            .or_default();
        network.seen_at = unix;
        Some(network)
    }

    fn unix_at(&self, now: Instant) -> i64 {
        let passed = now.saturating_duration_since(self.epoch).as_secs();
        self.unix + i64::try_from(passed).unwrap_or(i64::MAX)
    }

    fn wake_by(&mut self, at: Instant) {
        self.wake = Some(self.wake.map_or(at, |wake| wake.min(at)));
    }

    const fn take_id(&mut self) -> u64 {
        self.next_id += 1;
        self.next_id
    }
}

impl Attempt {
    /// Another connection should take over.
    const fn leaving(&self) -> bool {
        self.suspect || self.renewing
    }
}

impl Flow {
    /// The connection is gone or in doubt: look for a way at once. One that lasted wipes the
    /// slate; short ones in a row count as rounds, so their pauses grow.
    fn lost(&mut self, now: Instant) {
        let lasted = now.saturating_duration_since(self.used_since) >= LASTED;
        let rounds = if lasted { 0 } else { self.rounds + 1 };
        self.restart(now);
        self.rounds = rounds;
        if rounds > 3 {
            self.not_before =
                now + Duration::from_secs(1) * u32::try_from(rounds - 3).unwrap_or(30).min(30);
        }
    }

    /// A new round, at once.
    fn restart(&mut self, now: Instant) {
        self.tried.clear();
        self.failures.clear();
        self.rounds = 0;
        self.not_before = now;
    }
}

#[cfg(test)]
mod tests {
    use zray_machine::SeededRandom;

    use super::*;

    /// Also where nothing is spaced, and at a door that punished a crowd.
    #[test]
    fn handshakes_of_long_ago_are_not_kept() {
        for is_punished in [false, true] {
            let start = Instant::now();
            let network = Some("wifi".into());
            let mut pilot = Pilot::new(Policy::default(), Memory::default(), network, start, 0);
            let route = Route {
                key: "one".into(),
                door: "door".into(),
                hellos: Vec::new(),
                udp: true,
            };
            pilot.set_routes(start, vec![route]);
            pilot.open(start, Need::Chat, start + Duration::from_secs(15));
            if is_punished {
                let (next, wait) = (start, Duration::from_secs(1));
                pilot
                    .punished
                    .insert("door".into(), Punished { next, wait });
            }
            let (mut random, mut dials) = (SeededRandom(1), 0);
            for step in 0..300 {
                let unix_time = Duration::from_secs(10 * step);
                let now = start + unix_time;
                pilot.advance(&mut Env {
                    now,
                    unix_time,
                    random: &mut random,
                });
                while let Some(action) = pilot.poll_action() {
                    if let Action::Dial { attempt, .. } = action {
                        dials += 1;
                        pilot.failed(now, attempt, Stage::Connect, Reason::Refused);
                    }
                }
            }
            let kept = pilot.doors["door"].len();
            assert!(dials > 20 && kept < 10, "{kept} of {dials}");
        }
    }
}
