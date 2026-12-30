//! What sharing connections needs of a connection, whichever version of HTTP it speaks.
//!
//! The pool chooses between connections, the tunnels send requests on them. What a question to
//! the server is and what counts as an answer is each connection's own.

use std::collections::BTreeSet;
use std::time::Instant;

use zray_machine::{DialError, Env, LinkId, LinkState, Pipe};

use super::h2::Field;
use super::h2::pool::Sharing;

/// The connections as the driver has them.
pub(crate) trait Lines {
    /// What a connection's bytes or streams go through.
    type Wire;

    /// Asks for a connection.
    fn open(&mut self) -> LinkId;
    /// See [`zray_machine::Links::renew`].
    fn renew(&mut self) -> LinkId {
        self.open()
    }
    /// `code`: see [`Carrier::close_code`].
    fn close(&mut self, id: LinkId, code: u32);
    /// The wire may be missing until the connection is open.
    fn get(&mut self, id: LinkId) -> Option<(&LinkState, Option<&mut Self::Wire>)>;

    /// The connections something may have happened to since the last time, but for what was done
    /// through [`Lines::get`]. `None`: not known, it may be any.
    fn take_touched(&mut self) -> Option<BTreeSet<LinkId>> {
        None
    }

    fn wire(&mut self, id: LinkId) -> Option<&mut Self::Wire> {
        self.get(id)?.1
    }
}

/// What the methods of `C` take beside their own arguments.
pub(crate) type Wire<C> = <<C as Carrier>::Lines as Lines>::Wire;

/// What [`Carrier::check`] found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Health {
    Good,
    /// Silent for a while and not asked: the next request finds out.
    Quiet,
    /// Asked; the answer or its absence comes soon.
    Asked,
    /// Asked, and the answer should have been here.
    Late,
    /// Silent for too long. It may come back.
    Doubtful,
}

/// See [`Carrier::pulse`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Pulse {
    Alive,
    /// Look again then.
    Unknown(Instant),
    Silent,
}

/// What the server has said to a request so far.
pub(crate) struct Reply<'a> {
    /// Of the final headers. `None`: they are not here yet.
    pub status: Option<u16>,
    pub fields: &'a [Field],
    pub trailers: &'a [Field],
    /// Ends with the response.
    pub body: &'a mut Pipe,
    /// The response ended early.
    pub broken: Option<&'a DialError>,
}

/// How far what fills a closed window has come.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Reach {
    /// Nobody knows, and there is no asking.
    Unknown,
    /// The server has not said yet that it has all of it.
    Underway,
    /// It said so then.
    There(Instant),
}

/// One connection that carries many requests. Time is that of the last [`Carrier::receive`].
pub(crate) trait Carrier: Send + Sized + 'static {
    /// The protocol the TLS below must have chosen, if it chose any.
    const ALPN: &'static str;
    /// Whether a new request that got no connection of its own asks a silent one first.
    const IS_LAST_RESORT: bool = false;
    type Lines: Lines;

    /// For a connection that is open now.
    fn new(env: &mut Env<'_>, sharing: &Sharing, wire: &mut Wire<Self>) -> Self;
    /// Reads what came. An error is the end of the connection; what arrived before it is in the
    /// replies.
    fn receive(&mut self, now: Instant, wire: &mut Wire<Self>) -> Result<(), DialError>;
    /// Instead of [`Carrier::receive`] when nothing happened to the wire: only time went by. `false`:
    /// this is not enough, somebody waits for something.
    fn rest(&mut self, _now: Instant) -> bool {
        false
    }
    /// Asked nothing, in no doubt and no [`Carrier::set_replacement`]: what happens to the others does
    /// not matter to it. `false`: it may.
    fn is_calm(&self) -> bool {
        false
    }
    /// Whether the last [`Carrier::receive`] found something new from the server. The next one, even
    /// at the same moment, does not find it again.
    fn has_news(&self) -> bool;
    /// Another connection to the server has heard something: the network works.
    fn heard_elsewhere(&mut self) {}
    /// The connection broke. What came before may still be read.
    fn fail(&mut self, now: Instant, error: &DialError, wire: Option<&mut Wire<Self>>);
    /// After [`Carrier::fail`]: reads more of a response that came whole or in part before that, but
    /// did not fit into its body. `true`: there is something to take.
    fn drain(&mut self, _id: u64, _wire: &mut Wire<Self>) -> bool {
        false
    }
    /// Lets the server send more, once what came was taken.
    fn credit(&mut self, _wire: &mut Wire<Self>) {}
    fn now(&self) -> Instant;
    fn wake_at(&self) -> Option<Instant>;
    /// What the server is told when nobody needs the connection any more.
    fn close_code(&self) -> u32 {
        0
    }

    // Requests.

    /// Sends a request's headers; `is_last`: it has no body.
    fn request(&mut self, fields: &[Field], is_last: bool, wire: &mut Wire<Self>) -> u64;
    /// Moves a request's body from a pipe, one frame at most; the pipe's end ends the request.
    fn send_from(&mut self, id: u64, from: &mut Pipe, wire: &mut Wire<Self>) -> bool;
    /// The same, but the pipe's end is not told yet.
    fn send_data(&mut self, id: u64, from: &mut Pipe, wire: &mut Wire<Self>) -> bool;
    /// Whether the request can take no more body: all sent, or the server does not want it.
    fn is_sent(&self, id: u64) -> bool;
    /// The server stopped taking the body or the connection ended, and some of what
    /// [`Carrier::send_from`] took did not go out. `false` also if nobody knows.
    fn is_cut(&self, _id: u64) -> bool {
        false
    }
    /// Some of what [`Carrier::send_from`] took still waits here.
    fn has_unsent(&self, _id: u64) -> bool {
        false
    }
    /// The whole body went out, but the server has not confirmed it, and giving the request up now may
    /// lose some. `false` also if nobody knows.
    fn is_unconfirmed(&self, _id: u64) -> bool {
        false
    }
    /// [`Carrier::is_in_line`] and [`Carrier::reach`] tell.
    const KNOWS_LINE: bool = false;
    /// Some of the request's body, or the headers of one without a body, waits for the line: in the wire,
    /// or because the wire is full. A closed window of the server does not count. `false` also if nobody
    /// knows.
    fn is_in_line(&self, _id: u64, _wire: &Wire<Self>) -> bool {
        false
    }
    /// `Some`: the request [is in line](Carrier::is_in_line), and if the line takes nothing more, from anybody,
    /// it is lost then.
    fn in_line_until(&mut self, _id: u64, _wire: &Wire<Self>) -> Option<Instant> {
        None
    }
    /// Whether a window is closed because the server wants no more, or because it has not seen yet what
    /// filled it. May ask the server. Of [`Reach::Underway`] also when to look again if nothing comes before.
    fn reach(&mut self, _id: u64, _wire: &mut Wire<Self>) -> (Reach, Option<Instant>) {
        (Reach::Unknown, None)
    }
    /// How many bytes the line has taken from the wire so far, and how many wait there for it. Zeros if
    /// nobody knows.
    fn line(_wire: &Wire<Self>) -> (u64, usize) {
        (0, 0)
    }
    /// The same as [`Carrier::request`], but the request itself is the question whether the connection is
    /// alive. `asks_along`: another one goes right behind it.
    fn try_request(
        &mut self,
        fields: &[Field],
        is_last: bool,
        _asks_along: bool,
        wire: &mut Wire<Self>,
    ) -> u64 {
        self.request(fields, is_last, wire)
    }
    fn reply(&mut self, id: u64) -> Option<Reply<'_>>;
    /// How much of the response's body waits here. 0 also where most of it waits elsewhere, and nobody
    /// says how much: giving it up would not be worth it.
    fn unread(&self, _id: u64) -> usize {
        0
    }
    /// The server has said itself that it did nothing with the request, so another one may take its
    /// place.
    fn is_refused(&self, _id: u64) -> bool {
        false
    }
    /// The requests something came for, or whose response ended or broke, since the last time.
    /// `false`: the connection does not know, it may be any.
    fn take_changed(&mut self, _changed: &mut Vec<u64>) -> bool {
        false
    }
    /// Nobody needs the request any more.
    fn forget(&mut self, id: u64, wire: &mut Wire<Self>);

    // Whether it takes another request.

    /// Whether the server takes one more now.
    fn has_place(&self) -> bool;
    /// Whether it takes one without questions as soon as one of those it has is given up. Not so where the
    /// server has to say first that there is room again.
    fn has_place_after_one(&self) -> bool {
        self.is_good()
    }
    /// Answers nobody reads take the place of others: whoever has a choice goes elsewhere.
    fn is_clogged(&self) -> bool {
        false
    }
    /// So much so that a second connection should be opened for the next ones, and nothing speaks
    /// against this one otherwise: one that is asked whether it lives may need that handshake itself.
    fn wants_relief(&self) -> bool {
        false
    }
    /// The server closes the connection when the running requests end.
    fn is_leaving(&self) -> bool;
    /// How many of our requests it took before it said so, if that was in the middle of the work: the
    /// limit it has for one connection, as it seems.
    fn took_at_most(&self) -> Option<u32> {
        None
    }
    /// How many requests it has begun to answer, counted up to the last of them.
    fn answered(&self) -> u32 {
        0
    }
    /// It has seen no request yet.
    fn is_fresh(&self) -> bool;
    /// Uploads were held back by what the server takes over one connection. Says so once.
    fn take_limited(&mut self) -> bool {
        false
    }

    // Whether it is alive.

    /// Whether a new request may go here now. Asks a connection that is quiet if it is alive.
    fn check(&mut self, wire: &mut Wire<Self>) -> Health;
    /// Whether [`Carrier::try_request`] and what belongs to it do anything.
    const TRIES: bool = false;
    /// The same as [`Carrier::check`], but it asks nothing.
    fn look(&self) -> Health {
        Health::Good
    }
    /// The server has said nothing for a while.
    fn is_quiet(&self) -> bool {
        false
    }
    /// Another number whenever the server has said something.
    fn words(&self) -> u64 {
        0
    }
    /// When the answer to the present question should be here.
    fn answer_due(&self) -> Option<Instant> {
        None
    }
    /// The first word after a tried request is late: asks whether the server is silent or only that
    /// response. Once for a question.
    fn ask_late(&mut self, _wire: &mut Wire<Self>) {}
    /// What the last tried request has shown, once: whether the server waited for the application's data
    /// before it began its response.
    fn take_held(&mut self) -> Option<bool> {
        None
    }
    /// Whether the server has shown that it begins a response before it has any of the application's data. Then
    /// a request without a body and without any word after it shows that the connection is dead.
    fn trust_answers(&mut self, _is_early: bool) {}
    /// Tried requests are no questions any more.
    fn stop_trying(&mut self) {}
    /// Asks the same for a request that waits for another connection. One that may ask only so often
    /// keeps the last question for a request of its own.
    fn ask_beside(&mut self, wire: &mut Wire<Self>) {
        self.check(wire);
    }
    /// Silent for so long that the network may have forgotten it, and it may not ask any more: a
    /// request would find out for itself.
    fn is_forgotten(&self) -> bool {
        false
    }
    /// The same for one that nobody uses. Of one in use something should have been heard by then, so it
    /// is rather dead.
    fn is_unsure(&self) -> bool {
        false
    }
    /// Takes a request now, without questions.
    fn is_good(&self) -> bool;
    /// Asked, and the answer should have been here.
    fn is_late(&self) -> bool;
    /// Silent for longer than an answer takes, or left behind on another network.
    fn is_doubtful(&self) -> bool;
    /// If it was asked: when even a jammed network would have brought the answer. Silent for longer, it is rather
    /// dead than slow.
    fn overdue_at(&self) -> Option<Instant> {
        None
    }
    /// Silent for too long, and not because we know that the network changed.
    fn is_silent(&self) -> bool;
    /// The network under it changed, and it has not answered since.
    fn is_suspect(&self) -> bool;
    /// The same, and nobody uses it, so nobody needs the answer.
    fn is_left_behind(&self) -> bool {
        false
    }
    /// The server has not said a word yet.
    fn is_unheard(&self) -> bool;
    /// Whether another connection should be opened because of the present question. Once.
    fn wants_spare(&mut self) -> bool;
    /// Asks again. `is_suspect`: it is probably dead, so new requests do not wait for the answer.
    fn question(&mut self, is_suspect: bool);
    /// Sends new requests elsewhere until something comes.
    fn shun(&mut self);
    /// Opened because another one fell silent, and that one is still in doubt. When both are
    /// silent the network is rather slow than dead: this one gets the longest patience.
    fn set_replacement(&mut self, is_replacement: bool);
    /// Whether there is a sign of life after the request sent at `since`.
    fn pulse(&mut self, since: Instant, wire: &mut Wire<Self>) -> Pulse;
}
