//! HTTP/2 connections for the pool and the tunnels.

use std::collections::BTreeSet;
use std::time::Instant;

use zray_machine::{DialError, Duplex, Env, LinkId, LinkState, Links, Multiplexer, Pipe, Streams};

use super::super::carrier::{Carrier, Health, Lines, Pulse, Reach, Reply};
use super::Field;
use super::connection::Connection;
use super::pool::Sharing;
use super::tunnels::Tunnels;

impl Lines for Links {
    type Wire = Duplex;

    fn open(&mut self) -> LinkId {
        Self::open(self)
    }

    fn renew(&mut self) -> LinkId {
        Self::renew(self)
    }

    fn close(&mut self, id: LinkId, _code: u32) {
        Self::close(self, id);
    }

    fn get(&mut self, id: LinkId) -> Option<(&LinkState, Option<&mut Duplex>)> {
        let entry = self.serve(id)?;
        Some((&entry.state, Some(&mut entry.pipes)))
    }

    fn take_touched(&mut self) -> Option<BTreeSet<LinkId>> {
        Some(Self::take_touched(self))
    }
}

/// Zero belongs to no request.
pub(super) fn number(id: u64) -> u32 {
    id.try_into().unwrap_or(0)
}

impl Carrier for Connection {
    const ALPN: &'static str = "h2";
    const IS_LAST_RESORT: bool = true;
    type Lines = Links;

    fn new(env: &mut Env<'_>, sharing: &Sharing, wire: &mut Duplex) -> Self {
        let mut connection = Self::new(env.now, sharing.keep_alive, wire);
        connection.silence = sharing.silence;
        connection.counts_pings = sharing.counts_pings;
        connection.asks_behind = sharing.has_early_answers;
        connection
    }

    const KNOWS_LINE: bool = true;

    fn is_in_line(&self, id: u64, wire: &Duplex) -> bool {
        Self::is_in_line(self, number(id), wire)
    }

    fn in_line_until(&mut self, id: u64, wire: &Duplex) -> Option<Instant> {
        Self::in_line_until(self, number(id), wire)
    }

    fn reach(&mut self, id: u64, wire: &mut Duplex) -> (Reach, Option<Instant>) {
        self.reach_until(number(id), wire)
    }

    fn line(wire: &Duplex) -> (u64, usize) {
        let taken = wire.up.removed();
        // With what the driver has yet to pass on.
        (taken, (wire.up.added() - taken) as usize)
    }

    fn has_news(&self) -> bool {
        Self::has_news(self)
    }

    fn heard_elsewhere(&mut self) {
        Self::heard_elsewhere(self);
    }

    fn receive(&mut self, now: Instant, wire: &mut Duplex) -> Result<(), DialError> {
        let result = Self::receive(self, now, wire);
        if result.is_err() {
            // Nothing goes out after this.
            self.cut(wire);
        }
        result
    }

    fn rest(&mut self, now: Instant) -> bool {
        Self::rest(self, now)
    }

    fn is_calm(&self) -> bool {
        Self::is_calm(self)
    }

    fn fail(&mut self, now: Instant, _error: &DialError, wire: Option<&mut Duplex>) {
        if let Some(wire) = wire {
            self.cut(wire);
            // Its own complaint adds nothing.
            let _ = Self::receive(self, now, wire);
        }
    }

    fn credit(&mut self, wire: &mut Duplex) {
        Self::credit(self, wire);
    }

    fn now(&self) -> Instant {
        Self::now(self)
    }

    fn wake_at(&self) -> Option<Instant> {
        Self::wake_at(self)
    }

    fn request(&mut self, fields: &[Field], is_last: bool, wire: &mut Duplex) -> u64 {
        Self::request(self, fields, is_last, wire).into()
    }

    fn unread(&self, id: u64) -> usize {
        Self::unread(self, number(id))
    }

    fn try_request(
        &mut self,
        fields: &[Field],
        is_last: bool,
        asks_along: bool,
        wire: &mut Duplex,
    ) -> u64 {
        Self::try_request(self, fields, is_last, asks_along, wire).into()
    }

    fn send_from(&mut self, id: u64, from: &mut Pipe, wire: &mut Duplex) -> bool {
        self.send_body(number(id), from, true, wire)
    }

    fn send_data(&mut self, id: u64, from: &mut Pipe, wire: &mut Duplex) -> bool {
        self.send_body(number(id), from, false, wire)
    }

    fn is_sent(&self, id: u64) -> bool {
        Self::is_sent(self, number(id))
    }

    fn is_cut(&self, id: u64) -> bool {
        Self::is_cut(self, number(id))
    }

    fn reply(&mut self, id: u64) -> Option<Reply<'_>> {
        let exchange = self.exchange(number(id))?;
        let answer = exchange.answer.as_ref();
        Some(Reply {
            status: answer.map(|answer| answer.status),
            fields: answer.map_or(&[], |answer| &answer.fields),
            trailers: &exchange.trailers,
            body: &mut exchange.body,
            broken: exchange.broken.as_ref(),
        })
    }

    fn is_refused(&self, id: u64) -> bool {
        Self::is_refused(self, number(id))
    }

    fn take_changed(&mut self, changed: &mut Vec<u64>) -> bool {
        changed.extend(Self::take_changed(self).into_iter().map(u64::from));
        true
    }

    fn forget(&mut self, id: u64, wire: &mut Duplex) {
        Self::forget(self, number(id), wire);
    }

    fn take_limited(&mut self) -> bool {
        Self::take_limited(self)
    }

    fn check(&mut self, wire: &mut Duplex) -> Health {
        Self::check(self, wire)
    }

    const TRIES: bool = true;

    fn look(&self) -> Health {
        Self::look(self)
    }

    fn is_quiet(&self) -> bool {
        Self::is_quiet(self)
    }

    fn words(&self) -> u64 {
        Self::words(self)
    }

    fn answer_due(&self) -> Option<Instant> {
        Self::spare_at(self)
    }

    fn ask_late(&mut self, wire: &mut Duplex) {
        Self::ask_late(self, wire);
    }

    fn take_held(&mut self) -> Option<bool> {
        Self::take_held(self)
    }

    fn trust_answers(&mut self, is_early: bool) {
        Self::trust_answers(self, is_early);
    }

    fn stop_trying(&mut self) {
        Self::stop_trying(self);
    }

    fn ask_beside(&mut self, wire: &mut Duplex) {
        Self::ask_beside(self, wire);
    }

    fn is_forgotten(&self) -> bool {
        Self::is_forgotten(self)
    }

    fn is_unsure(&self) -> bool {
        Self::is_unsure(self)
    }

    fn has_place(&self) -> bool {
        Self::has_place(self)
    }

    fn has_place_after_one(&self) -> bool {
        Self::has_place_after_one(self)
    }

    fn is_clogged(&self) -> bool {
        Self::is_clogged(self)
    }

    fn wants_relief(&self) -> bool {
        Self::wants_relief(self)
    }

    fn is_leaving(&self) -> bool {
        Self::is_leaving(self)
    }

    fn took_at_most(&self) -> Option<u32> {
        Self::took_at_most(self)
    }

    fn answered(&self) -> u32 {
        Self::answered(self)
    }

    fn is_fresh(&self) -> bool {
        Self::is_fresh(self)
    }

    fn is_good(&self) -> bool {
        Self::is_good(self)
    }

    fn is_late(&self) -> bool {
        Self::is_late(self)
    }

    fn is_doubtful(&self) -> bool {
        Self::is_doubtful(self)
    }

    fn overdue_at(&self) -> Option<Instant> {
        Self::overdue_at(self)
    }

    fn is_silent(&self) -> bool {
        Self::is_silent(self)
    }

    fn is_suspect(&self) -> bool {
        Self::is_suspect(self)
    }

    fn is_left_behind(&self) -> bool {
        Self::is_left_behind(self)
    }

    fn is_unheard(&self) -> bool {
        Self::is_unheard(self)
    }

    fn wants_spare(&mut self) -> bool {
        Self::wants_spare(self)
    }

    fn question(&mut self, is_suspect: bool) {
        Self::question(self, is_suspect);
    }

    fn shun(&mut self) {
        Self::shun(self);
    }

    fn set_replacement(&mut self, is_replacement: bool) {
        self.is_replacement = is_replacement;
    }

    fn pulse(&mut self, since: Instant, wire: &mut Duplex) -> Pulse {
        Self::pulse(self, since, wire)
    }
}

impl Multiplexer for Tunnels<Connection> {
    fn advance(&mut self, env: &mut Env<'_>, streams: &mut Streams, links: &mut Links) {
        self.run(env, streams, links);
    }

    fn network_changed(&mut self, now: Instant) {
        self.leave_network(now);
    }

    fn revive(&mut self, now: Instant) {
        self.wake_up(now);
    }

    fn max_piece(&self) -> usize {
        self.max_piece
    }

    fn holds_answers(&self) -> bool {
        true
    }

    fn wake_at(&self) -> Option<Instant> {
        self.next_wake()
    }
}
