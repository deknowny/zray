//! The language of the control socket: one JSON object in a line, and one in reply.
//!
//! Here are only the words. The driver finds the inbound, checks the [`Guard`], changes the list,
//! writes it to the disk and then replies. Faults name places in the batch and never what stood
//! there: replies to bad requests end up in logs.
//!
//! Known: of a field given twice only the last one is seen, the JSON parser drops the others.

use std::collections::BTreeMap;
use std::time::Duration;

use serde_json::{Map, Value, json};

use crate::counters::Meters;
use crate::limits::Usage;
use crate::users::{Added, BadUser, Conflict, Origin, Removed, Snapshot, User, Users};

/// The longest request, without the end of the line.
pub const LONGEST: usize = 4 << 20;

/// A request.
#[derive(Debug)]
pub enum Command {
    Status,
    Users {
        inbound: String,
    },
    Add {
        inbound: String,
        users: Vec<User>,
        guard: Option<Guard>,
    },
    Remove {
        inbound: String,
        emails: Vec<String>,
        guard: Option<Guard>,
    },
    Stats,
    Online,
    Limits,
}

/// Change the list only if it is still the one the client has seen. A revision alone would not do:
/// a list started anew may come to the same number.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Guard {
    pub instance: String,
    pub revision: u64,
}

impl Guard {
    pub fn check(&self, instance: &str, users: &Users) -> Result<(), Fault> {
        if self.instance == instance && self.revision == users.revision() {
            Ok(())
        } else {
            Err(Fault::Stale)
        }
    }
}

/// Why nothing was done.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum Fault {
    #[error("{0}")]
    BadRequest(&'static str),
    #[error("{} users of the batch have a bad email or id, or unknown fields", .0.len())]
    BadUsers(Vec<usize>),
    #[error("{} users of the batch have a flow, and none is supported", .0.len())]
    Flow(Vec<usize>),
    #[error("the request is too long")]
    TooLarge,
    #[error("there is no such inbound")]
    UnknownInbound,
    #[error(transparent)]
    Conflict(#[from] Conflict),
    #[error("the list is not the one the request is for")]
    Stale,
}

impl Fault {
    #[must_use]
    pub fn reply(&self) -> String {
        let (code, at) = match self {
            Self::BadRequest(_) => ("bad_request", None),
            Self::BadUsers(at) => ("bad_request", Some(at)),
            Self::Flow(at) => ("unsupported_flow", Some(at)),
            Self::TooLarge => ("too_large", None),
            Self::UnknownInbound => ("unknown_inbound", None),
            Self::Conflict(Conflict { at }) => ("conflict", Some(at)),
            Self::Stale => ("stale", None),
        };
        let mut reply = json!({"error": code, "detail": self.to_string()});
        if let Some(at) = at {
            reply["at"] = json!(at);
        }
        line(&reply)
    }
}

impl Command {
    /// `line` is a request without the end of the line.
    pub fn parse(line: &[u8]) -> Result<Self, Fault> {
        if line.len() > LONGEST {
            return Err(Fault::TooLarge);
        }
        let mut fields = Fields(
            serde_json::from_slice(line).map_err(|_| Fault::BadRequest("not a JSON object"))?,
        );
        let name = fields.text("do", "`do` is not a string")?;
        let command = match name.as_str() {
            "status" => Self::Status,
            "stats" => Self::Stats,
            "online" => Self::Online,
            "limits" => Self::Limits,
            "users" => Self::Users {
                inbound: fields.inbound()?,
            },
            "add" => Self::Add {
                inbound: fields.inbound()?,
                guard: fields.guard()?,
                users: read_users(fields.list("users", "`users` is not a list")?)?,
            },
            "remove" => Self::Remove {
                inbound: fields.inbound()?,
                guard: fields.guard()?,
                emails: fields
                    .list("emails", "`emails` is not a list")?
                    .into_iter()
                    .map(|email| match email {
                        Value::String(email) => Ok(email),
                        _ => Err(Fault::BadRequest("`emails` are not strings")),
                    })
                    .collect::<Result<_, _>>()?,
            },
            _ => return Err(Fault::BadRequest("unknown command")),
        };
        // A field nobody has read may be one the client relies on.
        if fields.0.is_empty() {
            Ok(command)
        } else {
            Err(Fault::BadRequest("unknown field"))
        }
    }
}

/// What is left of an object while it is read.
struct Fields(Map<String, Value>);

impl Fields {
    fn text(&mut self, name: &str, fault: &'static str) -> Result<String, Fault> {
        match self.0.remove(name) {
            Some(Value::String(text)) => Ok(text),
            _ => Err(Fault::BadRequest(fault)),
        }
    }

    fn list(&mut self, name: &str, fault: &'static str) -> Result<Vec<Value>, Fault> {
        match self.0.remove(name) {
            Some(Value::Array(list)) => Ok(list),
            _ => Err(Fault::BadRequest(fault)),
        }
    }

    fn inbound(&mut self) -> Result<String, Fault> {
        self.text("inbound", "`inbound` is not a string")
    }

    fn guard(&mut self) -> Result<Option<Guard>, Fault> {
        let fault = Fault::BadRequest("`if_revision` and `instance` go together");
        match (self.0.remove("if_revision"), self.0.remove("instance")) {
            (None, None) => Ok(None),
            (Some(revision), Some(Value::String(instance))) => {
                let revision = revision.as_u64().ok_or(fault)?;
                Ok(Some(Guard { instance, revision }))
            }
            _ => Err(fault),
        }
    }
}

fn read_users(list: Vec<Value>) -> Result<Vec<User>, Fault> {
    let (mut users, mut bad, mut with_flow) = (Vec::with_capacity(list.len()), vec![], vec![]);
    for (at, user) in list.into_iter().enumerate() {
        let Value::Object(user) = user else {
            bad.push(at);
            continue;
        };
        let mut user = Fields(user);
        match user.0.remove("flow") {
            None | Some(Value::Null) => {}
            Some(Value::String(flow)) if flow.is_empty() => {}
            Some(_) => with_flow.push(at),
        }
        match read_user(&mut user) {
            Ok(read) if user.0.is_empty() => users.push(read),
            _ => bad.push(at),
        }
    }
    if !bad.is_empty() {
        Err(Fault::BadUsers(bad))
    } else if !with_flow.is_empty() {
        Err(Fault::Flow(with_flow))
    } else {
        Ok(users)
    }
}

fn read_user(fields: &mut Fields) -> Result<User, BadUser> {
    let email = fields.text("email", "").map_err(|_| BadUser::Email)?;
    let id = fields.text("id", "").map_err(|_| BadUser::Id)?;
    User::new(&email, &id)
}

/// One inbound in the reply to `status`.
#[derive(Clone, Debug)]
pub struct Inbound<'a> {
    pub name: &'a str,
    pub revision: u64,
    pub users: usize,
    pub origin: Origin,
    /// Whether the disk has the list as it is now.
    pub is_saved: bool,
    /// How many connections, and sessions of Mux that failed, ended for which reason.
    pub ended: BTreeMap<&'static str, u64>,
    /// Datagrams there was no room for, or no way.
    pub lost: u64,
    /// For how long Mux connections stood still because of slow targets, all together.
    pub stood: Duration,
    pub names: Names,
}

/// Open files of the process, the most there may be.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Files {
    /// By the limits.
    pub needed: usize,
    /// By the system; `None`: it does not say. Only Linux does.
    pub allowed: Option<usize>,
}

/// How busy the system's resolver is.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Names {
    /// Names that are looked for now.
    pub now: usize,
    /// How many times a name had to wait because its user had too many.
    pub waited_for_own: u64,
    /// The same because all together had.
    pub waited_for_all: u64,
}

/// `instance` is another one after every start: counters began anew then.
#[must_use]
pub fn status<'a>(
    version: &str,
    instance: &str,
    uptime: Duration,
    files: Files,
    inbounds: impl IntoIterator<Item = Inbound<'a>>,
) -> String {
    let inbounds = inbounds.into_iter().map(|inbound| {
        json!({
            "inbound": inbound.name,
            "revision": inbound.revision,
            "users": inbound.users,
            "list": match inbound.origin {
                Origin::New => "new",
                Origin::Loaded | Origin::Reduced => "loaded",
                Origin::Damaged => "damaged",
            },
            "saved": inbound.is_saved,
            "ended": inbound.ended,
            "lost_datagrams": inbound.lost,
            "mux_stood_ms": u64::try_from(inbound.stood.as_millis()).unwrap_or(u64::MAX),
            "names": {
                "now": inbound.names.now,
                "waited_for_own": inbound.names.waited_for_own,
                "waited_for_all": inbound.names.waited_for_all,
            },
        })
    });
    line(&json!({
        "version": version,
        "instance": instance,
        "uptime": uptime.as_secs(),
        "files": {"needed": files.needed, "allowed": files.allowed},
        "inbounds": inbounds.collect::<Vec<_>>(),
    }))
}

/// The reply holds credentials.
#[must_use]
pub fn users(users: &Snapshot) -> String {
    let list = users
        .iter()
        .map(|user| json!({"email": user.email(), "id": user.id().expose()}));
    line(&json!({"revision": users.revision(), "users": list.collect::<Vec<_>>()}))
}

/// `revision` is that of the list after the change.
#[must_use]
pub fn added(revision: u64, done: Added, is_saved: bool) -> String {
    line(&json!({
        "revision": revision,
        "added": done.added,
        "already": done.already,
        "saved": is_saved,
    }))
}

/// `revision` is that of the list after the change, `closed` how many connections had to end.
#[must_use]
pub fn removed(revision: u64, done: &Removed, closed: usize, is_saved: bool) -> String {
    line(&json!({
        "revision": revision,
        "removed": done.users.len(),
        "absent": done.absent,
        "permanent": done.permanent,
        "closed": closed,
        "saved": is_saved,
    }))
}

#[must_use]
pub fn stats(instance: &str, meters: &Meters) -> String {
    let stat = meters
        .traffic()
        .map(|(name, value)| json!({"name": name, "value": value}));
    line(&json!({"instance": instance, "stat": stat.collect::<Vec<_>>()}))
}

#[must_use]
pub fn online(meters: &Meters) -> String {
    let users = meters
        .online()
        .map(|email| format!("user>>>{email}>>>online"));
    line(&json!({"users": users.collect::<Vec<_>>()}))
}

/// Limits by the names of their inbounds.
#[must_use]
pub fn limits<'a>(inbounds: impl IntoIterator<Item = (&'a str, [Usage; 8])>) -> String {
    let limits = inbounds.into_iter().flat_map(|(inbound, usage)| {
        usage.map(|usage| {
            json!({
                "inbound": inbound,
                "name": usage.name,
                "limit": usage.limit,
                "used": usage.used,
                "hits": usage.hits,
            })
        })
    });
    line(&json!({"limits": limits.collect::<Vec<_>>()}))
}

fn line(reply: &Value) -> String {
    let mut line = reply.to_string();
    line.push('\n');
    line
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::connection::Traffic;
    use crate::counters::{Counters, Kind, Presence};

    const ID: &str = "3f9d2b61-7c05-4e8a-b1d4-6a7e90c2f358";

    fn parse(request: &Value) -> Result<Command, Fault> {
        Command::parse(request.to_string().as_bytes())
    }

    fn read(reply: &str) -> Value {
        assert_eq!(reply.find('\n'), Some(reply.len() - 1));
        serde_json::from_str(reply).unwrap()
    }

    #[test]
    fn a_list_is_changed_by_requests() {
        let mut list = Users::default();
        for flow in [json!(null), json!("")] {
            let user = json!({"email": "a", "id": ID, "flow": flow});
            let request = json!({"do": "add", "inbound": "in", "users": [user]});
            let Ok(Command::Add {
                inbound,
                users,
                guard: None,
            }) = parse(&request)
            else {
                panic!("not read");
            };
            assert_eq!(inbound, "in");
            list.add(users).unwrap();
        }
        let expected = json!({"revision": 1, "users": [{"email": "a", "id": ID}]});
        assert_eq!(read(&users(&list.snapshot())), expected);

        let request = json!({"do": "remove", "inbound": "in", "emails": ["a", "b"]});
        let Ok(Command::Remove { emails, .. }) = parse(&request) else {
            panic!("not read");
        };
        let done = list.remove(emails.iter().map(String::as_str));
        let expected = json!({
            "revision": 2, "removed": 1, "absent": 1, "permanent": 0, "closed": 3, "saved": false,
        });
        assert_eq!(read(&removed(list.revision(), &done, 3, false)), expected);
    }

    #[test]
    fn a_batch_says_which_users_are_wrong_but_not_who_they_are() {
        let good = json!({"email": "a", "id": ID});
        let flow = json!({"email": "a", "id": ID, "flow": "secret-flow"});
        let bad_id = json!({"email": "a", "id": "secret-id"});
        let bad_email = json!({"email": "secret email", "id": ID});
        let number = json!(1);
        let unknown = json!({"email": "a", "id": ID, "secret": 1});
        for (batch, code, at) in [
            (json!([good, flow]), "unsupported_flow", json!([1])),
            (
                json!([bad_id, good, bad_email, number, unknown]),
                "bad_request",
                json!([0, 2, 3, 4]),
            ),
        ] {
            let fault = parse(&json!({"do": "add", "inbound": "in", "users": batch})).unwrap_err();
            let reply = fault.reply();
            assert!(!reply.contains("secret"), "{reply}");
            let reply = read(&reply);
            assert_eq!((&reply["error"], &reply["at"]), (&json!(code), &at));
        }
        let conflict = Fault::from(Conflict { at: vec![4, 7] }).reply();
        let conflict = read(&conflict);
        assert_eq!(conflict["error"], "conflict");
        assert_eq!(conflict["at"], json!([4, 7]));
    }

    #[test]
    fn requests_that_are_not_understood_do_nothing() {
        for request in [
            json!([]),
            json!({}),
            json!({"do": 1}),
            json!({"do": "stop"}),
            json!({"do": "stats", "reset": true}),
            json!({"do": "users"}),
            json!({"do": "add", "inbound": "in"}),
            json!({"do": "remove", "inbound": "in", "emails": [1]}),
            json!({"do": "remove", "inbound": "in", "emails": [], "if_revision": 1}),
            json!({"do": "remove", "inbound": "in", "emails": [], "instance": "x"}),
            json!({"do": "remove", "inbound": "in", "emails": [], "instance": "x", "if_revision": -1}),
        ] {
            let fault = parse(&request).unwrap_err();
            assert!(matches!(fault, Fault::BadRequest(_)), "{request}");
        }
        assert!(Command::parse(b"{\"do\":\"stats\"").is_err());
        let long = vec![b' '; LONGEST + 1];
        assert_eq!(Command::parse(&long).unwrap_err(), Fault::TooLarge);
    }

    #[test]
    fn a_guard_wants_the_same_start_and_the_same_revision() {
        let request = json!({
            "do": "remove", "inbound": "in", "emails": [], "instance": "x", "if_revision": 1,
        });
        let Ok(Command::Remove {
            guard: Some(guard), ..
        }) = parse(&request)
        else {
            panic!("not read");
        };
        let mut users = Users::default();
        assert_eq!(guard.check("x", &users), Err(Fault::Stale));
        users.add(vec![User::new("a", ID).unwrap()]).unwrap();
        assert_eq!(guard.check("x", &users), Ok(()));
        assert_eq!(guard.check("y", &users), Err(Fault::Stale));
    }

    #[test]
    fn replies_say_what_the_server_knows() {
        let mut counters = Counters::default();
        let user = Presence::new(counters.meter(Kind::User, "a"));
        user.meter().add(Traffic { up: 1, down: 2 });
        let expected = json!({"instance": "x", "stat": [
            {"name": "user>>>a>>>traffic>>>uplink", "value": 1},
            {"name": "user>>>a>>>traffic>>>downlink", "value": 2},
        ]});
        assert_eq!(read(&stats("x", &counters.all())), expected);
        let expected = json!({"users": ["user>>>a>>>online"]});
        assert_eq!(read(&online(&counters.all())), expected);

        let inbound = Inbound {
            name: "in",
            revision: 0,
            users: 0,
            origin: Origin::Damaged,
            is_saved: true,
            ended: BTreeMap::from([("done", 7)]),
            lost: 8,
            stood: Duration::from_millis(9),
            names: Names {
                now: 1,
                waited_for_own: 2,
                waited_for_all: 3,
            },
        };
        let expected = json!({"version": "1", "instance": "x", "uptime": 5,
            "files": {"needed": 100, "allowed": null}, "inbounds": [
            {
                "inbound": "in", "revision": 0, "users": 0, "list": "damaged", "saved": true,
                "ended": {"done": 7}, "lost_datagrams": 8, "mux_stood_ms": 9,
                "names": {"now": 1, "waited_for_own": 2, "waited_for_all": 3},
            },
        ]});
        let uptime = Duration::from_secs(5);
        let files = Files {
            needed: 100,
            allowed: None,
        };
        assert_eq!(read(&status("1", "x", uptime, files, [inbound])), expected);

        let usage = Usage {
            name: "unknown",
            limit: None,
            used: 3,
            hits: 4,
        };
        let reply = read(&limits([("in", [usage; 8])]));
        let expected = json!(
            {"inbound": "in", "name": "unknown", "limit": null, "used": 3, "hits": 4}
        );
        assert_eq!(reply["limits"][3], expected);
    }
}
