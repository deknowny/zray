//! Who may use a VLESS inbound.
//!
//! A [`Roster`] is built once from the configured entries and never changes, so any number of
//! connections can share it behind an `Arc` without locks.
//!
//! A client may overwrite two bytes of its UUID with a route number (offsets 6 and 7, big-endian).
//! Those bytes identify nobody: [`Roster::admit`] ignores them when it looks for the owner of the
//! UUID and hands them back as [`Admission::route`].

use std::collections::{HashMap, HashSet, hash_map::Entry as Slot};
use std::fmt;

use thiserror::Error;
use uuid::Uuid;

/// One configured user. `profile` is whatever the inbound keeps per user (level, flow); the
/// roster stores it untouched.
#[derive(Clone)]
pub struct Member<P> {
    /// The UUID exactly as configured, including the two route bytes.
    pub id: Uuid,
    /// The optional e-mail that names the user in logs; empty means unnamed.
    pub email: String,
    /// Data the inbound needs once the user is known.
    pub profile: P,
}

/// The UUID is the user's only credential, so it is left out.
impl<P: fmt::Debug> fmt::Debug for Member<P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Member")
            .field("email", &self.email)
            .field("profile", &self.profile)
            .finish_non_exhaustive()
    }
}

/// A list of users that cannot be served. Positions count from zero; UUIDs are never printed.
#[derive(Clone, Debug, Error, PartialEq, Eq)]
pub enum RosterError {
    /// Two entries have the same UUID once the route bytes are ignored.
    #[error("users {first} and {second} share a UUID (its 7th and 8th bytes do not count)")]
    SharedId {
        /// Position of the entry that came first.
        first: usize,
        /// Position of the entry that repeats it.
        second: usize,
    },
    /// Two entries have the same e-mail, ignoring ASCII case.
    #[error("user {position} repeats the email {email:?}")]
    SharedEmail {
        /// Position of the entry that repeats it.
        position: usize,
        /// The e-mail as written in that entry.
        email: String,
    },
}

/// The answer to a UUID that belongs to a user.
#[derive(Debug)]
pub struct Admission<'a, P> {
    /// The owner of the UUID.
    pub member: &'a Member<P>,
    /// The route number the client put into the UUID it sent.
    pub route: u16,
}

/// An immutable set of users, searchable by the UUID of a request.
#[derive(Clone, Debug)]
pub struct Roster<P> {
    members: Vec<Member<P>>,
    positions: HashMap<Identity, usize>,
}

/// The fourteen UUID bytes that tell users apart.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct Identity([u8; 6], [u8; 8]);

/// Redacted for the same reason as [`Member`].
impl fmt::Debug for Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Identity(..)")
    }
}

/// Separates a UUID into the part that names a user and the route number.
fn dissect(id: &[u8; 16]) -> (Identity, u16) {
    let [a, b, c, d, e, f, high, low, tail @ ..] = *id;
    (
        Identity([a, b, c, d, e, f], tail),
        u16::from_be_bytes([high, low]),
    )
}

impl<P> Roster<P> {
    /// Builds the roster, refusing a list in which a UUID or an e-mail occurs twice.
    pub fn new(members: Vec<Member<P>>) -> Result<Self, RosterError> {
        let mut positions = HashMap::with_capacity(members.len());
        let mut emails = HashSet::new();
        for (position, member) in members.iter().enumerate() {
            match positions.entry(dissect(member.id.as_bytes()).0) {
                Slot::Occupied(taken) => {
                    return Err(RosterError::SharedId {
                        first: *taken.get(),
                        second: position,
                    });
                }
                Slot::Vacant(free) => free.insert(position),
            };
            if !member.email.is_empty() && !emails.insert(member.email.to_ascii_lowercase()) {
                return Err(RosterError::SharedEmail {
                    position,
                    email: member.email.clone(),
                });
            }
        }
        Ok(Self { members, positions })
    }

    /// Finds the owner of the UUID in a request header. `None` means the peer is a stranger;
    /// the caller decides how to treat it and must not send a VLESS response.
    pub fn admit(&self, id: &[u8; 16]) -> Option<Admission<'_, P>> {
        let (identity, route) = dissect(id);
        let member = self.members.get(*self.positions.get(&identity)?)?;
        Some(Admission { member, route })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ANNA: Uuid = Uuid::from_u128(0x0102_0304_0506_0708_090a_0b0c_0d0e_0f10);
    const BORIS: Uuid = Uuid::from_u128(0xf1f2_f3f4_f5f6_f7f8_f9fa_fbfc_fdfe_ff00);

    fn member(id: Uuid, email: &str) -> Member<u32> {
        Member {
            id,
            email: email.into(),
            profile: 7,
        }
    }

    #[test]
    fn owner_is_found_whatever_the_route_bytes() {
        let roster = Roster::new(vec![member(ANNA, "anna@test"), member(BORIS, "")]).unwrap();
        let mut sent = *ANNA.as_bytes();
        assert_eq!(roster.admit(&sent).unwrap().route, 0x0708);
        sent[6] = 0x12;
        sent[7] = 0x34;
        let admission = roster.admit(&sent).unwrap();
        assert_eq!(admission.member.email, "anna@test");
        assert_eq!(admission.member.id, ANNA);
        assert_eq!(admission.route, 0x1234);
        assert_eq!(roster.admit(BORIS.as_bytes()).unwrap().member.id, BORIS);
    }

    #[test]
    fn every_other_byte_matters() {
        let roster = Roster::new(vec![member(ANNA, "")]).unwrap();
        for position in 0..16 {
            let mut sent = *ANNA.as_bytes();
            sent[position] ^= 0x80;
            assert_eq!(
                roster.admit(&sent).is_some(),
                matches!(position, 6 | 7),
                "{position}"
            );
        }
    }

    #[test]
    fn repeats_are_refused() {
        let mut twin = *ANNA.as_bytes();
        twin[7] ^= 1;
        let list = vec![
            member(BORIS, ""),
            member(ANNA, "a"),
            member(Uuid::from_bytes(twin), "b"),
        ];
        assert_eq!(
            Roster::new(list).unwrap_err(),
            RosterError::SharedId {
                first: 1,
                second: 2
            }
        );

        let list = vec![member(ANNA, "Me@Test"), member(BORIS, "mE@tEST")];
        assert_eq!(
            Roster::new(list).unwrap_err(),
            RosterError::SharedEmail {
                position: 1,
                email: "mE@tEST".into()
            }
        );
    }

    #[test]
    fn unnamed_users_do_not_clash_and_an_empty_roster_admits_nobody() {
        assert!(Roster::new(vec![member(ANNA, ""), member(BORIS, "")]).is_ok());
        assert!(
            Roster::<u32>::new(Vec::new())
                .unwrap()
                .admit(&[0; 16])
                .is_none()
        );
    }

    #[test]
    fn debug_output_has_no_uuid() {
        let roster = Roster::new(vec![member(ANNA, "anna")]).unwrap();
        let text = format!("{roster:?} {:?}", roster.admit(ANNA.as_bytes())).to_lowercase();
        assert!(text.contains("anna"));
        assert!(
            !text.contains("01020304") && !text.contains("1, 2, 3, 4"),
            "{text}"
        );
    }
}
