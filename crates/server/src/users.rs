//! Who may enter through one inbound.
//!
//! The list changes in batches while the inbound works. A batch is applied whole or not at all, and
//! repeating it is harmless. Whoever is removed must also lose the connections that are open: they
//! keep the [`User`] they came with, and [`Users::is_current`] tells whether it still counts.
//!
//! [`Users::save`] and [`Users::load`] turn the list into the bytes of a file and back:
//!
//! ```text
//! zray-users 1 <inbound> <revision> <how many>
//! <id> <email>                                      for each user
//! sha256 <of everything above, hex>
//! ```

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::hash::{Hash, Hasher};
use std::sync::Arc;

use rock::sha2::sha256;

const FORMAT: &str = "zray-users 1";
const LONGEST_EMAIL: usize = 192;

/// A user's UUID. It is the credential, so it is never printed by accident.
///
/// Clients may put a route number into the 7th and 8th bytes. They do not tell users apart, and
/// two IDs that differ only there are equal here.
#[derive(Clone, Copy)]
pub struct UserId([u8; 16]);

impl UserId {
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    /// Reads `xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`. `None` for anything else.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        let text = text.as_bytes();
        if text.len() != 36 {
            return None;
        }
        let (mut bytes, mut digits) = ([0; 16], 0);
        for (index, &letter) in text.iter().enumerate() {
            if matches!(index, 8 | 13 | 18 | 23) {
                if letter != b'-' {
                    return None;
                }
                continue;
            }
            let digit = char::from(letter).to_digit(16)? as u8;
            bytes[digits / 2] = (bytes[digits / 2] << 4) | digit;
            digits += 1;
        }
        Some(Self(bytes))
    }

    /// The usual text, for whoever manages the list and for the file. Not for logs.
    #[must_use]
    pub fn expose(&self) -> String {
        let mut out = String::with_capacity(36);
        for (index, byte) in self.0.iter().enumerate() {
            if matches!(index, 4 | 6 | 8 | 10) {
                out.push('-');
            }
            push_hex(&mut out, *byte);
        }
        out
    }

    const fn key(&self) -> [u8; 16] {
        let mut key = self.0;
        key[6] = 0;
        key[7] = 0;
        key
    }
}

impl PartialEq for UserId {
    fn eq(&self, other: &Self) -> bool {
        self.key() == other.key()
    }
}

impl Eq for UserId {}

impl Hash for UserId {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.key().hash(state);
    }
}

impl fmt::Debug for UserId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("UserId(..)")
    }
}

fn push_hex(out: &mut String, byte: u8) {
    for digit in [byte >> 4, byte & 15] {
        out.extend(char::from_digit(digit.into(), 16));
    }
}

/// One user of an inbound.
#[derive(Debug)]
pub struct User {
    email: String,
    id: UserId,
    permanent: bool,
}

/// The name or the ID cannot belong to a user.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum BadUser {
    #[error("the email is not 1 to 192 of the characters A-Z a-z 0-9 . _ : @ -")]
    Email,
    #[error("the id is not a UUID, or is all zeros")]
    Id,
}

impl User {
    /// `email` is only a label: whatever counters and the list call the user by.
    pub fn new(email: &str, id: &str) -> Result<Self, BadUser> {
        let is_plain = |byte: u8| byte.is_ascii_alphanumeric() || b"._:@-".contains(&byte);
        if !(1..=LONGEST_EMAIL).contains(&email.len()) || !email.bytes().all(is_plain) {
            return Err(BadUser::Email);
        }
        let id = UserId::parse(id)
            .filter(|id| id.key() != [0; 16])
            .ok_or(BadUser::Id)?;
        Ok(Self {
            email: email.to_owned(),
            id,
            permanent: false,
        })
    }

    #[must_use]
    pub fn email(&self) -> &str {
        &self.email
    }

    #[must_use]
    pub const fn id(&self) -> &UserId {
        &self.id
    }

    /// From the settings of the inbound: the list on the disk does not have it, and batches do not
    /// remove it.
    #[must_use]
    pub const fn is_permanent(&self) -> bool {
        self.permanent
    }
}

/// Places in the batch of users that disagree with the list, or with users before them in the same
/// batch: the email with another ID, or the ID with another email. Without them the batch passes.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
#[error("{} users of the batch are in conflict", .at.len())]
pub struct Conflict {
    pub at: Vec<usize>,
}

/// What an accepted batch did.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Added {
    pub added: usize,
    /// They were there already. Their IDs may differ in the route number.
    pub already: usize,
}

/// What a removal did.
#[derive(Debug)]
pub struct Removed {
    /// Their open connections must end.
    pub users: Vec<Arc<User>>,
    pub absent: usize,
    /// They stay, see [`User::is_permanent`].
    pub permanent: usize,
}

/// Where the list came from at the start.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Origin {
    /// There was no file.
    New,
    Loaded,
    /// The same, but somebody disagreed with the settings and was left out. The file still has them,
    /// so it has to be written anew.
    Reduced,
    /// The file is not to be trusted. Only permanent users can enter until the list is given anew.
    Damaged,
}

/// The users of one inbound.
#[derive(Debug, Default)]
pub struct Users {
    /// A hash map with random keys: how long a search takes says nothing about IDs close to the
    /// one searched for.
    by_id: HashMap<UserId, Arc<User>>,
    by_email: BTreeMap<String, Arc<User>>,
    revision: u64,
}

impl Users {
    /// A list with the users from the settings of the inbound.
    pub fn new(permanent: impl IntoIterator<Item = User>) -> Result<Self, Conflict> {
        let permanent = permanent.into_iter().map(|user| User {
            permanent: true,
            ..user
        });
        let mut users = Self::default();
        users.add(permanent.collect())?;
        users.revision = 0;
        Ok(users)
    }

    /// Grows with every change of the list.
    #[must_use]
    pub const fn revision(&self) -> u64 {
        self.revision
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.by_email.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.by_email.is_empty()
    }

    /// Everybody, permanent users too, in the order of their emails.
    pub fn iter(&self) -> impl Iterator<Item = &User> {
        self.by_email.values().map(|user| &**user)
    }

    #[must_use]
    pub fn find(&self, id: &UserId) -> Option<&Arc<User>> {
        self.by_id.get(id)
    }

    /// Whether a connection that came as `user` may go on. Somebody removed and added again is
    /// another user: the old connections do not come back to life.
    #[must_use]
    pub fn is_current(&self, user: &Arc<User>) -> bool {
        self.find(&user.id)
            .is_some_and(|current| Arc::ptr_eq(current, user))
    }

    /// Adds all of them, or nobody.
    pub fn add(&mut self, batch: Vec<User>) -> Result<Added, Conflict> {
        let mut fresh = Self::default();
        let (mut already, mut conflicts) = (0, Vec::new());
        for (index, user) in batch.into_iter().enumerate() {
            let same_email = self.by_email.get(&user.email);
            let same_email = same_email.or_else(|| fresh.by_email.get(&user.email));
            let same_id = self.find(&user.id).or_else(|| fresh.find(&user.id));
            match (same_email, same_id) {
                (None, None) => fresh.insert(Arc::new(user)),
                (Some(one), Some(other)) if Arc::ptr_eq(one, other) => already += 1,
                _ => conflicts.push(index),
            }
        }
        if !conflicts.is_empty() {
            return Err(Conflict { at: conflicts });
        }
        let added = fresh.len();
        self.by_id.extend(fresh.by_id);
        self.by_email.extend(fresh.by_email);
        self.revision += u64::from(added > 0);
        Ok(Added { added, already })
    }

    fn insert(&mut self, user: Arc<User>) {
        self.by_id.insert(user.id, Arc::clone(&user));
        self.by_email.insert(user.email.clone(), user);
    }

    /// Removes whoever is there.
    pub fn remove<'a>(&mut self, emails: impl IntoIterator<Item = &'a str>) -> Removed {
        let mut removed = Removed {
            users: Vec::new(),
            absent: 0,
            permanent: 0,
        };
        for email in emails {
            match self.by_email.get(email) {
                None => removed.absent += 1,
                Some(user) if user.permanent => removed.permanent += 1,
                Some(user) => {
                    self.by_id.remove(&user.id);
                    removed.users.extend(self.by_email.remove(email));
                }
            }
        }
        self.revision += u64::from(!removed.users.is_empty());
        removed
    }

    /// The list as it is now, for those who take long to read it.
    #[must_use]
    pub fn snapshot(&self) -> Snapshot {
        Snapshot {
            revision: self.revision,
            users: self.by_email.values().cloned().collect(),
        }
    }

    /// The list at the start: `permanent` from the settings and the others from the file, if there
    /// is one. Whoever disagrees with the settings is left out, the settings are newer.
    pub fn load(
        inbound: &str,
        permanent: impl IntoIterator<Item = User>,
        file: Option<&[u8]>,
    ) -> Result<(Self, Origin), Conflict> {
        let mut users = Self::new(permanent)?;
        let Some(file) = file else {
            return Ok((users, Origin::New));
        };
        let Some((revision, mut saved)) = read(inbound, file) else {
            return Ok((users, Origin::Damaged));
        };
        let before = saved.len();
        // Among themselves they do not disagree, `read` has checked it.
        saved.retain(|user| {
            !users.by_email.contains_key(&user.email) && users.find(&user.id).is_none()
        });
        let is_reduced = saved.len() < before;
        users.add(saved)?;
        users.revision = revision;
        if is_reduced {
            // It is another list than the one in the file.
            users.revision = revision.saturating_add(1);
            return Ok((users, Origin::Reduced));
        }
        Ok((users, Origin::Loaded))
    }
}

/// A list that does not change any more.
#[derive(Clone, Debug)]
pub struct Snapshot {
    revision: u64,
    /// In the order of their emails.
    users: Vec<Arc<User>>,
}

impl Snapshot {
    #[must_use]
    pub const fn revision(&self) -> u64 {
        self.revision
    }

    /// Everybody, permanent users too.
    pub fn iter(&self) -> impl Iterator<Item = &User> {
        self.users.iter().map(|user| &**user)
    }

    /// The file with everybody but the permanent users. It holds credentials.
    #[must_use]
    pub fn save(&self, inbound: &str) -> String {
        let count = self.iter().filter(|user| !user.permanent).count();
        let mut out = String::with_capacity(160 + count * 80);
        out.push_str(&header(inbound, self.revision, count));
        for user in self.iter().filter(|user| !user.permanent) {
            out.push_str(&user.id.expose());
            out.push(' ');
            out.push_str(&user.email);
            out.push('\n');
        }
        let sum = sha256(out.as_bytes());
        out.push_str("sha256 ");
        for byte in sum {
            push_hex(&mut out, byte);
        }
        out.push('\n');
        out
    }
}

fn header(inbound: &str, revision: u64, count: usize) -> String {
    format!("{FORMAT} {inbound} {revision} {count}\n")
}

/// The revision and the users of an undamaged file of this inbound.
fn read(inbound: &str, file: &[u8]) -> Option<(u64, Vec<User>)> {
    let text = std::str::from_utf8(file).ok()?;
    let body = text.strip_suffix('\n')?;
    let end = body.rfind('\n')? + 1;
    let (body, sum) = body.split_at(end);
    let mut expected = String::from("sha256 ");
    for byte in sha256(body.as_bytes()) {
        push_hex(&mut expected, byte);
    }
    if sum != expected {
        return None;
    }
    let mut lines = body.lines();
    let first = lines.next()?;
    let mut numbers = first.rsplitn(3, ' ');
    let count: usize = numbers.next()?.parse().ok()?;
    let revision: u64 = numbers.next()?.parse().ok()?;
    if header(inbound, revision, count).trim_end() != first {
        return None;
    }
    let users = lines
        .map(|line| {
            let (id, email) = line.split_once(' ')?;
            User::new(email, id).ok()
        })
        .collect::<Option<Vec<_>>>()?;
    let mut check = Users::default();
    for user in &users {
        let copy = User {
            email: user.email.clone(),
            ..*user
        };
        if check.by_email.contains_key(&copy.email) || check.find(&copy.id).is_some() {
            return None;
        }
        check.insert(Arc::new(copy));
    }
    (users.len() == count).then_some((revision, users))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_list_does_not_print_its_ids() {
        let mut users = Users::default();
        let id = "7b7b7b7b-7b7b-7b7b-7b7b-7b7b7b7b7b7b";
        users.add(vec![User::new("a", id).unwrap()]).unwrap();
        let text = format!("{users:?}");
        // The byte in both ways to write it.
        assert!(!text.contains("7b") && !text.contains("123"), "{text}");
    }

    fn id(number: u32) -> String {
        format!("{number:08x}-7c05-4e8a-b1d4-6a7e90c2f358")
    }

    fn user(email: &str, number: u32) -> User {
        User::new(email, &id(number)).unwrap()
    }

    fn emails(users: &Users) -> Vec<&str> {
        users.iter().map(User::email).collect()
    }

    fn two() -> Users {
        let mut users = Users::new([user("probe", 100)]).unwrap();
        users.add(vec![user("a", 1), user("b", 2)]).unwrap();
        users
    }

    /// Gives a changed body a correct sum.
    fn signed(body: &str) -> String {
        let mut out = format!("{body}sha256 ");
        for byte in sha256(body.as_bytes()) {
            push_hex(&mut out, byte);
        }
        out + "\n"
    }

    #[test]
    fn ids_are_read_and_written_but_not_printed() {
        let text = "3f9d2b61-7c05-4e8a-b1d4-6a7e90c2f358";
        let read = UserId::parse(&text.to_uppercase()).unwrap();
        assert_eq!(read.expose(), text);
        assert_eq!(format!("{:?}", user("a", 1).id), "UserId(..)");
        for bad in [
            "",
            "3f9d2b617c054e8ab1d46a7e90c2f358",
            "3f9d2b61-7c05-4e8a-b1d4-6a7e90c2f35",
            "3f9d2b61-7c05-4e8a-b1d4-6a7e90c2f35g",
            "3f9d2b61-7c0-54e8a-b1d4-6a7e90c2f358",
            "+f9d2b61-7c05-4e8a-b1d4-6a7e90c2f358",
        ] {
            assert!(UserId::parse(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn bad_names_and_ids_are_not_users() {
        let long = "x".repeat(193);
        for email in ["", "a b", "a\nb", "é", &long] {
            assert_eq!(User::new(email, &id(1)).unwrap_err(), BadUser::Email);
        }
        // Route bytes alone make nobody.
        for zeros in ["0000", "1234"] {
            let id = format!("00000000-0000-{zeros}-0000-000000000000");
            assert_eq!(User::new("a", &id).unwrap_err(), BadUser::Id);
        }
    }

    #[test]
    fn route_bytes_do_not_change_the_user() {
        let users = two();
        let routed = UserId::parse("00000001-7c05-1234-b1d4-6a7e90c2f358").unwrap();
        assert_eq!(users.find(&routed).unwrap().email(), "a");
        let other = UserId::parse("00000001-7c05-4e8a-b1d4-6a7e90c2f359").unwrap();
        assert!(users.find(&other).is_none());
    }

    #[test]
    fn a_batch_is_repeated_without_harm() {
        let mut users = two();
        let revision = users.revision();
        let again = users.add(vec![user("a", 1), user("c", 3), user("c", 3)]);
        assert_eq!(
            again,
            Ok(Added {
                added: 1,
                already: 2
            })
        );
        assert_eq!(users.revision(), revision + 1);
        users.add(vec![user("a", 1), user("probe", 100)]).unwrap();
        assert_eq!(users.revision(), revision + 1);
    }

    #[test]
    fn a_batch_with_conflicts_changes_nothing_and_names_all_of_them() {
        let mut users = two();
        let revision = users.revision();
        let routed = User::new("d", "00000002-7c05-1234-b1d4-6a7e90c2f358").unwrap();
        let batch = vec![
            user("new", 9),
            user("a", 7),
            user("c", 1),
            routed,
            user("other", 9),
            user("new", 8),
            user("probe", 5),
            // It only disagrees with a user who is not accepted either.
            user("other", 6),
            user("b", 2),
        ];
        let conflict = users.add(batch).unwrap_err();
        assert_eq!(conflict.at, [1, 2, 3, 4, 5, 6]);
        assert_eq!(emails(&users), ["a", "b", "probe"]);
        assert_eq!(users.revision(), revision);

        users
            .add(vec![user("new", 9), user("other", 6), user("b", 2)])
            .unwrap();
        assert_eq!(emails(&users), ["a", "b", "new", "other", "probe"]);
    }

    #[test]
    fn the_removed_lose_their_connections_and_the_others_do_not() {
        let mut users = two();
        let [a, b] = [1, 2].map(|number| {
            let id = UserId::parse(&id(number)).unwrap();
            Arc::clone(users.find(&id).unwrap())
        });
        let revision = users.revision();
        let removed = users.remove(["a", "a", "nobody", "probe"]);
        assert_eq!((removed.absent, removed.permanent), (2, 1));
        assert!(removed.users.len() == 1 && Arc::ptr_eq(&removed.users[0], &a));
        assert_eq!(users.revision(), revision + 1);
        assert!(!users.is_current(&a) && users.is_current(&b));
        assert!(users.find(a.id()).is_none());

        users.add(vec![user("a", 1)]).unwrap();
        assert!(users.find(a.id()).is_some() && !users.is_current(&a));

        let revision = users.revision();
        users.remove(["nobody"]);
        assert_eq!(users.revision(), revision);
    }

    #[test]
    fn the_file_brings_back_the_same_users() {
        let users = two();
        let file = users.snapshot().save("in");
        assert!(!file.contains("probe"));
        let load = |permanent| Users::load("in", [permanent], Some(file.as_bytes())).unwrap();
        let (loaded, origin) = load(user("probe", 100));
        assert_eq!(origin, Origin::Loaded);
        assert_eq!(emails(&loaded), ["a", "b", "probe"]);
        assert_eq!(loaded.revision(), users.revision());
        assert_eq!(loaded.snapshot().save("in"), file);
        // The settings now have the ID of `a` under another name.
        let (loaded, origin) = load(user("probe", 1));
        assert_eq!(origin, Origin::Reduced);
        assert_eq!(emails(&loaded), ["b", "probe"]);
        assert_eq!(loaded.revision(), users.revision() + 1);

        let (empty, origin) = Users::load("in", [], None).unwrap();
        assert!(empty.is_empty() && origin == Origin::New);
        let file = empty.snapshot().save("in");
        let (_, origin) = Users::load("in", [], Some(file.as_bytes())).unwrap();
        assert_eq!(origin, Origin::Loaded);
    }

    #[test]
    fn a_damaged_file_lets_nobody_in_but_the_permanent() {
        let file = two().snapshot().save("in");
        let is_damaged = |file: &[u8], inbound| {
            let (users, origin) = Users::load(inbound, [user("probe", 100)], Some(file)).unwrap();
            if origin == Origin::Damaged {
                assert_eq!(emails(&users), ["probe"]);
            }
            origin == Origin::Damaged
        };
        assert!(!is_damaged(file.as_bytes(), "in"));
        assert!(is_damaged(file.as_bytes(), "other"));
        for cut in 0..file.len() {
            assert!(is_damaged(&file.as_bytes()[..cut], "in"), "{cut}");
        }
        for index in 0..file.len() {
            let mut changed = file.clone().into_bytes();
            changed[index] ^= 1;
            assert!(is_damaged(&changed, "in"), "{index}");
        }
        // Correct sums do not help what makes no sense.
        let (body, _) = file.split_once("sha256").unwrap();
        assert!(!is_damaged(signed(body).as_bytes(), "in"));
        for (from, to) in [
            ("zray-users 1", "zray-users 2"),
            (" 2\n", " 3\n"),
            (" b\n", " a\n"),
            ("00000002-", "00000001-"),
            ("00000002-", "0000002-"),
        ] {
            let changed = body.replacen(from, to, 1);
            assert_ne!(changed, body);
            assert!(is_damaged(signed(&changed).as_bytes(), "in"), "{to}");
        }
    }
}
