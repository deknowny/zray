//! The control socket. Whoever can open it rules the server, so the file is its only protection.

use std::collections::BTreeMap;
use std::fs::{self, DirBuilder, Permissions};
use std::hash::{BuildHasher, Hasher, RandomState};
use std::io::{self, ErrorKind};
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, PermissionsExt, chown};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::BytesMut;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinSet;
use tokio::time::{Instant, sleep, timeout, timeout_at};
use zray_server::control::{self, Command, Fault, Files, LONGEST};
use zray_server::counters::{Counters, Meters};

use crate::accept::{PAUSE, is_of_one};
use crate::inbound::{Inbound, locked};
use crate::sockets::{TooFewFiles, check, files};
use crate::store::beside;

/// Clients at a time; the next ones wait.
const CLIENTS: usize = 8;
/// A client that says nothing gives its place away after this. Not long: silent ones could take all
/// places. So whoever asks now and then, every 30 seconds for instance, connects every time.
const IDLE: Duration = Duration::from_secs(5);
/// For a request from its first byte to its last, and for a reply to be taken.
const LINE: Duration = Duration::from_secs(10);
/// Of longer requests only one is read at a time.
const SHORT: usize = 64 * 1024;

/// Where the socket is and whose.
#[derive(Clone, Debug)]
pub struct Place {
    pub path: PathBuf,
    /// Permissions of the file; usually 600.
    pub mode: u32,
    /// User and group of the file; `None`: those of the server.
    pub owner: (Option<u32>, Option<u32>),
}

/// Why there is no [`Desk`].
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum DeskError {
    #[error("two inbounds have the name {0:?}")]
    SameName(String),
    #[error(transparent)]
    Files(#[from] TooFewFiles),
}

/// Everything the socket can tell and change.
#[derive(Debug)]
pub struct Desk {
    version: &'static str,
    /// Another one after every start.
    instance: String,
    started: Instant,
    inbounds: BTreeMap<String, Arc<Inbound>>,
    counters: Arc<Mutex<Counters>>,
    files: Files,
}

impl Desk {
    /// Refuses limits that need more files than the process may open: connections would leave none
    /// for the socket. Refuses two inbounds with one name: nobody could reach the users of one of them.
    pub fn new(
        version: &'static str,
        inbounds: impl IntoIterator<Item = Arc<Inbound>>,
        counters: Arc<Mutex<Counters>>,
    ) -> Result<Self, DeskError> {
        let mut by_name = BTreeMap::<_, Arc<Inbound>>::new();
        for inbound in inbounds {
            let name = inbound.settings().name.clone();
            if by_name.insert(name.clone(), inbound).is_some() {
                return Err(DeskError::SameName(name));
            }
        }
        let shared = by_name.values();
        let files = files(shared.map(|inbound| (inbound.settings(), inbound.pool())));
        check(files)?;
        // The standard library has no other randomness, and this is a name and not a secret.
        let instance = RandomState::new().build_hasher().finish();
        Ok(Self {
            version,
            instance: format!("{instance:016x}"),
            started: Instant::now(),
            inbounds: by_name,
            counters,
            files,
        })
    }

    /// The reply to one request.
    pub async fn answer(&self, line: &[u8]) -> String {
        match self.run(line).await {
            Ok(reply) => reply,
            Err(fault) => fault.reply(),
        }
    }

    async fn run(&self, line: &[u8]) -> Result<String, Fault> {
        Ok(match Command::parse(line)? {
            Command::Status => self.status(),
            Command::Users { inbound } => {
                let users = self.inbound(&inbound)?.users().snapshot();
                control::users(&users)
            }
            Command::Add {
                inbound,
                users,
                guard,
            } => {
                let inbound = self.inbound(&inbound)?;
                let change = inbound.add(users, |users| {
                    guard.map_or(Ok(()), |guard| guard.check(&self.instance, users))
                });
                let change = change.await?;
                control::added(change.revision, change.done, change.is_saved)
            }
            Command::Remove {
                inbound,
                emails,
                guard,
            } => {
                let inbound = self.inbound(&inbound)?;
                let change = inbound.remove(emails.iter().map(String::as_str), |users| {
                    guard.map_or(Ok(()), |guard| guard.check(&self.instance, users))
                });
                let change = change.await?;
                let (removed, closed) = &change.done;
                control::removed(change.revision, removed, *closed, change.is_saved)
            }
            Command::Stats => control::stats(&self.instance, &self.meters()),
            Command::Online => control::online(&self.meters()),
            Command::Limits => {
                let inbounds = self.inbounds.iter();
                control::limits(inbounds.map(|(name, inbound)| (name.as_str(), inbound.usage())))
            }
        })
    }

    fn inbound(&self, name: &str) -> Result<&Inbound, Fault> {
        self.inbounds
            .get(name)
            .map(|inbound| &**inbound)
            .ok_or(Fault::UnknownInbound)
    }

    fn meters(&self) -> Meters {
        locked(&self.counters).all()
    }

    fn status(&self) -> String {
        let inbounds = self.inbounds.iter().map(|(name, inbound)| {
            let users = inbound.users();
            control::Inbound {
                name,
                revision: users.revision(),
                users: users.len(),
                origin: inbound.origin(),
                is_saved: inbound.is_saved(&users),
                ended: inbound.ended(),
                lost: inbound.lost(),
                stood: inbound.stood(),
                names: inbound.names(),
            }
        });
        control::status(
            self.version,
            &self.instance,
            self.started.elapsed(),
            self.files,
            inbounds,
        )
    }
}

/// Opens the socket. A file left by a server that is gone is replaced, and nothing else is.
pub async fn bind(place: &Place) -> io::Result<UnixListener> {
    let path = &place.path;
    match fs::symlink_metadata(path) {
        Ok(file) if file.file_type().is_socket() => match UnixStream::connect(path).await {
            // Too many wait to be let in: somebody is there.
            Err(error) if error.kind() == ErrorKind::WouldBlock => {
                return Err(ErrorKind::AddrInUse.into());
            }
            Ok(_) => return Err(ErrorKind::AddrInUse.into()),
            Err(error) if error.kind() == ErrorKind::ConnectionRefused => {}
            Err(error) => return Err(error),
        },
        Ok(_) => return Err(ErrorKind::AlreadyExists.into()),
        Err(error) if error.kind() == ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    // Until it has its permissions the socket is where nobody else can reach it.
    let folder = beside(path, ".new");
    if folder.is_dir() {
        clear(&folder)?;
    }
    DirBuilder::new().mode(0o700).create(&folder)?;
    let hidden = folder.join("s");
    let listener = UnixListener::bind(&hidden)?;
    fs::set_permissions(&hidden, Permissions::from_mode(place.mode))?;
    let (user, group) = place.owner;
    if user.is_some() || group.is_some() {
        chown(&hidden, user, group)?;
    }
    fs::rename(&hidden, path)?;
    fs::remove_dir(&folder)?;
    Ok(listener)
}

/// Removes what a start that was cut has left, and nothing else.
fn clear(folder: &Path) -> io::Result<()> {
    match fs::remove_file(folder.join("s")) {
        Err(error) if error.kind() != ErrorKind::NotFound => return Err(error),
        _ => {}
    }
    fs::remove_dir(folder)
}

/// Answers requests, and writes again what could not be written to the disk, until the future is
/// dropped.
pub async fn control(listener: UnixListener, desk: Arc<Desk>) {
    let mut tasks = JoinSet::new();
    for inbound in desk.inbounds.values() {
        let inbound = Arc::clone(inbound);
        tasks.spawn(async move { inbound.keep_saved().await });
    }
    let places = Arc::new(Semaphore::new(CLIENTS));
    let long = Arc::new(Semaphore::new(1));
    loop {
        let Ok(place) = Arc::clone(&places).acquire_owned().await else {
            return;
        };
        match listener.accept().await {
            Ok((client, _)) => {
                let (desk, long) = (Arc::clone(&desk), Arc::clone(&long));
                tasks.spawn(async move {
                    // Whatever went wrong, this client is gone and the others stay.
                    let _ = talk(client, &desk, &long).await;
                    drop(place);
                });
            }
            Err(error) if is_of_one(&error) => {}
            Err(_) => sleep(PAUSE).await,
        }
        while tasks.try_join_next().is_some() {}
    }
}

async fn talk(mut client: UnixStream, desk: &Desk, long: &Arc<Semaphore>) -> io::Result<()> {
    let mut buffer = BytesMut::new();
    loop {
        let (reply, is_last) = match next_line(&mut client, &mut buffer, long).await? {
            Next::Line(line, _permit) => (desk.answer(&line).await, false),
            Next::TooLong => (Fault::TooLarge.reply(), true),
            Next::End => return Ok(()),
        };
        timeout(LINE, client.write_all(reply.as_bytes())).await??;
        if is_last {
            return Ok(());
        }
        if buffer.is_empty() {
            // It may have been large.
            buffer = BytesMut::new();
        }
    }
}

enum Next {
    /// Without its end. A long one holds the only place for such.
    Line(BytesMut, Option<OwnedSemaphorePermit>),
    TooLong,
    End,
}

async fn next_line(
    client: &mut UnixStream,
    buffer: &mut BytesMut,
    long: &Arc<Semaphore>,
) -> io::Result<Next> {
    let mut permit = None;
    let mut searched = 0;
    if buffer.is_empty() && timeout(IDLE, client.read_buf(buffer)).await?? == 0 {
        return Ok(Next::End);
    }
    let deadline = Instant::now() + LINE;
    loop {
        if let Some(at) = buffer[searched..].iter().position(|byte| *byte == b'\n') {
            let mut line = buffer.split_to(searched + at + 1);
            line.truncate(searched + at);
            return Ok(Next::Line(line, permit));
        }
        searched = buffer.len();
        if searched > LONGEST {
            return Ok(Next::TooLong);
        }
        if searched > SHORT && permit.is_none() {
            let place = timeout_at(deadline, Arc::clone(long).acquire_owned()).await?;
            permit = place.ok();
        }
        buffer.reserve(SHORT);
        if timeout_at(deadline, client.read_buf(buffer)).await?? == 0 {
            return Ok(Next::End);
        }
    }
}
