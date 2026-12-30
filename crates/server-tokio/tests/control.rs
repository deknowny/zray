//! The control socket and the list on the disk.
#![cfg(unix)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixDatagram;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tokio::task::JoinHandle;
use tokio::time::{Instant, sleep};
use zray_server::connection::Patience;
use zray_server::counters::Counters;
use zray_server::egress::Rules;
use zray_server::limits::Limits;
use zray_server::ports;
use zray_server::sessions;
use zray_server::users::{Origin, User};
use zray_server_tokio::control::{Desk, Place, bind, control};
use zray_server_tokio::inbound::{Inbound, Settings};
use zray_server_tokio::memory::Pool;

const SECOND: Duration = Duration::from_secs(1);

/// A folder of the test's own, gone with it.
struct Folder(PathBuf);

impl Folder {
    fn new(name: &str) -> Self {
        let path = std::env::temp_dir().join(format!("zray-{name}-{}", std::process::id()));
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn at(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn id(number: usize) -> String {
    format!("{number:08x}-7c05-4e8a-b1d4-6a7e90c2f358")
}

fn user(number: usize) -> User {
    User::new(&format!("u{number}"), &id(number)).unwrap()
}

fn inbound(file: PathBuf) -> Inbound {
    let settings = Settings {
        name: "in".to_owned(),
        patience: Patience {
            request: SECOND,
            idle: SECOND,
            idle_udp: SECOND,
            after_client: SECOND,
            after_target: SECOND,
            last_bytes: SECOND,
        },
        limits: Limits {
            connections: 100,
            unknown: 100,
            unknown_from_address: None,
            from_user: 90,
        },
        dial_within: SECOND,
        rules: Rules::default(),
        names: 8,
        names_of_user: 4,
        sockets_of_user: 9,
        mux: sessions::Limits {
            sessions: 16,
            from_session: 1 << 16,
            together: 1 << 18,
        },
        mux_patience: sessions::Patience {
            stuck: SECOND / 2,
            idle: SECOND,
            idle_udp: SECOND,
            after_client: SECOND,
        },
        ports: ports::Limits {
            together: 4,
            of_user: 2,
            patience: SECOND,
        },
        source: None,
        http: None,
        outbound: "out".to_owned(),
    };
    let memory = Arc::new(Pool::new(1 << 30, 10));
    Inbound::open(settings, vec![user(1000)], file, Arc::default(), memory).unwrap()
}

fn mode(path: &Path) -> u32 {
    fs::metadata(path).unwrap().permissions().mode() & 0o777
}

#[tokio::test]
async fn only_a_socket_that_nobody_serves_is_replaced() {
    let folder = Folder::new("place");
    let place = Place {
        path: folder.at("socket"),
        mode: 0o600,
        owner: (None, None),
    };
    // Somebody is there, although connections of this kind are refused.
    let other = UnixDatagram::bind(&place.path).unwrap();
    assert!(bind(&place).await.is_err());
    other.send_to(b"still there", &place.path).unwrap();
    drop(other);
    fs::remove_file(&place.path).unwrap();
    drop(bind(&place).await.unwrap());
    assert!(place.path.exists());
    assert!(bind(&place).await.is_ok());
}

/// A server with nothing but its control socket.
struct Bench {
    path: PathBuf,
    running: JoinHandle<()>,
}

impl Bench {
    async fn new(folder: &Folder) -> Self {
        let place = Place {
            path: folder.at("socket"),
            mode: 0o600,
            owner: (None, None),
        };
        let counters = Arc::<Mutex<Counters>>::default();
        let desk = Desk::new("1", [Arc::new(inbound(folder.at("users")))], counters).unwrap();
        let listener = bind(&place).await.unwrap();
        // While it is in use nobody else gets it.
        assert!(bind(&place).await.is_err());
        Self {
            path: place.path,
            running: tokio::spawn(control(listener, Arc::new(desk))),
        }
    }

    async fn client(&self) -> BufReader<UnixStream> {
        BufReader::new(UnixStream::connect(&self.path).await.unwrap())
    }
}

impl Drop for Bench {
    fn drop(&mut self) {
        self.running.abort();
    }
}

async fn ask(client: &mut BufReader<UnixStream>, request: &Value) -> Value {
    let request = format!("{request}\n");
    client.write_all(request.as_bytes()).await.unwrap();
    let mut reply = String::new();
    client.read_line(&mut reply).await.unwrap();
    serde_json::from_str(&reply).unwrap()
}

#[tokio::test]
async fn two_inbounds_with_one_name_are_a_mistake() {
    let folder = Folder::new("names");
    let inbounds = ["one", "two"].map(|file| Arc::new(inbound(folder.at(file))));
    assert!(Desk::new("1", inbounds, Arc::default()).is_err());
}

#[tokio::test]
async fn a_list_given_over_the_socket_survives_a_restart() {
    let folder = Folder::new("restart");
    let bench = Bench::new(&folder).await;
    assert_eq!(mode(&bench.path), 0o600);
    let mut client = bench.client().await;
    let status = ask(&mut client, &json!({"do": "status"})).await;
    assert_eq!(status["inbounds"][0]["list"], "new");
    // Clients, targets, two for each name, and the server's own.
    assert_eq!(status["files"]["needed"], 100 + 10 + 2 * 8 + 64);
    assert_eq!(
        status["files"]["allowed"].is_u64(),
        cfg!(target_os = "linux")
    );

    let list = json!([{"email": "u1", "id": id(1)}, {"email": "u2", "id": id(2)}]);
    let add = json!({"do": "add", "inbound": "in", "users": list});
    let expected = json!({"revision": 1, "added": 2, "already": 0, "saved": true});
    assert_eq!(ask(&mut client, &add).await, expected);
    let expected = json!({"revision": 1, "added": 0, "already": 2, "saved": true});
    assert_eq!(ask(&mut client, &add).await, expected);
    // The permanent user stays.
    let remove = json!({"do": "remove", "inbound": "in", "emails": ["u1", "u1000", "u3"]});
    let expected = json!({
        "revision": 2, "removed": 1, "absent": 1, "permanent": 1, "closed": 0, "saved": true,
    });
    assert_eq!(ask(&mut client, &remove).await, expected);
    let stale = json!({
        "do": "remove", "inbound": "in", "emails": ["u2"],
        "instance": status["instance"], "if_revision": 1,
    });
    assert_eq!(ask(&mut client, &stale).await["error"], "stale");
    let limits = ask(&mut client, &json!({"do": "limits"})).await;
    let expected = json!({
        "inbound": "in", "name": "connections", "limit": 100, "used": 0, "hits": 0,
    });
    assert_eq!(limits["limits"][0], expected);
    let nowhere = json!({"do": "users", "inbound": "other"});
    assert_eq!(ask(&mut client, &nowhere).await["error"], "unknown_inbound");
    assert_eq!(mode(&folder.at("users")), 0o600);
    drop((client, bench));

    // The file of the socket is still there, and the next server takes its place.
    sleep(Duration::from_millis(50)).await;
    let bench = Bench::new(&folder).await;
    let mut client = bench.client().await;
    let again = ask(&mut client, &json!({"do": "status"})).await;
    let expected = json!({
        "inbound": "in", "revision": 2, "users": 2, "list": "loaded", "saved": true,
        "ended": {}, "lost_datagrams": 0, "mux_stood_ms": 0,
        "names": {"now": 0, "waited_for_own": 0, "waited_for_all": 0},
    });
    assert_eq!(again["inbounds"][0], expected);
    assert_ne!(again["instance"], status["instance"]);
}

#[tokio::test(start_paused = true)]
async fn a_damaged_file_lets_nobody_in_and_is_not_forgotten() {
    const DAMAGED: &str = "zray-users 1 in 5 1\n";
    let folder = Folder::new("damaged");
    let file = folder.at("users");
    fs::write(&file, DAMAGED).unwrap();
    // The second start knows of it as well.
    for _ in 0..2 {
        let inbound = Arc::new(inbound(file.clone()));
        assert_eq!(inbound.origin(), Origin::Damaged);
        assert_eq!(inbound.users().len(), 1);
        // Neither time nor a removal puts an empty list in its place.
        let kept = Arc::clone(&inbound);
        let keeping = tokio::spawn(async move { kept.keep_saved().await });
        let change = inbound.remove(["u1"], |_| Ok(())).await.unwrap();
        assert!(!change.is_saved);
        sleep(60 * SECOND).await;
        keeping.abort();
        assert!(!inbound.is_saved(&inbound.users()));
        assert_eq!(fs::read_to_string(&file).unwrap(), DAMAGED);
    }

    // Nobody new, but this is what the list should be.
    let first = inbound(file.clone());
    let change = first.add(vec![user(1000)], |_| Ok(())).await.unwrap();
    assert!(change.is_saved && change.done.added == 0);
    assert_eq!(inbound(file.clone()).origin(), Origin::Loaded);
    let aside = fs::read_dir(&folder.0)
        .unwrap()
        .map(|file| file.unwrap().path())
        .find(|path| path.to_string_lossy().contains("users.damaged-"));
    assert_eq!(fs::read_to_string(aside.unwrap()).unwrap(), DAMAGED);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn changes_at_once_reach_the_disk_in_their_order() {
    let folder = Folder::new("order");
    let changed = Arc::new(inbound(folder.at("users")));
    let mut changes = Vec::new();
    for number in 1..=30 {
        let changed = Arc::clone(&changed);
        changes.push(tokio::spawn(async move {
            changed.add(vec![user(number)], |_| Ok(())).await.unwrap()
        }));
    }
    for (at, change) in changes.into_iter().enumerate() {
        if at % 3 == 0 {
            // Nobody waits for it, and still it must not come late.
            change.abort();
        } else {
            assert!(change.await.unwrap().is_saved);
        }
    }
    let last = changed.add(vec![user(500)], |_| Ok(())).await.unwrap();
    assert!(last.is_saved);
    let loaded = inbound(folder.at("users"));
    let (loaded, changed) = (loaded.users(), changed.users());
    assert_eq!(loaded.revision(), changed.revision());
    assert_eq!(loaded.snapshot().save("in"), changed.snapshot().save("in"));
}

#[tokio::test(start_paused = true)]
async fn what_the_disk_did_not_take_is_written_again() {
    let folder = Folder::new("again");
    let file = folder.at("later").join("users");
    let inbound = Arc::new(inbound(file.clone()));
    let change = inbound.add(vec![user(1)], |_| Ok(())).await.unwrap();
    assert!(!change.is_saved && !inbound.is_saved(&inbound.users()));
    // It is in force all the same.
    assert_eq!(inbound.users().len(), 2);

    fs::create_dir(folder.at("later")).unwrap();
    let kept = Arc::clone(&inbound);
    let keeping = tokio::spawn(async move { kept.keep_saved().await });
    let start = Instant::now();
    while !inbound.is_saved(&inbound.users()) {
        assert!(start.elapsed() < 60 * SECOND);
        sleep(SECOND).await;
    }
    keeping.abort();
    assert!(file.exists());
}

#[tokio::test]
async fn a_bad_line_is_answered_and_a_too_long_one_ends_the_talk() {
    let folder = Folder::new("lines");
    let bench = Bench::new(&folder).await;
    let mut client = bench.client().await;
    // Two requests in one piece.
    client
        .write_all(b"nonsense\n{\"do\":\"online\"}\n")
        .await
        .unwrap();
    let mut reply = String::new();
    client.read_line(&mut reply).await.unwrap();
    assert!(reply.contains("bad_request"));
    reply.clear();
    client.read_line(&mut reply).await.unwrap();
    assert_eq!(reply, "{\"users\":[]}\n");

    // The server may hang up before it has all of this.
    let _ = client.write_all(&vec![b' '; (4 << 20) + (1 << 20)]).await;
    let mut end = Vec::new();
    let _ = client.read_to_end(&mut end).await;
    // The others are still served.
    let mut client = bench.client().await;
    let status = ask(&mut client, &json!({"do": "status"})).await;
    assert_eq!(status["version"], "1");
}

#[tokio::test(start_paused = true)]
async fn slow_clients_give_their_places_away() {
    let folder = Folder::new("slow");
    let bench = Bench::new(&folder).await;
    let start = Instant::now();
    let mut slow = Vec::new();
    for at in 0..20 {
        let mut client = bench.client().await;
        if at % 2 == 0 {
            client.write_all(b"{").await.unwrap();
        }
        slow.push(client);
    }
    for client in &mut slow {
        assert_eq!(client.read(&mut [0; 1]).await.unwrap(), 0);
    }
    // Eight at a time, and none for longer than the silent ones may.
    assert!(start.elapsed() <= 45 * SECOND, "{:?}", start.elapsed());
}
