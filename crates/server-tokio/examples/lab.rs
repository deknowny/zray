//! A server for the lab (`lab/accept.py`), not for people: plain VLESS on this machine only.
//!
//!     lab CONFIG
//!
//! `CONFIG` is a JSON file, see `server::run` for its fields. The process works until it is killed.

#[cfg(unix)]
mod server {
    use std::error::Error;
    use std::net::{Ipv4Addr, SocketAddr};
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::time::Duration;

    use serde_json::Value;
    use tokio::net::TcpListener;
    use zray_server::connection::Patience;
    use zray_server::egress::Rules;
    use zray_server::limits::Limits;
    use zray_server::sessions;
    use zray_server::users::{User, Users};
    use zray_server_tokio::accept::accept;
    use zray_server_tokio::control::{Desk, Place, bind, control};
    use zray_server_tokio::inbound::{Inbound, Settings};
    use zray_server_tokio::memory::Pool;

    type Failure = Box<dyn Error>;

    /// - `control`: the path of the control socket;
    /// - `memory`: the limit in bytes;
    /// - `request`, `idle`, `idle_udp`, `after_client`, `after_target`: seconds;
    /// - `inbounds`: `tag`, `port`, `users` (`email` and `id`), `only_ipv4`, `open_private`, and
    ///   `resolver`, an address or null.
    pub async fn run(path: &str) -> Result<(), Failure> {
        let config: Value = serde_json::from_slice(&std::fs::read(path)?)?;
        let counters = Arc::default();
        let memory = usize::try_from(number(&config, "memory")?)?;
        let memory = Arc::new(Pool::new(memory));
        let mut inbounds = Vec::new();
        for entry in config["inbounds"].as_array().ok_or("no inbounds")? {
            let mut users = Users::default();
            users.add(read_users(entry)?)?;
            let settings = settings(&config, entry)?;
            let port = u16::try_from(number(entry, "port")?)?;
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, port)).await?;
            let (counters, memory) = (Arc::clone(&counters), Arc::clone(&memory));
            let inbound = Arc::new(Inbound::new(settings, users, counters, memory)?);
            tokio::spawn(accept(listener, Arc::clone(&inbound)));
            inbounds.push(inbound);
        }
        let place = Place {
            path: PathBuf::from(text(&config, "control")?),
            mode: 0o600,
            owner: (None, None),
        };
        // The last to open: whoever can ask it finds the inbounds ready.
        let desk = Desk::new(env!("CARGO_PKG_VERSION"), inbounds, counters);
        control(bind(&place)?, Arc::new(desk)).await;
        Ok(())
    }

    /// The limits are not measured: only so large that the lab does not meet them by chance.
    fn settings(config: &Value, inbound: &Value) -> Result<Settings, Failure> {
        let seconds = |name| number(config, name).map(Duration::from_secs);
        let patience = Patience {
            request: seconds("request")?,
            idle: seconds("idle")?,
            idle_udp: seconds("idle_udp")?,
            after_client: seconds("after_client")?,
            after_target: seconds("after_target")?,
            last_bytes: seconds("idle")?,
        };
        let resolver = match &inbound["resolver"] {
            Value::String(resolver) => Some(resolver.parse::<SocketAddr>()?),
            _ => None,
        };
        Ok(Settings {
            name: text(inbound, "tag")?.to_owned(),
            patience,
            limits: Limits {
                connections: 10_000,
                unknown: 5000,
                unknown_from_address: None,
                from_user: 10_000,
            },
            dial_within: Duration::from_secs(10),
            rules: Rules {
                resolver,
                only_ipv4: inbound["only_ipv4"] == true,
                open_private: inbound["open_private"] == true,
                ..Rules::default()
            },
            names: 64,
            names_of_user: 32,
            mux: sessions::Limits {
                sessions: 128,
                from_session: 1 << 18,
                together: 1 << 21,
            },
            mux_patience: sessions::Patience {
                stuck: patience.idle.min(patience.idle_udp) / 2,
                idle: patience.idle,
                idle_udp: patience.idle_udp,
                after_client: patience.after_client,
            },
            source: None,
            outbound: "any".to_owned(),
        })
    }

    fn read_users(inbound: &Value) -> Result<Vec<User>, Failure> {
        let list = inbound["users"].as_array().ok_or("no users")?;
        list.iter()
            .map(|user| Ok(User::new(text(user, "email")?, text(user, "id")?)?))
            .collect()
    }

    fn number(from: &Value, name: &str) -> Result<u64, Failure> {
        let number = from[name].as_u64();
        number.ok_or_else(|| format!("no number `{name}`").into())
    }

    fn text<'a>(from: &'a Value, name: &str) -> Result<&'a str, Failure> {
        let text = from[name].as_str();
        text.ok_or_else(|| format!("no text `{name}`").into())
    }
}

#[cfg(unix)]
#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let path = std::env::args().nth(1).ok_or("usage: lab CONFIG")?;
    server::run(&path).await
}

#[cfg(not(unix))]
fn main() {}
