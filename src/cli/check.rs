//! `zray check`: which links of a file work, one JSON line per link.
//!
//! Links hold credentials, so the output names them by their place in the file.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use zray_outbound::{DialError, Dialer, Reason, SystemDialer};

use crate::client::probe::{Probe, ProbeAnswer};
use crate::client::socks_dialer::SocksDialer;
use crate::client::{Platform, outbound};
use crate::error::{Result, ZrayError};
use crate::link::{Link, LinkError, parse_subscription};

pub(super) const HELP: &str = "\
zray check FILE [options]

Makes real requests through every link of the file (one per line, or a base64 subscription)
and prints one JSON object per link:
  index      place in the file, from 0
  ok, tries  answered requests, with any HTTP status, and all of them
  ms         median time to the first byte
  status     HTTP status of the last answer
  bytes      size of the last answer
  stage, reason, detail   why the last failed request failed
  unverified  the link turns the certificate check off
  certificate  for such links: valid, invalid (the reason is unverified: it works only with
              -allow-unverified), unchecked (with that option), null when it was not seen
Lines come as the checks end, not in the order of the file. A check that does not end in
time gets its line too, with the reason hung; one that crashes may leave none.

options:
  -url <url>          what to ask for (default https://www.gstatic.com/generate_204)
  -tries <n>          requests per link, 100 at most (default 3; 0: only parse the links)
  -parallel <n>       links at a time, 512 at most (default 16)
  -timeout <seconds>  limit of one request, 3600 at most (default 12)
  -socks <ip:port>    reach the servers through this SOCKS5 proxy, TCP only: links over QUIC
                      (Hysteria, TUIC, XHTTP over HTTP/3) fail with it
  -user, -password    its credentials, both or none
  -allow-unverified   do not check the certificate where the link says so (insecure=1);
                      without this it is checked like any other

Exit code: 0 when every link was checked, whether it works or not; 1 when the options are
wrong, the file could not be read, or a check hung or crashed.
";

/// Parsed options.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct CheckOptions {
    file: String,
    url: String,
    tries: u32,
    parallel: usize,
    timeout: Duration,
    socks: Option<SocketAddr>,
    user: Option<String>,
    password: Option<String>,
    allow_unverified: bool,
}

const fn usage(reason: &'static str) -> ZrayError {
    ZrayError::Protocol {
        protocol: "check",
        reason,
    }
}

impl CheckOptions {
    pub fn parse(args: Vec<String>) -> Result<Self> {
        let mut options = Self {
            file: String::new(),
            url: "https://www.gstatic.com/generate_204".to_owned(),
            tries: 3,
            parallel: 16,
            timeout: Duration::from_secs(12),
            socks: None,
            user: None,
            password: None,
            allow_unverified: false,
        };
        let mut args = args.into_iter();
        while let Some(arg) = args.next() {
            let Some(name) = arg.strip_prefix('-') else {
                if !options.file.is_empty() {
                    return Err(usage("more than one file"));
                }
                options.file = arg;
                continue;
            };
            if name.trim_start_matches('-') == "allow-unverified" {
                options.allow_unverified = true;
                continue;
            }
            let value = args.next().ok_or(usage("an option without a value"))?;
            let bad = |_| usage("a number was expected");
            match name.trim_start_matches('-') {
                "url" => options.url = value,
                "tries" => options.tries = value.parse::<u32>().map_err(bad)?.min(100),
                "parallel" => {
                    options.parallel = value.parse::<usize>().map_err(bad)?.clamp(1, 512);
                }
                "timeout" => {
                    let seconds = value.parse::<u64>().map_err(bad)?;
                    options.timeout = Duration::from_secs(seconds.min(3_600));
                }
                "socks" => {
                    let address = value.parse().map_err(|_| usage("-socks needs ip:port"))?;
                    options.socks = Some(address);
                }
                "user" => options.user = Some(value),
                "password" => options.password = Some(value),
                _ => return Err(usage("unknown option")),
            }
        }
        if options.file.is_empty() {
            return Err(usage("no file given"));
        }
        if options.user.is_some() != options.password.is_some() {
            return Err(usage("-user and -password go together"));
        }
        if options.user.is_some() && options.socks.is_none() {
            return Err(usage("-user and -password belong to -socks"));
        }
        Ok(options)
    }
}

pub(super) async fn run(options: CheckOptions) -> Result<()> {
    let text = std::fs::read_to_string(&options.file)
        .map_err(|source| ZrayError::io("links read", source))?;
    let probe = Probe::new(&options.url, options.timeout).ok_or(usage("bad -url"))?;
    let dialer: Arc<dyn Dialer> = match options.socks {
        None => Arc::new(SystemDialer),
        Some(server) => Arc::new(SocksDialer {
            server,
            credentials: options.user.zip(options.password),
        }),
    };
    let mut platform = Platform::new(dialer);
    platform.allow_unverified = options.allow_unverified;
    let slots = Arc::new(Semaphore::new(options.parallel));
    let links = parse_subscription(&text);
    let limit = options.timeout.saturating_mul(options.tries) + GRACE;
    let board = Arc::new(Board::new(links.len(), limit));
    board.watch(&slots)?;
    let mut checks = JoinSet::new();
    for (index, (_, link)) in links.into_iter().enumerate() {
        let (slots, probe, platform) = (slots.clone(), probe.clone(), platform.clone());
        let board = board.clone();
        checks.spawn(async move {
            // The semaphore is never closed.
            let _slot = slots.acquire_owned().await;
            board.begin(index);
            let line = check(index, link, &probe, &platform, options.tries).await;
            board.end(index, &line);
        });
    }
    let mut failure = None;
    while let Some(result) = checks.join_next().await {
        // One broken check must not hide the others.
        if let Err(error) = result {
            failure = Some(error);
        }
    }
    // They may all have ended before the thread below looked again.
    let hung = board.hung();
    match failure {
        Some(error) => Err(ZrayError::io("check", std::io::Error::other(error))),
        None if hung > 0 => Err(ZrayError::io("check", std::io::Error::other(told(hung)))),
        None => Ok(()),
    }
}

/// What a check may take beyond the limits of its requests.
const GRACE: Duration = Duration::from_secs(5);

#[derive(Clone, Copy, Debug)]
enum State {
    Waiting,
    Running(Instant),
    Printed,
    /// Printed, and by the thread that keeps the time.
    Hung,
}

/// Sees to it that every link gets its line in time.
///
/// Every request has a limit, but a timer cannot stop a task that never yields. So the time is
/// also kept by a thread of its own, which needs nothing from the runtime.
#[derive(Debug)]
struct Board {
    states: Mutex<Vec<State>>,
    /// What one check may take.
    limit: Duration,
}

impl Board {
    fn new(links: usize, limit: Duration) -> Self {
        Self {
            states: Mutex::new(vec![State::Waiting; links]),
            limit,
        }
    }

    fn states(&self) -> MutexGuard<'_, Vec<State>> {
        self.states.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn begin(&self, index: usize) {
        self.states()[index] = State::Running(Instant::now());
    }

    fn end(&self, index: usize, line: &Value) {
        let mut states = self.states();
        // Late, and reported as such already.
        if !matches!(states[index], State::Printed | State::Hung) {
            println!("{line}");
            states[index] = State::Printed;
        }
    }

    /// Reports the checks that are over their limit; `stuck`: also those that never began.
    fn report_overdue(&self, now: Instant, stuck: bool) -> usize {
        let mut overdue = 0;
        for (index, state) in self.states().iter_mut().enumerate() {
            let is_overdue = match *state {
                State::Waiting => stuck,
                State::Running(since) => now.saturating_duration_since(since) > self.limit,
                State::Printed | State::Hung => false,
            };
            if is_overdue {
                println!("{}", overdue_line(index));
                *state = State::Hung;
                overdue += 1;
            }
        }
        overdue
    }

    /// `(printed, running)`.
    fn counts(&self) -> (usize, usize) {
        let states = self.states();
        let count =
            |wanted: fn(&State) -> bool| states.iter().filter(|state| wanted(state)).count();
        (
            count(|state| matches!(state, State::Printed | State::Hung)),
            count(|state| matches!(state, State::Running(_))),
        )
    }

    /// How many checks were over their limit, those that ended later too.
    fn hung(&self) -> usize {
        let states = self.states();
        let hung = states.iter().filter(|state| matches!(state, State::Hung));
        hung.count()
    }

    /// Starts the thread. It ends the process if a check hung, for such a task cannot be
    /// stopped otherwise.
    fn watch(self: &Arc<Self>, slots: &Arc<Semaphore>) -> Result<()> {
        let (board, slots) = (Arc::downgrade(self), slots.clone());
        let watch = move || {
            let mut progress = (0, Instant::now());
            while let Some(board) = board.upgrade() {
                let now = Instant::now();
                let (printed, running) = board.counts();
                if printed != progress.0 || running > 0 {
                    progress = (printed, now);
                }
                // Free slots and nobody takes them: every thread of the runtime is lost.
                let stuck = board.hung() > 0 && now.saturating_duration_since(progress.1) > GRACE;
                let overdue = board.report_overdue(now, stuck);
                // Their slots go to those that wait.
                slots.add_permits(overdue);
                let hung = board.hung();
                if hung > 0 && board.counts().0 == board.states().len() {
                    eprintln!("zray check: {}", told(hung));
                    std::process::exit(1);
                }
                drop(board);
                std::thread::sleep(Duration::from_millis(200));
            }
        };
        std::thread::Builder::new()
            .name("check-watch".to_owned())
            .spawn(watch)
            .map(drop)
            .map_err(|source| ZrayError::io("check thread", source))
    }
}

fn told(hung: usize) -> String {
    format!("{hung} checks did not end in time, which is a bug")
}

fn overdue_line(index: usize) -> Value {
    json!({
        "index": index, "ok": 0, "tries": 0, "ms": null,
        "stage": "check", "reason": "hung", "detail": "the check did not end in time",
    })
}

async fn check(
    index: usize,
    link: std::result::Result<Link, LinkError>,
    probe: &Probe,
    platform: &Platform,
    tries: u32,
) -> Value {
    let link = match link {
        Ok(link) => link,
        Err(error) => {
            return json!({
                "index": index, "ok": 0, "tries": 0, "ms": null,
                "stage": "link", "reason": error.kind(), "detail": error.to_string(),
            });
        }
    };
    let mut answers: Vec<ProbeAnswer> = Vec::new();
    let mut failure: Option<DialError> = None;
    let mut tried = 0;
    match outbound(&link.settings, platform) {
        Err(error) => failure = Some(error),
        Ok(outbound) => {
            for _ in 0..tries {
                tried += 1;
                match probe.run(&*outbound).await {
                    Ok(answer) => answers.push(answer),
                    Err(error) => failure = Some(error),
                }
            }
        }
    }
    let mut times: Vec<_> = answers.iter().map(|answer| answer.first_byte).collect();
    times.sort_unstable();
    let mut line = json!({
        "index": index,
        "unverified": link.unverified,
        "ok": answers.len(),
        "tries": tried,
        "ms": times.get(times.len() / 2).map(|time| time.as_millis() as u64),
        "status": answers.last().map(|answer| answer.status),
        "bytes": answers.last().map(|answer| answer.bytes),
    });
    if link.unverified {
        let is_bad = |error: &DialError| error.reason == Reason::Unverified;
        line["certificate"] = json!(match (platform.allow_unverified, answers.len()) {
            (_, 0) if failure.as_ref().is_some_and(is_bad) => Some("invalid"),
            (_, 0) => None,
            (true, _) => Some("unchecked"),
            (false, _) => Some("valid"),
        });
    }
    if let Some(error) = failure {
        line["stage"] = json!(error.stage.as_str());
        line["reason"] = json!(error.reason.as_str());
        line["detail"] = json!(error.detail);
    }
    line
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn credentials_without_a_use_are_an_error() {
        let is_good = |options: &str| {
            let args = options.split_whitespace().map(str::to_owned).collect();
            CheckOptions::parse(args).is_ok()
        };
        assert!(is_good("links.txt") && is_good("links.txt -socks 127.0.0.1:1"));
        assert!(is_good("links.txt -socks 127.0.0.1:1 -user a -password b"));
        assert!(!is_good("links.txt -socks 127.0.0.1:1 -user a"));
        assert!(!is_good("links.txt -socks 127.0.0.1:1 -password b"));
        assert!(!is_good("links.txt -user a -password b"));
    }

    #[test]
    fn the_help_tells_the_limits_and_the_exit_code() {
        let args = [
            "links.txt",
            "-tries",
            "1000",
            "-parallel",
            "1000",
            "-timeout",
            "18446744073709551615",
        ];
        let options = CheckOptions::parse(args.map(str::to_owned).into()).unwrap();
        for (option, most) in [
            ("-tries <n>", options.tries as usize),
            ("-parallel <n>", options.parallel),
            ("-timeout <seconds>", options.timeout.as_secs() as usize),
        ] {
            let line = HELP.lines().find(|line| line.contains(option)).unwrap();
            assert!(line.contains(&format!("{most} at most")), "{line}");
        }
        let (_, exit) = HELP.split_once("Exit code: ").unwrap();
        assert!(exit.contains("hung or crashed"), "{exit}");
    }

    #[test]
    fn a_check_that_never_ends_is_reported_once() {
        let board = Board::new(3, Duration::from_secs(10));
        let start = Instant::now();
        board.begin(0);
        board.begin(1);
        board.end(1, &json!({"index": 1}));
        assert_eq!(board.report_overdue(start, false), 0);
        let later = start + Duration::from_secs(11);
        assert_eq!(board.report_overdue(later, false), 1);
        assert_eq!(board.report_overdue(later, false), 0);
        assert_eq!(board.counts(), (2, 0));
        // It ends after all: the line is there already.
        board.end(0, &json!({"index": 0}));
        assert_eq!(board.hung(), 1, "and the exit code says so");
        assert_eq!(board.report_overdue(later, true), 1);
        assert_eq!((board.counts(), board.hung()), ((3, 0), 2));
    }
}
