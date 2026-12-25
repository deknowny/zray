//! Uploads to a target that ends its side at once without a word and reads on
//! (`nc -l < /dev/null > file`), and to one that is not there.

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket};
use zray_outbound::{DialError, Opening, Outbound, Reason, Stage};

const PART: usize = 1_000_000;

/// What a server is known to pass on after the target's end.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Carries {
    Nothing,
    /// What comes without a long pause. No TUIC server is like that.
    #[allow(dead_code)]
    Moving,
    Everything,
}

/// The target got no more from `.0` on, and its end at `.1`.
pub type Pause = (Instant, Instant);

/// What is not as expected.
pub struct Wrong {
    pub row: String,
    /// Only that the upload over the slow way was cut, that the application heard of it, and the last
    /// pause before.
    #[allow(dead_code)]
    pub cut: Option<Pause>,
}

impl std::fmt::Debug for Wrong {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.row)
    }
}

fn failed(error: std::io::Error) -> DialError {
    DialError::from_io(Stage::Proxy, &error)
}

/// Two parts with `pause` between them. How much of both the target got, whether the application
/// heard of an error, and the target's last pause, if it saw the end.
async fn upload(
    outbound: &dyn Outbound,
    opening: fn() -> Opening,
    part: usize,
    pause: Duration,
) -> (usize, Result<(), DialError>, Option<Pause>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let target = listener.local_addr().unwrap();
    println!("PORT {} | a silent target", target.port());
    let mut hearing = tokio::spawn(async move {
        let (mut arrival, _) = listener.accept().await.unwrap();
        arrival.shutdown().await.unwrap();
        let (mut buffer, mut got) = (vec![0; 65_536], 0);
        let mut last = Instant::now();
        while let Ok(more @ 1..) = arrival.read(&mut buffer).await {
            assert!(buffer[..more].iter().all(|byte| *byte == 7));
            got += more;
            last = Instant::now();
        }
        (got, Some((last, Instant::now())))
    });
    let step = Mutex::new("opening");
    // Both ways at the same time, as a local proxy does.
    let mut held = None;
    let work = async {
        let stream = outbound.connect_tcp(&target.into(), &opening()).await?;
        let (reader, writer) = held.insert(tokio::io::split(stream));
        let writing = async {
            *step.lock().unwrap() = "the first part";
            writer.write_all(&vec![7; part]).await.map_err(failed)?;
            writer.flush().await.map_err(failed)?;
            tokio::time::sleep(pause).await;
            *step.lock().unwrap() = "the second part";
            writer.write_all(&vec![7; part]).await.map_err(failed)?;
            *step.lock().unwrap() = "our end";
            writer.shutdown().await.map_err(failed)
        };
        let reading = async {
            let mut answer = Vec::new();
            reader.read_to_end(&mut answer).await.map_err(failed)?;
            assert!(answer.is_empty());
            Ok(())
        };
        tokio::try_join!(writing, reading).map(drop)
    };
    let end = tokio::time::timeout(pause + Duration::from_secs(45), work).await;
    // Closed at once, a stream takes back what is still on its way. That is not the server's doing.
    let got = match tokio::time::timeout(Duration::from_secs(5), &mut hearing).await {
        Ok(got) => Ok(got),
        Err(_) => {
            drop(held);
            tokio::time::timeout(Duration::from_secs(10), hearing).await
        }
    };
    let (got, last) = got.map_or((0, None), Result::unwrap);
    let hangs = || {
        let detail = format!("the upload hangs in {}", step.lock().unwrap());
        Err(DialError::new(Stage::Proxy, Reason::Timeout, detail))
    };
    (got, end.unwrap_or_else(|_| hangs()), last)
}

/// An address that refuses connections for as long as the socket is kept. A port that was only free
/// a moment ago may already belong to the target of another test.
pub fn nobody() -> (TcpSocket, SocketAddr) {
    let socket = TcpSocket::new_v4().unwrap();
    socket.bind((Ipv4Addr::LOCALHOST, 0).into()).unwrap();
    let address = socket.local_addr().unwrap();
    (socket, address)
}

/// A request to a target that is not there, our side left open: how long the opening took, how
/// soon after it the end is seen, and what our own end brings then.
async fn request(
    outbound: &dyn Outbound,
    opening: fn() -> Opening,
) -> (Duration, Duration, Result<(), DialError>) {
    let (_kept, target) = nobody();
    println!("PORT {} | nobody", target.port());
    let began = Instant::now();
    let (mut opened, mut heard) = (None, None);
    let work = async {
        let mut stream = outbound.connect_tcp(&target.into(), &opening()).await?;
        opened = Some(began.elapsed());
        stream.write_all(&[7; 100]).await.map_err(failed)?;
        stream.flush().await.map_err(failed)?;
        let end = stream.read(&mut [0; 1]).await;
        heard = Some(began.elapsed());
        assert_eq!(end.map_err(failed)?, 0);
        stream.shutdown().await.map_err(failed)
    };
    let end = tokio::time::timeout(Duration::from_secs(45), work).await;
    let end = end.expect("the request hangs");
    let opened = opened.unwrap_or_else(|| began.elapsed());
    let heard = heard.unwrap_or_else(|| began.elapsed());
    (opened, heard - opened, end)
}

/// A target may also have heard enough: it answers in the middle of an upload and ends its side.
/// That is a whole answer and an ordinary end, whatever became of the rest.
async fn enough(outbound: &dyn Outbound, opening: fn() -> Opening) -> Result<(), DialError> {
    const ANSWER: &[u8] = b"that will do";
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let target = listener.local_addr().unwrap();
    println!("PORT {} | an early answer", target.port());
    let serving = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        stream.read_exact(&mut [0; 1_000]).await.unwrap();
        stream.write_all(ANSWER).await.unwrap();
        stream.shutdown().await.unwrap();
        let mut rest = vec![0; 1 << 16];
        while matches!(stream.read(&mut rest).await, Ok(1..)) {}
    });
    let work = async {
        let stream = outbound.connect_tcp(&target.into(), &opening()).await?;
        let (mut reader, mut writer) = tokio::io::split(stream);
        let writing = async {
            writer.write_all(&vec![7; PART]).await?;
            writer.shutdown().await
        };
        let reading = async {
            let mut answer = Vec::new();
            let end = reader.read_to_end(&mut answer).await.map_err(failed);
            if end.is_err() {
                println!("the early answer: {} bytes, then {end:?}", answer.len());
            }
            end?;
            assert_eq!(answer, ANSWER);
            Ok(())
        };
        let (written, read) = tokio::join!(writing, reading);
        // The server may have closed the connection, but there was an answer.
        if let Err(error) = written {
            assert!(!error.to_string().contains("empty answer"), "{error}");
        }
        read
    };
    let end = tokio::time::timeout(Duration::from_secs(45), work).await;
    serving.abort();
    end.unwrap_or_else(|_| {
        let detail = "the early answer hangs";
        Err(DialError::new(Stage::Proxy, Reason::Timeout, detail))
    })
}

/// All of it, the upload also with a pause of a minute. `narrow`: the same server over a slow way,
/// which needs longer for its 4 MB than a server waits for a silent target.
/// What does not arrive must be told.
pub async fn check(
    name: &str,
    outbound: &dyn Outbound,
    narrow: &dyn Outbound,
    opening: fn() -> Opening,
    carries: Carries,
) -> Result<(), Wrong> {
    let minute = Duration::from_secs(60);
    let (slow, paused, (opened, heard, refused), enough) = tokio::join!(
        upload(narrow, opening, 2 * PART, Duration::ZERO),
        upload(outbound, opening, PART, minute),
        request(outbound, opening),
        enough(outbound, opening),
    );
    let pause = slow.2.map(|(from, to)| to - from);
    let (slow, cut) = ((slow.0, slow.1), slow.2);
    let paused = (paused.0, paused.1);
    let row = format!(
        "{name}: slow {slow:?}, the last pause {pause:?}; paused {paused:?}; missing: open {opened:?}, end {heard:?}, {refused:?}; enough {enough:?}"
    );
    println!("{row}");
    let ends = [&slow.1, &paused.1, &refused];
    let is_told = ends
        .iter()
        .all(|end| matches!(end, Err(error) if error.reason != Reason::Timeout));
    let whole = 2 * PART;
    // One that cuts the upload may still have taken all of it before: that is a matter of time.
    let is_whole = slow.0 == 2 * whole || carries == Carries::Nothing;
    let is_expected = (paused.0 == whole) == (carries == Carries::Everything);
    let is_right = is_told && is_expected && enough.is_ok() && heard < Duration::from_secs(3);
    if is_right && is_whole {
        return Ok(());
    }
    let cut = cut.filter(|_| is_right);
    Err(Wrong { row, cut })
}
