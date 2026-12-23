//! How soon a connection goes when both the application and the target have closed theirs.

use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use zray_outbound::{DialError, Opening, Outbound, Reason, Stage};

/// The application has seen the target's end and closes too: nobody else has a part in this.
const AT_ONCE: Duration = Duration::from_secs(1);

/// The target ends last, and its server takes up to three seconds to pass that on. Seven is the
/// shortest that this client waits for a silent server: it must not have waited.
const SOON: Duration = Duration::from_secs(5);

/// Between the application's end and the target's.
const PAUSE: Duration = Duration::from_millis(300);

/// Relays an application's connection like a local proxy, once with the application's end first
/// and once with the target's.
pub async fn both(
    name: &str,
    outbound: &dyn Outbound,
    opening: fn() -> Opening,
) -> Result<(), DialError> {
    for (is_target_first, limit) in [(false, SOON), (true, AT_ONCE)] {
        let took = one(outbound, &opening(), is_target_first).await?;
        println!("{name}: both ends closed, the target first: {is_target_first}; gone in {took:?}");
        if took > limit {
            let detail = format!("the target first: {is_target_first}; stayed for {took:?}");
            return Err(DialError::new(Stage::Transport, Reason::Timeout, detail));
        }
    }
    Ok(())
}

async fn one(
    outbound: &dyn Outbound,
    opening: &Opening,
    is_target_first: bool,
) -> Result<Duration, DialError> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let target = listener.local_addr().unwrap();
    let serving = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await?;
        stream.read_exact(&mut [0; 8]).await?;
        if !is_target_first {
            tokio::time::sleep(PAUSE).await;
        }
        stream.write_all(b"answer").await?;
        drop(stream);
        Ok::<_, std::io::Error>(Instant::now())
    });
    let mut remote = outbound.connect_tcp(&target.into(), opening).await?;
    let door = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let mut application = TcpStream::connect(door.local_addr().unwrap())
        .await
        .unwrap();
    let (mut near, _) = door.accept().await.unwrap();
    let relay = tokio::spawn(async move {
        let last_words = tokio::io::copy_bidirectional(&mut near, &mut remote).await;
        drop(remote);
        (Instant::now(), last_words)
    });
    application.write_all(b"question").await.unwrap();
    if !is_target_first {
        application.shutdown().await.unwrap();
    }
    let mut answer = [0; 6];
    if application.read_exact(&mut answer).await.is_err() {
        let (_, last_words) = relay.await.unwrap();
        let detail = format!("the target first: {is_target_first}; no answer: {last_words:?}");
        return Err(DialError::new(Stage::Target, Reason::Closed, detail));
    }
    assert_eq!(&answer, b"answer");
    if is_target_first {
        // Some servers keep the target's end to themselves until ours; that is not waited out.
        let end = tokio::time::timeout(SOON, application.read(&mut answer)).await;
        if end.is_err() {
            println!("the target's end did not come before ours");
        }
        application.shutdown().await.unwrap();
    }
    let left = Instant::now();
    let closed = serving.await.unwrap().unwrap();
    // What the connection says at the end does not matter here.
    let (gone, _) = relay.await.unwrap();
    Ok(gone.saturating_duration_since(closed.max(left)))
}
