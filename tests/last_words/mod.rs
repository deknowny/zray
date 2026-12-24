//! What an application says right before it leaves still reaches the target.

use std::net::Ipv4Addr;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use zray_outbound::{DialError, Opening, Outbound, Stage, Target};

fn failed(error: std::io::Error) -> DialError {
    DialError::from_io(Stage::Proxy, &error)
}

/// Dropped right after the last word: the target still gets everything.
pub async fn at_once(client: &dyn Outbound, opening: fn() -> Opening) -> Result<(), DialError> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let target = Target::from(listener.local_addr().unwrap());
    let mut stream = client.connect_tcp(&target, &opening()).await?;
    stream.write_all(&vec![7; 100_000]).await.map_err(failed)?;
    stream.shutdown().await.map_err(failed)?;
    drop(stream);
    let (mut arrival, _) = listener.accept().await.map_err(failed)?;
    let mut got = Vec::new();
    arrival.read_to_end(&mut got).await.map_err(failed)?;
    assert_eq!(got.len(), 100_000, "bytes of a dropped stream");
    Ok(())
}

/// Whether the server still carries our words once the target has ended its side. The stream
/// stays open meanwhile, so what gets lost here is lost by the server.
async fn carries_after_the_targets_end(
    client: &dyn Outbound,
    opening: fn() -> Opening,
) -> Result<bool, DialError> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let target = Target::from(listener.local_addr().unwrap());
    let hearing = tokio::spawn(async move {
        let (mut arrival, _) = listener.accept().await?;
        // An end without a word would look like a target that was not reached.
        arrival.write_all(b"1").await?;
        arrival.shutdown().await?;
        let mut got = [0; 5];
        let heard = tokio::time::timeout(Duration::from_secs(3), arrival.read_exact(&mut got));
        Ok::<_, std::io::Error>(matches!(heard.await, Ok(Ok(_))) && got == *b"hello")
    });
    let mut stream = client.connect_tcp(&target, &opening()).await?;
    let mut word = Vec::new();
    stream.read_to_end(&mut word).await.map_err(failed)?;
    assert_eq!(word, b"1");
    // The server may have stopped listening, which is an answer, too.
    let written = stream.write_all(b"hello").await;
    let heard = hearing.await.unwrap().map_err(failed)?;
    println!("after the target's end: written {written:?}, heard {heard}");
    drop(stream);
    Ok(heard)
}

/// The target has ended its side and reads slowly; the application says a lot, ends and drops the
/// stream with much of that still unsent.
pub async fn after_the_targets_end(
    client: &dyn Outbound,
    opening: fn() -> Opening,
) -> Result<(), DialError> {
    const LENGTH: usize = 8 << 20;
    if !carries_after_the_targets_end(client, opening).await? {
        println!("the server hears nothing after the target's end");
        return Ok(());
    }
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let target = Target::from(listener.local_addr().unwrap());
    let hearing = tokio::spawn(async move {
        let (mut arrival, _) = listener.accept().await?;
        // An end without a word would look like a target that was not reached.
        arrival.write_all(b"1").await?;
        arrival.shutdown().await?;
        tokio::time::sleep(Duration::from_millis(500)).await;
        let mut got = Vec::new();
        arrival.read_to_end(&mut got).await?;
        Ok::<_, std::io::Error>(got.len())
    });
    let mut stream = client.connect_tcp(&target, &opening()).await?;
    let mut word = Vec::new();
    stream.read_to_end(&mut word).await.map_err(failed)?;
    assert_eq!(word, b"1");
    stream.write_all(&vec![7; LENGTH]).await.map_err(failed)?;
    stream.shutdown().await.map_err(failed)?;
    drop(stream);
    let got = hearing.await.unwrap().map_err(failed)?;
    println!("after the target's end {got} of {LENGTH}");
    assert_eq!(got, LENGTH);
    Ok(())
}
