//! A VLESS server that answers with nothing but its header, against one that is played here.

use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use zray::client::{Platform, outbound};
use zray::link::Link;
use zray_outbound::{BoxStream, Host, Opening, SystemDialer, Target};

/// Version, user, no extras, command, port, IPv4 address.
const REQUEST: usize = 1 + 16 + 1 + 1 + 2 + 1 + 4;

/// The answer's header without anything after it.
const HEADER: &[u8] = &[0, 0];

/// The server says `answer` and ends its side at once, as for a target that did so, and reads on;
/// or it does so after our end. Returns what it has read after the request.
async fn connect(answer: &'static [u8], is_at_once: bool) -> (BoxStream, JoinHandle<Vec<u8>>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let serving = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        stream.read_exact(&mut [0; REQUEST]).await.unwrap();
        let mut got = Vec::new();
        if !is_at_once {
            stream.read_to_end(&mut got).await.unwrap();
        }
        stream.write_all(answer).await.unwrap();
        stream.shutdown().await.unwrap();
        stream.read_to_end(&mut got).await.unwrap();
        got
    });
    let link = format!(
        "vless://5b0c4a8e-93f1-4d27-8c6a-1f2e3d4c5b6a@127.0.0.1:{port}?encryption=none&security=none&type=tcp"
    );
    let settings = Link::parse(&link).unwrap().settings;
    let client = outbound(&settings, &Platform::new(Arc::new(SystemDialer))).unwrap();
    let opening = Opening::silent(std::time::Instant::now() + Duration::from_secs(10), 1);
    let target = Target::new(Host::Ip(Ipv4Addr::new(192, 0, 2, 1).into()), 80);
    (
        client.connect_tcp(&target, &opening).await.unwrap(),
        serving,
    )
}

fn is_told<T: std::fmt::Debug>(result: std::io::Result<T>) {
    let error = result.unwrap_err().to_string();
    assert!(error.contains("empty answer"), "{error}");
}

/// The application hears of the end at once, goes on sending when it likes, and learns at its own
/// end that nobody knows where that went.
#[tokio::test]
async fn an_upload_goes_on_after_an_empty_answer_and_its_end_is_an_error() {
    let (mut stream, serving) = connect(HEADER, true).await;
    let end = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut [0; 9])).await;
    assert_eq!(end.unwrap().unwrap(), 0);
    let mut sent = Vec::new();
    for part in 0..5 {
        let part = vec![part; 100_000];
        stream.write_all(&part).await.unwrap();
        stream.flush().await.unwrap();
        sent.extend(part);
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let end = tokio::time::timeout(Duration::from_secs(5), stream.shutdown()).await;
    is_told(end.unwrap());
    drop(stream);
    let got = tokio::time::timeout(Duration::from_secs(5), serving).await;
    assert!(got.unwrap().unwrap() == sent, "other bytes arrived");
}

/// Without even the header the server may not know the user. Whoever tries one link after another
/// has to hear that at once, with our side still open.
#[tokio::test]
async fn an_end_without_the_answers_header_is_an_error_at_once() {
    let (mut stream, _serving) = connect(b"", true).await;
    stream.write_all(b"question").await.unwrap();
    let end = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut [0; 9])).await;
    let error = end.unwrap().unwrap_err().to_string();
    assert!(error.contains("unknown user"), "{error}");
}

#[tokio::test]
async fn an_empty_answer_after_our_end_is_an_error_for_the_reader() {
    let (mut stream, serving) = connect(HEADER, false).await;
    stream.write_all(&[7; 100_000]).await.unwrap();
    stream.shutdown().await.unwrap();
    let end = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut [0; 9])).await;
    is_told(end.unwrap());
    drop(stream);
    assert_eq!(serving.await.unwrap(), [7; 100_000]);
}
