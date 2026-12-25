//! Servers that answer with nothing, or with nothing but a header: VLESS and Shadowsocks without
//! encryption, played here.

use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use zray::client::{Platform, outbound};
use zray::link::Link;
use zray_outbound::{BoxStream, Host, Opening, SystemDialer, Target};

/// A protocol whose empty answer does not tell whether the target was reached.
struct Kind {
    link: &'static str,
    /// The length of the request before the application's data.
    request: usize,
}

const VLESS: Kind = Kind {
    link: "vless://5b0c4a8e-93f1-4d27-8c6a-1f2e3d4c5b6a@127.0.0.1:PORT?encryption=none&security=none&type=tcp",
    // Version, user, no extras, command, port, IPv4 address.
    request: 1 + 16 + 1 + 1 + 2 + 1 + 4,
};

const PLAIN_SHADOWSOCKS: Kind = Kind {
    link: "ss://none:a@127.0.0.1:PORT",
    // IPv4 address, port.
    request: 1 + 4 + 2,
};

/// The answer's header without anything after it.
const HEADER: &[u8] = &[0, 0];

/// The server says `answer` and ends its side at once, as for a target that did so, and reads on;
/// or it does so after our end. Returns what it has read after the request.
async fn connect(
    kind: Kind,
    answer: &'static [u8],
    is_at_once: bool,
) -> (BoxStream, JoinHandle<Vec<u8>>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let serving = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        stream.read_exact(&mut vec![0; kind.request]).await.unwrap();
        let mut got = Vec::new();
        if !is_at_once {
            stream.read_to_end(&mut got).await.unwrap();
        }
        stream.write_all(answer).await.unwrap();
        stream.shutdown().await.unwrap();
        stream.read_to_end(&mut got).await.unwrap();
        got
    });
    let link = kind.link.replace("PORT", &port.to_string());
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
    let (mut stream, serving) = connect(VLESS, HEADER, true).await;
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
    let (mut stream, _serving) = connect(VLESS, b"", true).await;
    stream.write_all(b"question").await.unwrap();
    let end = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut [0; 9])).await;
    let error = end.unwrap().unwrap_err().to_string();
    assert!(error.contains("unknown user"), "{error}");
}

#[tokio::test]
async fn an_empty_answer_after_our_end_is_an_error_for_the_reader() {
    let (mut stream, serving) = connect(VLESS, HEADER, false).await;
    stream.write_all(&[7; 100_000]).await.unwrap();
    stream.shutdown().await.unwrap();
    let end = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut [0; 9])).await;
    is_told(end.unwrap());
    drop(stream);
    assert_eq!(serving.await.unwrap(), [7; 100_000]);
}

/// Without encryption the server's end is all there is to see.
#[tokio::test]
async fn an_empty_answer_over_plain_shadowsocks_is_an_error_too() {
    let (mut stream, serving) = connect(PLAIN_SHADOWSOCKS, b"", true).await;
    stream.write_all(b"question").await.unwrap();
    let end = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut [0; 9])).await;
    assert_eq!(end.unwrap().unwrap(), 0);
    let end = tokio::time::timeout(Duration::from_secs(5), stream.shutdown()).await;
    is_told(end.unwrap());
    drop(stream);
    assert_eq!(serving.await.unwrap(), b"question");

    let (mut stream, serving) = connect(PLAIN_SHADOWSOCKS, b"", false).await;
    stream.write_all(b"question").await.unwrap();
    stream.shutdown().await.unwrap();
    // The server hears of our end after 2 s of quiet.
    let end = tokio::time::timeout(Duration::from_secs(10), stream.read(&mut [0; 9])).await;
    is_told(end.unwrap());
    drop(stream);
    assert_eq!(serving.await.unwrap(), b"question");
}

/// One byte is an answer: its end is an ordinary one.
#[tokio::test]
async fn an_answer_over_plain_shadowsocks_ends_as_usual() {
    let (mut stream, serving) = connect(PLAIN_SHADOWSOCKS, b"!", true).await;
    stream.write_all(b"question").await.unwrap();
    let mut answer = Vec::new();
    let end = tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut answer)).await;
    end.unwrap().unwrap();
    assert_eq!(answer, b"!");
    let end = tokio::time::timeout(Duration::from_secs(5), stream.shutdown()).await;
    end.unwrap().unwrap();
    drop(stream);
    assert_eq!(serving.await.unwrap(), b"question");
}
