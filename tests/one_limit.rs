//! One limit for uploads to several servers, by nothing but what the crate shows: the example of
//! docs/transports.md.

use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::io::AsyncWriteExt;
use tokio::net::TcpListener;
use tokio::time::timeout;
use zray::client::{Ceiling, Platform, Unread, outbound};
use zray::link::Link;
use zray_outbound::{BoxStream, Host, Opening, Outbound, SystemDialer, Target};

/// As an application does it: a `Platform` for each link, and the same two limits in all of them.
fn client(link: &str, ceiling: &Ceiling, unread: &Unread) -> Arc<dyn Outbound> {
    let mut platform = Platform::new(Arc::new(SystemDialer));
    platform.ceiling = Some(ceiling.clone());
    platform.unread = unread.clone();
    let settings = Link::parse(link).unwrap().settings;
    outbound(&settings, &platform).unwrap()
}

/// An upload to a server of its own that takes nothing, written until it waits.
async fn stuck(ceiling: &Ceiling, unread: &Unread) -> (TcpListener, BoxStream) {
    let server = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let port = server.local_addr().unwrap().port();
    let link = format!(
        "vless://5b0c4a8e-93f1-4d27-8c6a-1f2e3d4c5b6a@127.0.0.1:{port}?encryption=none&security=none&type=tcp"
    );
    let client = client(&link, ceiling, unread);
    let opening = Opening::silent(Instant::now() + Duration::from_secs(10), 1);
    let target = Target::new(Host::Ip(Ipv4Addr::new(192, 0, 2, 1).into()), 80);
    let mut stream = client.connect_tcp(&target, &opening).await.unwrap();
    while let Ok(count) = timeout(Duration::from_secs(1), stream.write(&[7; 32 * 1024])).await {
        assert!(count.unwrap() > 0);
    }
    (server, stream)
}

#[tokio::test]
async fn uploads_to_two_servers_count_under_one_limit() {
    let ceiling = Ceiling::new(16 * 1024 * 1024);
    let unread = Unread::new(8 * 1024 * 1024);
    let first = stuck(&ceiling, &unread).await;
    let alone = ceiling.kept();
    let second = stuck(&ceiling, &unread).await;
    let both = ceiling.kept();
    println!("one keeps {alone} bytes, two keep {both}");
    assert!(alone > 0);
    assert!(both > alone);
    // Nobody has answered.
    assert_eq!(unread.kept(), 0);
    drop(first);
    drop(second);
    let gone = async {
        while ceiling.kept() > 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    timeout(Duration::from_secs(10), gone).await.unwrap();
}
