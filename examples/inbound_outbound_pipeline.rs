// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at
// https://mozilla.org/MPL/2.0/.
//
// Descends from a Rust port of Xray-core (https://github.com/XTLS/Xray-core). See NOTICE.

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use uuid::Uuid;
use zray::Result;
use zray::net::{Destination, Host};
use zray::proxy::socks::{Inbound as SocksInbound, Settings as SocksSettings};
use zray::proxy::vless::{
    Outbound as VlessOutbound, OutboundSettings as VlessOutboundSettings, User as VlessUser,
    VLESS_VERSION, VlessAddons, VlessResponseHeader, read_request_header, write_response_header,
};
use zray::proxy::{AcceptContext, ConnectContext, InboundService};
use zray::session::{Flow, UserId};

#[tokio::main]
async fn main() -> Result<()> {
    let socks = SocksInbound::new(SocksSettings::default());
    let (socks_client, socks_server) = tokio::io::duplex(256);

    let socks_client_task = tokio::spawn(async move {
        drive_socks_connect_client(socks_client)
            .await
            .expect("socks client exchange");
    });

    let inbound_session = socks
        .accept(socks_server, AcceptContext { metadata: None })
        .await?;
    socks_client_task.await.expect("socks client task");

    let user = VlessUser {
        id: UserId {
            uuid: Uuid::parse_str("00112233-4455-6677-8899-aabbccddeeff").expect("valid uuid"),
        },
        email: Some("user@example.com".to_owned()),
        flow: Some(Flow::XtlsRprxVision),
    };
    let vless = VlessOutbound::new(VlessOutboundSettings { user, flow: None }, None);
    let (vless_client, vless_server) = tokio::io::duplex(256);

    let vless_server_task = tokio::spawn(async move {
        drive_vless_server(vless_server)
            .await
            .expect("vless server exchange");
    });

    let outbound_session = vless
        .connect_stream(
            vless_client,
            inbound_session.metadata.destination.clone(),
            ConnectContext {
                metadata: Some(inbound_session.metadata.clone()),
            },
        )
        .await?;
    vless_server_task.await.expect("vless server task");

    println!("inbound target:  {:?}", inbound_session.target());
    println!("outbound target: {:?}", outbound_session.target());
    println!("outbound user:   {:?}", outbound_session.metadata.user);

    Ok(())
}

async fn drive_socks_connect_client(mut stream: tokio::io::DuplexStream) -> Result<()> {
    stream
        .write_all(&[5, 1, 0])
        .await
        .map_err(|source| zray::ZrayError::io("example socks methods write", source))?;
    let mut method = [0; 2];
    stream
        .read_exact(&mut method)
        .await
        .map_err(|source| zray::ZrayError::io("example socks method read", source))?;
    assert_eq!(method, [5, 0]);

    stream
        .write_all(&[
            5, 1, 0, 3, 11, b'e', b'x', b'a', b'm', b'p', b'l', b'e', b'.', b'c', b'o', b'm', 1,
            187,
        ])
        .await
        .map_err(|source| zray::ZrayError::io("example socks request write", source))?;
    let mut reply = [0; 10];
    stream
        .read_exact(&mut reply)
        .await
        .map_err(|source| zray::ZrayError::io("example socks reply read", source))?;
    assert_eq!(reply[1], 0);

    stream
        .write_all(b"GET / HTTP/1.1\r\nHost: Routed.Example\r\n\r\n")
        .await
        .map_err(|source| zray::ZrayError::io("example payload write", source))?;
    stream
        .shutdown()
        .await
        .map_err(|source| zray::ZrayError::io("example payload shutdown", source))?;

    Ok(())
}

async fn drive_vless_server(mut stream: tokio::io::DuplexStream) -> Result<()> {
    let request = read_request_header(&mut stream).await?;
    assert_eq!(
        request.target.destination(),
        Some(&Destination::tcp(
            Host::Domain("example.com".to_owned()),
            443
        ))
    );
    assert_eq!(request.addons, VlessAddons::vision());

    write_response_header(
        &mut stream,
        &VlessResponseHeader::new(VLESS_VERSION, VlessAddons::default()),
    )
    .await
}

trait RequestTargetExt {
    fn destination(&self) -> Option<&Destination>;
}

impl RequestTargetExt for zray::proxy::vless::VlessRequestTarget {
    fn destination(&self) -> Option<&Destination> {
        match self {
            Self::Destination(destination) => Some(destination),
            Self::Mux | Self::Rvs => None,
        }
    }
}
