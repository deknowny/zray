// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at
// https://mozilla.org/MPL/2.0/.
//
// Descends from a Rust port of Xray-core (https://github.com/XTLS/Xray-core). See NOTICE.

use tokio::io::AsyncWriteExt;
use zray::net::{Destination, Host};
use zray::session::{Flow, Session, SessionMetadata};
use zray::{Result, ZrayError, copy_bidirectional};

#[tokio::main]
async fn main() -> Result<()> {
    let destination = Destination::tcp(Host::Domain("example.com".to_owned()), 443);
    let mut metadata = SessionMetadata::new(destination);
    metadata.flow = Some(Flow::XtlsRprxVision);

    let stream = Vec::<u8>::new();
    let session = Session::new(stream, metadata);

    println!("target: {:?}", session.target());
    println!("flow:   {:?}", session.metadata.flow);

    let (mut inbound_app, mut inbound_proxy) = tokio::io::duplex(64);
    let (mut outbound_proxy, mut outbound_app) = tokio::io::duplex(64);

    inbound_app
        .write_all(b"ping")
        .await
        .map_err(|source| ZrayError::io("example inbound write", source))?;
    inbound_app
        .shutdown()
        .await
        .map_err(|source| ZrayError::io("example inbound shutdown", source))?;
    outbound_app
        .shutdown()
        .await
        .map_err(|source| ZrayError::io("example outbound shutdown", source))?;

    let stats = copy_bidirectional(&mut inbound_proxy, &mut outbound_proxy).await?;

    println!("relay stats: {:?}", stats);

    Ok(())
}
