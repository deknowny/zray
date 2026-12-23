// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at
// https://mozilla.org/MPL/2.0/.
//
// Descends from a Rust port of Xray-core (https://github.com/XTLS/Xray-core). See NOTICE.

use tokio::io::AsyncWriteExt;
use uuid::Uuid;
use zray::Result;
use zray::net::{Destination, Host};
use zray::proxy::vless::{
    VlessAddons, VlessRequestHeader, VlessRequestTarget, VlessResponseHeader,
    decode_request_header, decode_response_header, encode_request_header, encode_response_header,
    read_request_header, read_response_header, read_udp_packet, write_request_header,
    write_response_header, write_udp_packet,
};
use zray::session::UserId;

#[tokio::main]
async fn main() -> Result<()> {
    let user = UserId {
        uuid: Uuid::parse_str("00112233-4455-6677-8899-aabbccddeeff").expect("valid uuid"),
    };
    let header = VlessRequestHeader::new(
        user,
        VlessAddons::vision(),
        VlessRequestTarget::Destination(Destination::tcp(
            Host::Domain("www.example.com".to_owned()),
            443,
        )),
    );

    let encoded = encode_request_header(&header)?;
    let (decoded, consumed) = decode_request_header(&encoded)?;
    let response = VlessResponseHeader::new(decoded.version, VlessAddons::default());
    let encoded_response = encode_response_header(&response)?;
    let (_, response_consumed) = decode_response_header(&encoded_response, decoded.version)?;
    let (mut client, mut server) = tokio::io::duplex(128);
    let async_header = header.clone();
    let writer = tokio::spawn(async move {
        write_request_header(&mut client, &async_header)
            .await
            .expect("request header write");
        client.shutdown().await.expect("request stream shutdown");
    });
    let async_decoded = read_request_header(&mut server).await?;
    writer.await.expect("request writer task");

    let (mut client, mut server) = tokio::io::duplex(32);
    let writer = tokio::spawn(async move {
        write_response_header(&mut client, &response)
            .await
            .expect("response header write");
    });
    let async_response = read_response_header(&mut server, decoded.version).await?;
    writer.await.expect("response writer task");
    let (mut client, mut server) = tokio::io::duplex(32);
    let writer = tokio::spawn(async move {
        write_udp_packet(&mut client, b"hello")
            .await
            .expect("udp packet write");
    });
    let udp_packet = read_udp_packet(&mut server).await?;
    writer.await.expect("udp writer task");

    println!("encoded len: {}", encoded.len());
    println!("consumed:    {}", consumed);
    println!("target:      {:?}", decoded.target);
    println!("addons:      {:?}", decoded.addons);
    println!("response len: {}", response_consumed);
    println!("async target: {:?}", async_decoded.target);
    println!("async response: {:?}", async_response.addons);
    println!("udp packet: {:?}", udp_packet);

    Ok(())
}
