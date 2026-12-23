// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at
// https://mozilla.org/MPL/2.0/.
//
// Descends from a Rust port of Xray-core (https://github.com/XTLS/Xray-core). See NOTICE.

use bytes::Bytes;
use uuid::Uuid;
use zray::Result;
use zray::net::{Destination, Host};
use zray::proxy::socks::{decode_udp_datagram, encode_udp_datagram};
use zray::proxy::vless::{
    VlessAddons, decode_datagram_payload, encode_datagram_payload, udp_request_header,
};
use zray::session::{Datagram, UserId};

fn main() -> Result<()> {
    let socks_datagram = Datagram::new(
        Destination::udp(Host::Domain("dns.example".to_owned()), 53),
        Bytes::from_static(b"dns-query"),
    );
    let socks_packet = encode_udp_datagram(&socks_datagram)?;
    let datagram = decode_udp_datagram(&socks_packet)?;

    let user = UserId {
        uuid: Uuid::parse_str("00112233-4455-6677-8899-aabbccddeeff").expect("valid uuid"),
    };
    let vless_header = udp_request_header(user, VlessAddons::default(), &datagram)?;
    let vless_packet = encode_datagram_payload(&datagram)?;
    let (decoded, consumed) = decode_datagram_payload(datagram.destination.clone(), &vless_packet)?;

    println!("socks udp packet len: {}", socks_packet.len());
    println!("vless udp packet len: {}", vless_packet.len());
    println!("vless target: {:?}", vless_header.target);
    println!("decoded datagram: {:?}", decoded);
    println!("consumed: {}", consumed);

    Ok(())
}
