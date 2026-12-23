// SPDX-License-Identifier: MPL-2.0 AND BSD-3-Clause
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at
// https://mozilla.org/MPL/2.0/.
//
// Descends from a Rust port of REALITY (https://github.com/XTLS/REALITY, a fork of Go's
// crypto/tls) and of Xray-core (https://github.com/XTLS/Xray-core). See NOTICE.

use zray::Result;
use zray::transport::reality::{AuthKey, CLIENT_RANDOM_LEN, PrivateKey, PublicKeyBytes};

fn main() -> Result<()> {
    let client_private =
        PrivateKey::from_base64_url("SbvWdnJV9bNifY4nzUce6v5n47H-6vpDxrgTDtWDXqg")?;
    let server_public =
        PublicKeyBytes::from_base64_url("7Q9CMmKH5NE-gDEZc6ddoR6hpm4vsd7qn5Pk8bP2YjQ")?;

    let client_public = client_private.public_key();
    let shared = client_private.diffie_hellman(&server_public);
    let auth_key = AuthKey::derive(&shared, &client_random());

    println!("client public key: {}", client_public.to_base64_url());
    println!("server public key: {}", server_public.to_base64_url());
    println!("auth key length:   {}", auth_key.as_bytes().len());

    Ok(())
}

fn client_random() -> [u8; CLIENT_RANDOM_LEN] {
    [
        0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24,
        25, 26, 27, 28, 29, 30, 31,
    ]
}
