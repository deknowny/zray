//! Which first bytes of an application a target may get twice.

/// How much is looked at, and kept to be sent again.
pub const MAX_START: usize = zray_machine::MAX_REPLAY;

/// The whole first write of an application is something a target may get twice, on two
/// connections of which one is dropped: a TLS `ClientHello` without 0-RTT. It carries nothing of
/// the application yet, and nothing has happened for the target.
///
/// Anything else may be a payment, a `GET` as well: some links work only once.
#[must_use]
pub fn is_harmless(data: &[u8]) -> bool {
    data.len() <= MAX_START && is_client_hello(data).unwrap_or(false)
}

/// Splits off a vector with a length of `N` bytes in front.
fn vector<'a, const N: usize>(from: &mut &'a [u8]) -> Option<&'a [u8]> {
    let (length, rest) = from.split_first_chunk::<N>()?;
    let length = length
        .iter()
        .fold(0, |sum, byte| sum << 8 | usize::from(*byte));
    let (vector, rest) = rest.split_at_checked(length)?;
    *from = rest;
    Some(vector)
}

/// One `ClientHello` and nothing else; `None`: not that.
fn is_client_hello(mut data: &[u8]) -> Option<bool> {
    const EARLY_DATA: [u8; 2] = [0, 42];
    let mut message = Vec::new();
    while !data.is_empty() {
        data = data.strip_prefix(&[0x16, 3])?.get(1..)?;
        message.extend_from_slice(vector::<2>(&mut data)?);
    }
    let mut rest = message.strip_prefix(&[1])?;
    let mut hello = vector::<3>(&mut rest)?;
    if !rest.is_empty() {
        return Some(false);
    }
    hello = hello.get(2 + 32..)?;
    vector::<1>(&mut hello)?;
    vector::<2>(&mut hello)?;
    vector::<1>(&mut hello)?;
    if hello.is_empty() {
        return Some(true);
    }
    let mut extensions = vector::<2>(&mut hello)?;
    while !extensions.is_empty() {
        let (kind, rest) = extensions.split_first_chunk::<2>()?;
        extensions = rest;
        vector::<2>(&mut extensions)?;
        if *kind == EARLY_DATA {
            return Some(false);
        }
    }
    Some(hello.is_empty())
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;

    pub(in crate::client) fn hello(extensions: &[(u16, &[u8])]) -> Vec<u8> {
        let mut listed = Vec::new();
        for (kind, data) in extensions {
            listed.extend(kind.to_be_bytes());
            listed.extend((data.len() as u16).to_be_bytes());
            listed.extend(*data);
        }
        let mut body = vec![3, 3];
        body.extend([7; 32]);
        body.extend([2, 1, 1]);
        body.extend([0, 2, 0x13, 1]);
        body.extend([1, 0]);
        body.extend((listed.len() as u16).to_be_bytes());
        body.extend(listed);
        let mut message = vec![1, 0];
        message.extend((body.len() as u16).to_be_bytes());
        message.extend(body);
        message
    }

    pub(in crate::client) fn record(data: &[u8]) -> Vec<u8> {
        let mut record = vec![0x16, 3, 1];
        record.extend((data.len() as u16).to_be_bytes());
        record.extend(data);
        record
    }

    #[test]
    fn a_hello_may_come_twice_but_not_with_early_data() {
        let plain = hello(&[(0, b"name"), (51, b"key")]);
        assert!(is_harmless(&record(&plain)));
        let in_two = [record(&plain[..20]), record(&plain[20..])].concat();
        assert!(is_harmless(&in_two));
        assert!(!is_harmless(&record(&hello(&[(0, b"name"), (42, b"")]))));
        let with_more = [record(&plain), vec![0x17, 3, 3, 0, 1, 9]].concat();
        assert!(!is_harmless(&with_more));
        for cut in 0..record(&plain).len() {
            assert!(!is_harmless(&record(&plain)[..cut]), "{cut}");
        }
    }

    #[test]
    fn requests_are_never_harmless() {
        for request in [
            "GET / HTTP/1.1\r\n\r\n",
            "GET /a?b HTTP/1.1\r\nHost: a\r\nAccept: */*\r\n\r\n",
            "HEAD / HTTP/1.1\r\nHost: a\r\n\r\n",
            "POST / HTTP/1.1\r\nHost: a\r\n\r\n",
            "",
        ] {
            assert!(!is_harmless(request.as_bytes()), "{request:?}");
        }
    }
}
