//! Reads the server name (SNI) from a TLS ClientHello before any handshake,
//! to route TLS ports. Only the bytes the client sent first are parsed; they
//! are then forwarded unchanged (passthrough) or handed to the handshake
//! (terminate).

/// The outcome of parsing the start of a TLS connection.
#[derive(Debug, PartialEq, Eq)]
pub enum Hello {
    /// More bytes are needed. Holds the total length needed, when known.
    Incomplete,
    /// A complete ClientHello, with its server name if it sent one.
    Complete(Option<String>),
    /// Not a TLS ClientHello.
    Invalid,
}

/// Largest ClientHello accepted. Real ones are a few KiB; post-quantum key
/// shares push them past 1 KiB, so leave room.
pub const MAX_HELLO: usize = 64 * 1024;

const HANDSHAKE: u8 = 22;
const CLIENT_HELLO: u8 = 1;
const SERVER_NAME: u16 = 0;
const HOST_NAME: u8 = 0;

/// Parses `buf`, the bytes received so far. The ClientHello may span several
/// TLS records.
pub fn parse(buf: &[u8]) -> Hello {
    // Concatenate handshake record payloads until the message is complete.
    let mut msg = Vec::new();
    let mut rest = buf;
    loop {
        if rest.len() < 5 {
            return Hello::Incomplete;
        }
        if rest[0] != HANDSHAKE || rest[1] != 3 {
            return Hello::Invalid;
        }
        let len = u16::from_be_bytes([rest[3], rest[4]]) as usize;
        if len == 0 || len > 1 << 14 {
            return Hello::Invalid;
        }
        if rest.len() < 5 + len {
            return Hello::Incomplete;
        }
        msg.extend_from_slice(&rest[5..5 + len]);
        rest = &rest[5 + len..];
        if msg.len() >= 4 {
            if msg[0] != CLIENT_HELLO {
                return Hello::Invalid;
            }
            let need = 4 + (u32::from_be_bytes([0, msg[1], msg[2], msg[3]]) as usize);
            if need > MAX_HELLO {
                return Hello::Invalid;
            }
            if msg.len() >= need {
                return match server_name(&msg[4..need]) {
                    Some(name) => Hello::Complete(name),
                    None => Hello::Invalid,
                };
            }
        }
    }
}

/// Reads the body of a ClientHello. `None` when it is malformed.
fn server_name(body: &[u8]) -> Option<Option<String>> {
    let mut r = Reader(body);
    r.take(2 + 32)?; // version, random
    let n = r.u8()? as usize;
    r.take(n)?; // session id
    let n = r.u16()? as usize;
    r.take(n)?; // cipher suites
    let n = r.u8()? as usize;
    r.take(n)?; // compression methods
    if r.0.is_empty() {
        return Some(None); // no extensions
    }
    let n = r.u16()? as usize;
    let mut exts = Reader(r.take(n)?);
    while !exts.0.is_empty() {
        let typ = exts.u16()?;
        let n = exts.u16()? as usize;
        let data = exts.take(n)?;
        if typ != SERVER_NAME {
            continue;
        }
        let mut list = Reader(data);
        let n = list.u16()? as usize;
        let mut names = Reader(list.take(n)?);
        while !names.0.is_empty() {
            let kind = names.u8()?;
            let n = names.u16()? as usize;
            let name = names.take(n)?;
            if kind == HOST_NAME {
                let name = std::str::from_utf8(name).ok()?;
                return Some(Some(name.trim_end_matches('.').to_ascii_lowercase()));
            }
        }
        return Some(None);
    }
    Some(None)
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        if self.0.len() < n {
            return None;
        }
        let (head, tail) = self.0.split_at(n);
        self.0 = tail;
        Some(head)
    }
    fn u8(&mut self) -> Option<u8> {
        Some(self.take(1)?[0])
    }
    fn u16(&mut self) -> Option<u16> {
        let b = self.take(2)?;
        Some(u16::from_be_bytes([b[0], b[1]]))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A ClientHello with the given extensions, in records of at most
    /// `record` bytes.
    fn hello(exts: &[(u16, Vec<u8>)], record: usize) -> Vec<u8> {
        let mut body = vec![3, 3];
        body.extend([7u8; 32]);
        body.push(0); // session id
        body.extend([0, 2, 0x13, 0x01]); // one cipher suite
        body.extend([1, 0]); // null compression
        let mut ext = Vec::new();
        for (t, d) in exts {
            ext.extend(t.to_be_bytes());
            ext.extend((d.len() as u16).to_be_bytes());
            ext.extend(d);
        }
        body.extend((ext.len() as u16).to_be_bytes());
        body.extend(ext);
        let mut msg = vec![CLIENT_HELLO];
        msg.extend(&(body.len() as u32).to_be_bytes()[1..]);
        msg.extend(body);
        let mut out = Vec::new();
        for chunk in msg.chunks(record) {
            out.extend([HANDSHAKE, 3, 1]);
            out.extend((chunk.len() as u16).to_be_bytes());
            out.extend(chunk);
        }
        out
    }

    fn sni(name: &str) -> (u16, Vec<u8>) {
        let mut entry = vec![HOST_NAME];
        entry.extend((name.len() as u16).to_be_bytes());
        entry.extend(name.as_bytes());
        let mut d = (entry.len() as u16).to_be_bytes().to_vec();
        d.extend(entry);
        (SERVER_NAME, d)
    }

    #[test]
    fn finds_the_server_name_after_other_extensions() {
        let buf = hello(&[(10, vec![0, 2, 0, 29]), sni("Abc.Example.com.")], 1 << 14);
        assert_eq!(parse(&buf), Hello::Complete(Some("abc.example.com".into())));
    }

    #[test]
    fn needs_every_record_of_a_split_hello() {
        let buf = hello(&[(21, vec![0; 300]), sni("abc.example.com")], 100);
        for cut in [0, 3, 5, 104, buf.len() - 1] {
            assert_eq!(parse(&buf[..cut]), Hello::Incomplete, "cut at {cut}");
        }
        assert_eq!(parse(&buf), Hello::Complete(Some("abc.example.com".into())));
    }

    #[test]
    fn hello_without_sni_and_garbage() {
        assert_eq!(parse(&hello(&[], 1 << 14)), Hello::Complete(None));
        assert_eq!(parse(b"GET / HTTP/1.1\r\n\r\n"), Hello::Invalid);
        let mut bad = hello(&[sni("a.example")], 1 << 14);
        bad[5] = 2; // ServerHello
        assert_eq!(parse(&bad), Hello::Invalid);
        let mut short = hello(&[sni("a.example")], 1 << 14);
        let n = short.len();
        short[n - 10] = 0xff; // name length past the end
        assert_eq!(parse(&short), Hello::Invalid);
    }
}
