use super::{fastcgi, login_params};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::time::Duration;

fn read_record(stream: &mut UnixStream) -> (u8, Vec<u8>) {
    let mut header = [0; 8];
    stream.read_exact(&mut header).unwrap();
    assert_eq!((header[0], header[2], header[3]), (1, 0, 1));
    let mut body = vec![0; u16::from_be_bytes([header[4], header[5]]) as usize];
    stream.read_exact(&mut body).unwrap();
    stream.read_exact(&mut vec![0; header[6] as usize]).unwrap();
    (header[1], body)
}

fn reply(stream: &mut UnixStream, kind: u8, body: &[u8]) {
    let length = u8::try_from(body.len()).unwrap();
    stream.write_all(&[1, kind, 0, 1, 0, length, 3, 0]).unwrap();
    stream.write_all(body).unwrap();
    stream.write_all(&[0; 3]).unwrap();
}

fn length(bytes: &mut &[u8]) -> usize {
    if bytes[0] & 0x80 == 0 {
        return bytes.split_off(..1).unwrap()[0] as usize;
    }
    let encoded = bytes.split_off(..4).unwrap().try_into().unwrap();
    (u32::from_be_bytes(encoded) & 0x7fff_ffff) as usize
}

type Response = std::io::Result<(Vec<u8>, Vec<u8>, fastcgi::EndStatus)>;

fn exchange(response: impl FnOnce(&mut UnixStream) + Send) -> Response {
    let (mut client, mut stream) = UnixStream::pair().unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    client
        .set_write_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let cookie = format!("testapp_auth={}", "a".repeat(130));
    let params = login_params(
        "testproj",
        "山田",
        "next=%2Ftestproj",
        vec![format!("HTTP_COOKIE={cookie}")],
    )
    .unwrap();
    std::thread::scope(|scope| {
        let server = scope.spawn(move || verify_request(&mut stream, &cookie, response));
        let result = fastcgi::request(&mut client, &params);
        server.join().unwrap();
        result
    })
}

fn verify_request(stream: &mut UnixStream, cookie: &str, response: impl FnOnce(&mut UnixStream)) {
    assert_eq!(read_record(stream), (1, vec![0, 1, 0, 0, 0, 0, 0, 0]));
    let mut encoded = Vec::new();
    loop {
        let (kind, body) = read_record(stream);
        assert_eq!(kind, 4);
        if body.is_empty() {
            break;
        }
        encoded.extend(body);
    }
    assert_eq!(read_record(stream), (5, vec![]));
    let mut bytes = encoded.as_slice();
    let mut params = BTreeMap::new();
    while !bytes.is_empty() {
        let name_length = length(&mut bytes);
        let value_length = length(&mut bytes);
        let name = std::str::from_utf8(bytes.split_off(..name_length).unwrap()).unwrap();
        let value = std::str::from_utf8(bytes.split_off(..value_length).unwrap()).unwrap();
        assert!(params.insert(name, value).is_none());
    }
    for (name, expected) in [
        ("SCRIPT_NAME", "/testproj"),
        ("PATH_INFO", "/login"),
        ("REMOTE_USER", "山田"),
        ("REQUEST_METHOD", "GET"),
        ("QUERY_STRING", "next=%2Ftestproj"),
        ("REQUEST_URI", "/testproj/login?next=%2Ftestproj"),
        ("DOCUMENT_URI", "/testproj/login"),
        ("HTTPS", "on"),
        (
            "SERVER_SOFTWARE",
            concat!("passkeyd/", env!("CARGO_PKG_VERSION")),
        ),
        ("SERVER_NAME", "fastcgi-app.example.com"),
        ("HTTP_HOST", "fasctcgi-app.example.com"),
        ("CONTENT_LENGTH", ""),
        ("HTTP_COOKIE", cookie),
    ] {
        assert_eq!(params[name], expected);
    }
    assert_eq!(params.len(), 23);
    response(stream);
}

#[test]
fn returns_cgi_response_and_diagnostics() {
    let (stdout, stderr, status) = exchange(|stream| {
        reply(stream, 6, b"Status: 302 Found\r\n");
        reply(stream, 7, b"diagnostic\n");
        reply(stream, 6, b"Set-Cookie: testapp_auth=abc\r\n\r\n\xff");
        reply(stream, 6, b"");
        reply(stream, 7, b"");
        reply(stream, 3, &[0; 8]);
    })
    .unwrap();
    assert_eq!(
        stdout,
        b"Status: 302 Found\r\nSet-Cookie: testapp_auth=abc\r\n\r\n\xff"
    );
    assert_eq!(stderr, b"diagnostic\n");
    assert_eq!((status.protocol, status.application), (0, 0));
}

#[test]
fn decodes_nonzero_end_status() {
    let (_, _, status) = exchange(|stream| {
        reply(stream, 3, &[0, 0, 1, 2, 2, 0, 0, 0]);
    })
    .unwrap();
    assert_eq!((status.protocol, status.application), (2, 258));
}

#[test]
fn rejects_response_without_end_request() {
    let result = exchange(|stream| reply(stream, 6, b"partial"));
    assert!(matches!(result, Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof));
}
