use super::Params;
use std::io::{self, Read, Write};

const VERSION: u8 = 1;
const REQUEST_ID: u16 = 1;
const BEGIN_REQUEST: u8 = 1;
const END_REQUEST: u8 = 3;
const PARAMS: u8 = 4;
const STDIN: u8 = 5;
const STDOUT: u8 = 6;
const STDERR: u8 = 7;
const MAX_CONTENT: usize = u16::MAX as usize;

pub struct EndStatus {
    pub application: u32,
    pub protocol: u8,
}

pub fn request(
    stream: &mut (impl Read + Write),
    params: &Params,
) -> io::Result<(Vec<u8>, Vec<u8>, EndStatus)> {
    let mut encoded = Vec::new();
    for (name, value) in params {
        encode_length(&mut encoded, name.len())?;
        encode_length(&mut encoded, value.len())?;
        encoded.extend_from_slice(name.as_bytes());
        encoded.extend_from_slice(value.as_bytes());
    }
    write_record(stream, BEGIN_REQUEST, &[0, 1, 0, 0, 0, 0, 0, 0])?;
    for chunk in encoded.chunks(MAX_CONTENT) {
        write_record(stream, PARAMS, chunk)?;
    }
    write_record(stream, PARAMS, &[])?;
    write_record(stream, STDIN, &[])?;
    stream.flush()?;

    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    loop {
        let mut header = [0; 8];
        stream.read_exact(&mut header)?;
        if header[0] != VERSION || u16::from_be_bytes([header[2], header[3]]) != REQUEST_ID {
            return Err(invalid("unexpected FastCGI version or request ID"));
        }
        let mut content = vec![0; u16::from_be_bytes([header[4], header[5]]) as usize];
        stream.read_exact(&mut content)?;
        stream.read_exact(&mut [0; 255][..usize::from(header[6])])?;
        match header[1] {
            STDOUT => stdout.extend(content),
            STDERR => stderr.extend(content),
            END_REQUEST => {
                let body: [u8; 8] = content
                    .try_into()
                    .map_err(|_| invalid("invalid FastCGI END_REQUEST length"))?;
                let status = EndStatus {
                    application: u32::from_be_bytes([body[0], body[1], body[2], body[3]]),
                    protocol: body[4],
                };
                return Ok((stdout, stderr, status));
            }
            _ => return Err(invalid("unexpected FastCGI response record type")),
        }
    }
}

fn encode_length(output: &mut Vec<u8>, length: usize) -> io::Result<()> {
    if length < 128 {
        output.push(length as u8);
    } else {
        let length = u32::try_from(length)
            .ok()
            .filter(|length| *length <= 0x7fff_ffff)
            .ok_or_else(|| invalid("FastCGI parameter exceeds the 31-bit length limit"))?;
        output.extend_from_slice(&(length | 0x8000_0000).to_be_bytes());
    }
    Ok(())
}

fn write_record(output: &mut impl Write, kind: u8, content: &[u8]) -> io::Result<()> {
    let [len_hi, len_lo] = (content.len() as u16).to_be_bytes();
    let [id_hi, id_lo] = REQUEST_ID.to_be_bytes();
    output.write_all(&[VERSION, kind, id_hi, id_lo, len_hi, len_lo, 0, 0])?;
    output.write_all(content)
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
