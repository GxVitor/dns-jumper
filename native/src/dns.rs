use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const QTYPE_A: u16 = 1;
pub const QTYPE_AAAA: u16 = 28;

#[derive(Clone, Debug)]
pub enum DnsAnswer {
    Ips { ips: Vec<IpAddr>, ttl: u32 },
    NxDomain { ttl: u32 },
    NoData { ttl: u32 },
}

pub fn build_query(host: &str, qtype: u16) -> Option<Vec<u8>> {
    let trimmed = host.trim_end_matches('.');
    if trimmed.is_empty() || trimmed.len() > 253 { return None; }
    let mut out = Vec::with_capacity(12 + trimmed.len() + 6);
    out.extend_from_slice(&[0x00, 0x00, 0x01, 0x00]); // ID=0, RD=1
    out.extend_from_slice(&[0x00, 0x01, 0x00, 0x00]); // QD=1, AN=0
    out.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]); // NS=0, AR=0
    for label in trimmed.split('.') {
        let bytes = label.as_bytes();
        if bytes.is_empty() || bytes.len() > 63 { return None; }
        out.push(bytes.len() as u8);
        out.extend_from_slice(bytes);
    }
    out.push(0x00);
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&[0x00, 0x01]);
    Some(out)
}

fn skip_name(buf: &[u8], mut off: usize) -> Option<usize> {
    for _ in 0..128 {
        let b = *buf.get(off)?;
        if b == 0 { return Some(off + 1); }
        if (b & 0xC0) == 0xC0 { return if off + 1 < buf.len() { Some(off + 2) } else { None }; }
        if (b & 0xC0) != 0 { return None; }
        off = off.checked_add(1 + b as usize)?;
        if off > buf.len() { return None; }
    }
    None
}

pub fn parse_response(buf: &[u8], wanted_qtype: u16) -> Result<DnsAnswer, String> {
    if buf.len() < 12 { return Err("resposta DNS curta demais".to_owned()); }
    if (buf[2] & 0x80) == 0 { return Err("resposta DNS invalida (QR=0)".to_owned()); }
    let rcode = buf[3] & 0x0F;
    let qdcount = u16::from_be_bytes([buf[4], buf[5]]) as usize;
    let ancount = u16::from_be_bytes([buf[6], buf[7]]) as usize;
    let mut off = 12;
    for _ in 0..qdcount {
        off = skip_name(buf, off).ok_or("nome invalido na question")?;
        off = off.checked_add(4).filter(|&end| end <= buf.len()).ok_or("question truncada")?;
    }
    let mut ips = Vec::new();
    let mut min_ttl: Option<u32> = None;
    for _ in 0..ancount {
        off = skip_name(buf, off).ok_or("nome invalido na answer")?;
        if off + 10 > buf.len() { return Err("answer truncada".to_owned()); }
        let rtype = u16::from_be_bytes([buf[off], buf[off + 1]]);
        let rclass = u16::from_be_bytes([buf[off + 2], buf[off + 3]]);
        let ttl = u32::from_be_bytes([buf[off + 4], buf[off + 5], buf[off + 6], buf[off + 7]]);
        let rdlen = u16::from_be_bytes([buf[off + 8], buf[off + 9]]) as usize;
        off += 10;
        if off + rdlen > buf.len() { return Err("rdata truncado".to_owned()); }
        if rclass == 1 && rtype == wanted_qtype {
            if wanted_qtype == QTYPE_A && rdlen == 4 {
                ips.push(IpAddr::V4(Ipv4Addr::new(buf[off], buf[off + 1], buf[off + 2], buf[off + 3])));
                min_ttl = Some(min_ttl.map_or(ttl, |cur| cur.min(ttl)));
            } else if wanted_qtype == QTYPE_AAAA && rdlen == 16 {
                let mut arr = [0u8; 16];
                arr.copy_from_slice(&buf[off..off + 16]);
                ips.push(IpAddr::V6(Ipv6Addr::from(arr)));
                min_ttl = Some(min_ttl.map_or(ttl, |cur| cur.min(ttl)));
            }
        }
        off += rdlen;
    }
    if !ips.is_empty() { return Ok(DnsAnswer::Ips { ips, ttl: min_ttl.unwrap_or(60) }); }
    match rcode {
        3 => Ok(DnsAnswer::NxDomain { ttl: 20 }),
        0 => Ok(DnsAnswer::NoData { ttl: 30 }),
        _ => Err(format!("DNS rcode={rcode}")),
    }
}