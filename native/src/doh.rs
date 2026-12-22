use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream};
use std::sync::{Mutex, OnceLock, RwLock};
use std::time::{Duration, Instant};

use native_tls::{TlsConnector, TlsStream};
use crate::dns::{self, DnsAnswer};

const MAX_HEADERS: usize = 16 * 1024;
const MAX_BODY: usize = 64 * 1024;
const MAX_POOL: usize = 4;
const MAX_IDLE: Duration = Duration::from_secs(45);
const MAX_CACHE: usize = 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EndpointKey { pub ip: IpAddr, pub port: u16, pub host: String, pub path: String }

#[derive(Clone, Debug)]
pub struct DohConfig {
    pub provider: String, pub ip: IpAddr, pub backup_ip: Option<IpAddr>,
    pub port: u16, pub host: String, pub path: String,
    pub ipv4_only: bool, pub min_ttl: u32, pub max_ttl: u32, pub timeout_ms: u64,
}

impl DohConfig {
    pub fn preset(name: &str) -> Self {
        match name {
            "google" => Self { provider: "google".into(), ip: IpAddr::V4(Ipv4Addr::new(8,8,8,8)), backup_ip: Some(IpAddr::V4(Ipv4Addr::new(8,8,4,4))), port: 443, host: "dns.google".into(), path: "/dns-query".into(), ipv4_only: true, min_ttl: 30, max_ttl: 3600, timeout_ms: 1500 },
            "quad9" => Self { provider: "quad9".into(), ip: IpAddr::V4(Ipv4Addr::new(9,9,9,9)), backup_ip: Some(IpAddr::V4(Ipv4Addr::new(149,112,112,112))), port: 443, host: "dns.quad9.net".into(), path: "/dns-query".into(), ipv4_only: true, min_ttl: 30, max_ttl: 3600, timeout_ms: 1500 },
            "adguard" => Self { provider: "adguard".into(), ip: IpAddr::V4(Ipv4Addr::new(94,140,14,14)), backup_ip: Some(IpAddr::V4(Ipv4Addr::new(94,140,15,15))), port: 443, host: "dns.adguard-dns.com".into(), path: "/dns-query".into(), ipv4_only: true, min_ttl: 30, max_ttl: 3600, timeout_ms: 1500 },
            _ => Self { provider: "cloudflare".into(), ip: IpAddr::V4(Ipv4Addr::new(1,1,1,1)), backup_ip: Some(IpAddr::V4(Ipv4Addr::new(1,0,0,1))), port: 443, host: "cloudflare-dns.com".into(), path: "/dns-query".into(), ipv4_only: true, min_ttl: 30, max_ttl: 3600, timeout_ms: 1500 },
        }
    }
    pub fn endpoint_key(&self) -> EndpointKey { EndpointKey { ip: self.ip, port: self.port, host: self.host.clone(), path: self.path.clone() } }
}

struct PooledConn { key: EndpointKey, stream: TlsStream<TcpStream>, last_used: Instant }
struct CacheEntry { answer: DnsAnswer, expires_at: Instant }

static TLS_CONNECTOR: OnceLock<Result<TlsConnector, String>> = OnceLock::new();
static POOL: OnceLock<Mutex<Vec<PooledConn>>> = OnceLock::new();
static CACHE: OnceLock<RwLock<HashMap<(String, u16), CacheEntry>>> = OnceLock::new();

fn pool() -> &'static Mutex<Vec<PooledConn>> { POOL.get_or_init(|| Mutex::new(Vec::new())) }
fn cache() -> &'static RwLock<HashMap<(String, u16), CacheEntry>> { CACHE.get_or_init(|| RwLock::new(HashMap::new())) }

pub fn clear_all() {
    if let Ok(mut p) = pool().lock() { p.clear(); }
    if let Ok(mut c) = cache().write() { c.clear(); }
}
pub fn cache_len() -> usize { cache().read().map(|c| c.len()).unwrap_or(0) }
pub fn cache_get(host: &str, qtype: u16) -> Option<DnsAnswer> {
    let now = Instant::now();
    let guard = cache().read().ok()?;
    let entry = guard.get(&(host.to_owned(), qtype))?;
    if entry.expires_at > now { Some(entry.answer.clone()) } else { None }
}
pub fn cache_put(host: &str, qtype: u16, answer: &DnsAnswer, cfg: &DohConfig) {
    let ttl = match answer {
        DnsAnswer::Ips { ttl, .. } => (*ttl).clamp(cfg.min_ttl, cfg.max_ttl),
        DnsAnswer::NxDomain { ttl } | DnsAnswer::NoData { ttl } => (*ttl).clamp(5, 30),
    };
    let expires_at = Instant::now() + Duration::from_secs(ttl as u64);
    if let Ok(mut c) = cache().write() {
        if c.len() >= MAX_CACHE {
            let now = Instant::now();
            c.retain(|_, v| v.expires_at > now);
            if c.len() >= MAX_CACHE { c.clear(); }
        }
        c.insert((host.to_owned(), qtype), CacheEntry { answer: answer.clone(), expires_at });
    }
}

fn pop_conn(key: &EndpointKey) -> Option<TlsStream<TcpStream>> {
    let mut g = pool().lock().ok()?;
    let now = Instant::now();
    g.retain(|c| now.duration_since(c.last_used) < MAX_IDLE);
    let pos = g.iter().position(|c| &c.key == key)?;
    Some(g.swap_remove(pos).stream)
}
fn push_conn(key: EndpointKey, stream: TlsStream<TcpStream>) {
    if let Ok(mut g) = pool().lock() {
        if g.len() < MAX_POOL { g.push(PooledConn { key, stream, last_used: Instant::now() }); }
    }
}

fn connect_tls(ip: IpAddr, port: u16, host: &str, timeout: Duration) -> Result<TlsStream<TcpStream>, String> {
    let addr = SocketAddr::new(ip, port);
    let tcp = TcpStream::connect_timeout(&addr, timeout).map_err(|e| format!("TCP {addr}: {e}"))?;
    let _ = tcp.set_nodelay(true);
    let _ = tcp.set_read_timeout(Some(timeout));
    let _ = tcp.set_write_timeout(Some(timeout));
    let conn = TLS_CONNECTOR.get_or_init(|| TlsConnector::new().map_err(|e| format!("TLS init: {e}"))).as_ref().map_err(|e| e.clone())?;
    conn.connect(host, tcp).map_err(|e| format!("TLS {host}@{ip}: {e}"))
}

struct BufReader<'a, R: Read> { inner: &'a mut R, buf: Vec<u8>, pos: usize }
impl<'a, R: Read> BufReader<'a, R> {
    fn fill(&mut self) -> io::Result<usize> {
        let mut tmp = [0u8; 2048];
        let n = self.inner.read(&mut tmp)?;
        self.buf.clear(); self.pos = 0; self.buf.extend_from_slice(&tmp[..n]); Ok(n)
    }
    fn read_exact_vec(&mut self, len: usize) -> Result<Vec<u8>, String> {
        if len > MAX_BODY { return Err("corpo HTTP excedeu limite".into()); }
        let mut out = Vec::with_capacity(len);
        while out.len() < len {
            if self.pos >= self.buf.len() && self.fill().map_err(|e| e.to_string())? == 0 { return Err("EOF inesperado no corpo HTTP".into()); }
            let take = (len - out.len()).min(self.buf.len() - self.pos);
            out.extend_from_slice(&self.buf[self.pos..self.pos + take]); self.pos += take;
        }
        Ok(out)
    }
    fn read_line(&mut self, max_len: usize) -> Result<String, String> {
        let mut out = Vec::new();
        loop {
            if self.pos >= self.buf.len() && self.fill().map_err(|e| e.to_string())? == 0 { return Err("EOF inesperado na linha HTTP".into()); }
            let b = self.buf[self.pos]; self.pos += 1;
            if b == b'\n' { if out.last() == Some(&b'\r') { out.pop(); } return String::from_utf8(out).map_err(|_| "linha HTTP invalida".into()); }
            out.push(b); if out.len() > max_len { return Err("linha HTTP excedeu limite".into()); }
        }
    }
    fn read_to_eof(&mut self) -> Result<Vec<u8>, String> {
        let mut out = Vec::new();
        loop {
            if self.pos >= self.buf.len() && self.fill().map_err(|e| e.to_string())? == 0 { break; }
            let avail = &self.buf[self.pos..];
            if out.len() + avail.len() > MAX_BODY { return Err("corpo HTTP excedeu limite".into()); }
            out.extend_from_slice(avail); self.pos = self.buf.len();
        }
        Ok(out)
    }
}

fn exchange(stream: &mut TlsStream<TcpStream>, cfg: &DohConfig, wire: &[u8]) -> Result<(Vec<u8>, bool), String> {
    let req = format!("POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/dns-message\r\nAccept: application/dns-message\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n", cfg.path, cfg.host, wire.len());
    stream.write_all(req.as_bytes()).map_err(|e| e.to_string())?;
    stream.write_all(wire).map_err(|e| e.to_string())?;
    stream.flush().map_err(|e| e.to_string())?;
    let mut raw = Vec::with_capacity(1024);
    let mut tmp = [0u8; 2048];
    let hdr_end = loop {
        let n = stream.read(&mut tmp).map_err(|e| e.to_string())?;
        if n == 0 { return Err("conexao fechada sem resposta HTTP".into()); }
        let start = raw.len().saturating_sub(3);
        raw.extend_from_slice(&tmp[..n]);
        if let Some(rel) = raw[start..].windows(4).position(|w| w == b"\r\n\r\n") { break start + rel; }
        if raw.len() > MAX_HEADERS { return Err("headers HTTP excederam limite".into()); }
    };
    let head = String::from_utf8_lossy(&raw[..hdr_end]).into_owned();
    let initial = raw.split_off(hdr_end + 4);
    let mut lines = head.split("\r\n");
    let status = lines.next().unwrap_or("").split_whitespace().nth(1).and_then(|s| s.parse::<u16>().ok()).unwrap_or(0);
    if status != 200 { return Err(format!("HTTP {status}")); }
    let (mut content_length, mut chunked, mut keep_alive) = (None, false, true);
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let kl = k.trim().to_ascii_lowercase(); let vl = v.trim();
            if kl == "content-length" { content_length = vl.parse::<usize>().ok(); }
            else if kl == "transfer-encoding" && vl.to_ascii_lowercase().contains("chunked") { chunked = true; }
            else if kl == "connection" && vl.to_ascii_lowercase().contains("close") { keep_alive = false; }
        }
    }
    let mut br = BufReader { inner: stream, buf: initial, pos: 0 };
    let body = if let Some(len) = content_length { br.read_exact_vec(len)? }
    else if chunked {
        let mut out = Vec::new();
        loop {
            let line = br.read_line(256)?;
            let hex = line.split(';').next().unwrap_or("").trim();
            let sz = usize::from_str_radix(hex, 16).map_err(|_| format!("chunk invalido: {hex}"))?;
            if sz == 0 { while !br.read_line(1024)?.is_empty() {} break; }
            if out.len() + sz > MAX_BODY { return Err("resposta chunked excedeu limite".into()); }
            out.extend_from_slice(&br.read_exact_vec(sz)?); let _ = br.read_line(16)?;
        }
        out
    } else { keep_alive = false; br.read_to_eof()? };
    Ok((body, keep_alive))
}

pub fn query(cfg: &DohConfig, host: &str, qtype: u16) -> Result<DnsAnswer, String> {
    let wire = dns::build_query(host, qtype).ok_or("hostname invalido para DNS")?;
    let timeout = Duration::from_millis(cfg.timeout_ms.clamp(300, 5000));
    let key = cfg.endpoint_key();
    if let Some(mut stream) = pop_conn(&key) {
        let _ = stream.get_ref().set_read_timeout(Some(timeout));
        let _ = stream.get_ref().set_write_timeout(Some(timeout));
        if let Ok((body, keep_alive)) = exchange(&mut stream, cfg, &wire) {
            if keep_alive { push_conn(key, stream); }
            return dns::parse_response(&body, qtype);
        }
    }
    let mut stream = match connect_tls(cfg.ip, cfg.port, &cfg.host, timeout) {
        Ok(s) => s,
        Err(first_err) => if let Some(b) = cfg.backup_ip { connect_tls(b, cfg.port, &cfg.host, timeout).map_err(|_| first_err)? } else { return Err(first_err); },
    };
    let (body, keep_alive) = exchange(&mut stream, cfg, &wire)?;
    if keep_alive { push_conn(key, stream); }
    dns::parse_response(&body, qtype)
}