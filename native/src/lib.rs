mod dns;
mod doh;

use std::cell::Cell;
use std::collections::VecDeque;
use std::ffi::{c_char, c_void, CStr, CString};
use std::net::IpAddr;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::ptr::null_mut;
use std::slice;
use std::sync::atomic::{AtomicBool, AtomicPtr, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock, RwLock};
use std::time::Instant;

use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleA, GetProcAddress};

use dns::{DnsAnswer, QTYPE_A, QTYPE_AAAA};
use doh::DohConfig;

const ABI_VERSION: u32 = 1;
const MAX_RECENT: usize = 30;
const AF_UNSPEC: i32 = 0;
const AF_INET: i32 = 2;
const AF_INET6: i32 = 23;
const AI_PASSIVE: i32 = 0x0001;
const AI_NUMERICHOST: i32 = 0x0004;
const WSAHOST_NOT_FOUND: i32 = 11001;
const WSANO_RECOVERY: i32 = 11003;

#[repr(C)]
#[derive(Clone, Copy)]
struct AddrInfoA {
    ai_flags: i32,
    ai_family: i32,
    ai_socktype: i32,
    ai_protocol: i32,
    ai_addrlen: usize,
    ai_canonname: *mut c_char,
    ai_addr: *mut c_void,
    ai_next: *mut c_void,
}

#[repr(C)]
pub struct Api {
    pub version: u32,
    pub context: usize,
    pub log: unsafe extern "C" fn(context: usize, level: u32, text: *const u8, len: usize),
    pub hook: unsafe extern "C" fn(
        context: usize,
        target: *mut c_void,
        detour: *mut c_void,
        original: *mut *mut c_void,
    ) -> i32,
    pub unhook: unsafe extern "C" fn(context: usize, target: *mut c_void) -> i32,
    pub query: unsafe extern "C" fn(
        context: usize,
        what: *const u8,
        len: usize,
        reply: Reply,
        slot: *mut c_void,
    ) -> i32,
    pub observe_draw: unsafe extern "C" fn(context: usize, callback: Option<DrawCallback>) -> i32,
    pub redraw: unsafe extern "C" fn(context: usize),
    pub index: unsafe extern "C" fn(context: usize) -> *const c_void,
    pub cached: unsafe extern "C" fn(
        context: usize,
        name: *const u8,
        len: usize,
        reply: Reply,
        slot: *mut c_void,
    ) -> i32,
    pub cache: unsafe extern "C" fn(
        context: usize,
        name: *const u8,
        len: usize,
        value: *const u8,
        value_len: usize,
    ) -> i32,
    pub keep_frames: unsafe extern "C" fn(context: usize, on: i32) -> i32,
    pub present_again: unsafe extern "C" fn(context: usize, pace_with_display: i32),
    pub backdrop: unsafe extern "C" fn(
        context: usize,
        drawing: i32,
        reason: *const u8,
        len: usize,
    ) -> i32,
}

pub type Reply = unsafe extern "C" fn(slot: *mut c_void, bytes: *const u8, len: usize);
pub type DrawCallback = unsafe extern "C" fn(renderer: usize, entering: i32);

type LogFn = unsafe extern "C" fn(context: usize, level: u32, text: *const u8, len: usize);
type GetAddrInfoFn =
    unsafe extern "system" fn(*const c_char, *const c_char, *const c_void, *mut *mut c_void) -> i32;

struct RecentEntry {
    host: String,
    ip: String,
    source: &'static str,
    rtt_ms: u64,
}

static LOG_FN: Mutex<Option<(usize, LogFn)>> = Mutex::new(None);
static ORIG_GETADDRINFO: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
static TARGET_GETADDRINFO: AtomicUsize = AtomicUsize::new(0);
static ENABLED: AtomicBool = AtomicBool::new(true);

static TOTAL_CALLS: AtomicU64 = AtomicU64::new(0);
static BYPASSED: AtomicU64 = AtomicU64::new(0);
static CACHE_HITS: AtomicU64 = AtomicU64::new(0);
static DOH_OK: AtomicU64 = AtomicU64::new(0);
static DOH_NXDOMAIN: AtomicU64 = AtomicU64::new(0);
static DOH_FALLBACKS: AtomicU64 = AtomicU64::new(0);
static DOH_RTT_SUM_MS: AtomicU64 = AtomicU64::new(0);
static LAST_RTT_MS: AtomicU64 = AtomicU64::new(0);

static CONFIG: OnceLock<RwLock<DohConfig>> = OnceLock::new();
static RECENT: Mutex<VecDeque<RecentEntry>> = Mutex::new(VecDeque::new());
static LAST_ERROR: Mutex<String> = Mutex::new(String::new());

thread_local! {
    static IN_HOOK: Cell<bool> = const { Cell::new(false) };
}

struct ReentryGuard;
impl ReentryGuard {
    fn enter() -> Option<Self> {
        if IN_HOOK.try_with(|f| f.replace(true)).unwrap_or(true) { None } else { Some(Self) }
    }
}
impl Drop for ReentryGuard {
    fn drop(&mut self) { let _ = IN_HOOK.try_with(|f| f.set(false)); }
}

fn config_lock() -> &'static RwLock<DohConfig> {
    CONFIG.get_or_init(|| RwLock::new(DohConfig::preset("cloudflare")))
}

fn log_msg(level: u32, msg: &str) {
    if let Some((ctx, f)) = LOG_FN.lock().ok().and_then(|g| *g) {
        unsafe { f(ctx, level, msg.as_ptr(), msg.len()) };
    }
}

fn send_reply(reply: Reply, slot: *mut c_void, text: &str) {
    unsafe { reply(slot, text.as_ptr(), text.len()) };
}

fn read_arg<'a>(arg: *const u8, len: usize) -> &'a str {
    if arg.is_null() || len == 0 { return ""; }
    std::str::from_utf8(unsafe { slice::from_raw_parts(arg, len) }).unwrap_or("")
}

fn escape_json(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out
}

fn record_recent(host: &str, ip: &str, source: &'static str, rtt_ms: u64) {
    if let Ok(mut list) = RECENT.try_lock() {
        if list.len() >= MAX_RECENT { list.pop_front(); }
        list.push_back(RecentEntry { host: host.to_owned(), ip: ip.to_owned(), source, rtt_ms });
    }
}

fn set_last_error(msg: String) {
    if let Ok(mut err) = LAST_ERROR.try_lock() { *err = msg; }
}

fn should_bypass(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 || !host.contains('.') { return true; }
    if host.contains(':') || host.starts_with('[') || host.parse::<IpAddr>().is_ok() { return true; }
    host == "localhost"
        || host.ends_with(".localhost")
        || host.ends_with(".local")
        || host.ends_with(".lan")
        || host.ends_with(".home.arpa")
        || host.ends_with(".internal")
}

unsafe fn call_orig_numeric(
    orig_fn: GetAddrInfoFn,
    ip: IpAddr,
    service: *const c_char,
    hints: *const c_void,
    res: *mut *mut c_void,
) -> i32 {
    let Ok(c_ip) = CString::new(ip.to_string()) else { return -1; };
    let mut local = if hints.is_null() {
        AddrInfoA {
            ai_flags: 0, ai_family: 0, ai_socktype: 0, ai_protocol: 0,
            ai_addrlen: 0, ai_canonname: null_mut(), ai_addr: null_mut(), ai_next: null_mut(),
        }
    } else {
        *(hints as *const AddrInfoA)
    };
    local.ai_flags |= AI_NUMERICHOST;
    local.ai_family = if ip.is_ipv4() { AF_INET } else { AF_INET6 };
    local.ai_addrlen = 0;
    local.ai_canonname = null_mut();
    local.ai_addr = null_mut();
    local.ai_next = null_mut();
    orig_fn(c_ip.as_ptr(), service, &local as *const AddrInfoA as *const c_void, res)
}

fn lookup_one(cfg: &DohConfig, host: &str, qtype: u16) -> Result<(DnsAnswer, &'static str, u64), String> {
    if let Some(hit) = doh::cache_get(host, qtype) {
        CACHE_HITS.fetch_add(1, Ordering::Relaxed);
        return Ok((hit, "cache", 0));
    }
    let started = Instant::now();
    let ans = doh::query(cfg, host, qtype)?;
    let rtt = started.elapsed().as_millis() as u64;
    doh::cache_put(host, qtype, &ans, cfg);
    LAST_RTT_MS.store(rtt, Ordering::Relaxed);
    DOH_RTT_SUM_MS.fetch_add(rtt, Ordering::Relaxed);
    Ok((ans, "doh", rtt))
}
unsafe fn handle_getaddrinfo(orig_fn: GetAddrInfoFn, node: *const c_char, service: *const c_char, hints: *const c_void, res: *mut *mut c_void) -> i32 {
    if !ENABLED.load(Ordering::Relaxed) || node.is_null() { BYPASSED.fetch_add(1, Ordering::Relaxed); return orig_fn(node, service, hints, res); }
    let (ai_flags, ai_family) = if hints.is_null() { (0, AF_UNSPEC) } else { let h = &*(hints as *const AddrInfoA); (h.ai_flags, h.ai_family) };
    if (ai_flags & (AI_PASSIVE | AI_NUMERICHOST)) != 0 { BYPASSED.fetch_add(1, Ordering::Relaxed); return orig_fn(node, service, hints, res); }
    let host_raw = CStr::from_ptr(node).to_string_lossy();
    let host = host_raw.trim().trim_end_matches('.').to_ascii_lowercase();
    if should_bypass(&host) { BYPASSED.fetch_add(1, Ordering::Relaxed); return orig_fn(node, service, hints, res); }
    let cfg = match config_lock().read() { Ok(g) => g.clone(), Err(_) => return orig_fn(node, service, hints, res) };
    let qtype = match ai_family { AF_INET => QTYPE_A, AF_INET6 if !cfg.ipv4_only => QTYPE_AAAA, AF_UNSPEC => QTYPE_A, _ => { BYPASSED.fetch_add(1, Ordering::Relaxed); return orig_fn(node, service, hints, res); } };
    let mut outcome = lookup_one(&cfg, &host, qtype);
    if ai_family == AF_UNSPEC && !cfg.ipv4_only && matches!(&outcome, Ok((DnsAnswer::NoData { .. }, _, _))) { outcome = lookup_one(&cfg, &host, QTYPE_AAAA); }
    match outcome {
        Ok((DnsAnswer::Ips { ips, .. }, src, rtt)) => {
            let ip = ips[0];
            if call_orig_numeric(orig_fn, ip, service, hints, res) == 0 {
                if src == "doh" { DOH_OK.fetch_add(1, Ordering::Relaxed); }
                record_recent(&host, &ip.to_string(), src, rtt);
                return 0;
            }
            DOH_FALLBACKS.fetch_add(1, Ordering::Relaxed);
            orig_fn(node, service, hints, res)
        }
        Ok((DnsAnswer::NxDomain { .. }, src, rtt)) => { DOH_NXDOMAIN.fetch_add(1, Ordering::Relaxed); record_recent(&host, "NXDOMAIN", src, rtt); WSAHOST_NOT_FOUND }
        Ok((DnsAnswer::NoData { .. }, src, rtt)) => { record_recent(&host, "NODATA", src, rtt); WSAHOST_NOT_FOUND }
        Err(err) => { DOH_FALLBACKS.fetch_add(1, Ordering::Relaxed); set_last_error(err); record_recent(&host, "OS_DNS", "fallback", 0); orig_fn(node, service, hints, res) }
    }
}

unsafe extern "system" fn detour_getaddrinfo(node: *const c_char, service: *const c_char, hints: *const c_void, res: *mut *mut c_void) -> i32 {
    let orig_ptr = ORIG_GETADDRINFO.load(Ordering::Acquire);
    if orig_ptr.is_null() { return WSANO_RECOVERY; }
    let orig_fn: GetAddrInfoFn = std::mem::transmute(orig_ptr);
    let Some(_guard) = ReentryGuard::enter() else { return orig_fn(node, service, hints, res); };
    TOTAL_CALLS.fetch_add(1, Ordering::Relaxed);
    match catch_unwind(AssertUnwindSafe(|| handle_getaddrinfo(orig_fn, node, service, hints, res))) { Ok(rc) => rc, Err(_) => orig_fn(node, service, hints, res) }
}

#[no_mangle]
pub unsafe extern "C" fn sunbird_native_init(api: *const Api) -> i32 {
    if api.is_null() { return -1; }
    let api = &*api;
    if api.version < ABI_VERSION { return -2; }
    if let Ok(mut guard) = LOG_FN.lock() { *guard = Some((api.context, api.log)); }
    let ws2 = GetModuleHandleA(b"ws2_32.dll\0".as_ptr());
    if ws2.is_null() { log_msg(0, "ws2_32.dll nao carregada"); return -3; }
    let Some(proc_fn) = GetProcAddress(ws2, b"getaddrinfo\0".as_ptr()) else { log_msg(0, "export getaddrinfo nao encontrado"); return -4; };
    let target = proc_fn as *mut c_void;
    let rc = (api.hook)(api.context, target, detour_getaddrinfo as *mut c_void, ORIG_GETADDRINFO.as_ptr());
    if rc != 0 { log_msg(0, &format!("falha ao hookar getaddrinfo (rc={rc})")); return rc; }
    TARGET_GETADDRINFO.store(target as usize, Ordering::Release);
    log_msg(2, "hook DoH (RFC 8484) instalado em ws2_32!getaddrinfo");
    0
}

#[no_mangle]
pub unsafe extern "C" fn sunbird_native_unload() {
    doh::clear_all();
    if let Ok(mut guard) = LOG_FN.lock() { *guard = None; }
    TARGET_GETADDRINFO.store(0, Ordering::Release);
}

#[no_mangle]
pub unsafe extern "C" fn dns_configure(arg: *const u8, len: usize, reply: Reply, slot: *mut c_void) {
    let mut kv = std::collections::HashMap::new();
    for line in read_arg(arg, len).lines() { if let Some((k, v)) = line.split_once('=') { kv.insert(k.trim(), v.trim()); } }
    let provider = kv.get("provider").copied().unwrap_or("cloudflare");
    let mut cfg = DohConfig::preset(provider);
    if provider == "custom" {
        cfg.provider = "custom".into(); cfg.backup_ip = None;
        if let Some(ip) = kv.get("ip").and_then(|s| s.parse::<IpAddr>().ok()) { cfg.ip = ip; }
        if let Some(p) = kv.get("port").and_then(|s| s.parse::<u16>().ok()).filter(|&p| p > 0) { cfg.port = p; }
        if let Some(h) = kv.get("host").copied().filter(|s| !s.is_empty() && !s.contains(['\r', '\n', ' '])) { cfg.host = h.into(); }
        if let Some(p) = kv.get("path").copied().filter(|s| !s.is_empty() && !s.contains(['\r', '\n', ' '])) { cfg.path = if p.starts_with('/') { p.into() } else { format!("/{p}") }; }
    }
    if let Some(en) = kv.get("enabled") { ENABLED.store(!matches!(*en, "0" | "false" | "off"), Ordering::Relaxed); }
    if let Some(v4) = kv.get("ipv4_only") { cfg.ipv4_only = !matches!(*v4, "0" | "false" | "off"); }
    if let Some(m) = kv.get("min_ttl").and_then(|s| s.parse::<u32>().ok()) { cfg.min_ttl = m.clamp(5, 300); }
    if let Some(m) = kv.get("max_ttl").and_then(|s| s.parse::<u32>().ok()) { cfg.max_ttl = m.clamp(cfg.min_ttl.max(60), 86400); }
    if let Some(t) = kv.get("timeout_ms").and_then(|s| s.parse::<u64>().ok()) { cfg.timeout_ms = t.clamp(300, 5000); }
    let changed = config_lock().write().map(|mut g| { let d = g.endpoint_key() != cfg.endpoint_key() || g.ipv4_only != cfg.ipv4_only; *g = cfg.clone(); d }).unwrap_or(false);
    if changed { doh::clear_all(); }
    send_reply(reply, slot, &format!("{{\"ok\":true,\"enabled\":{},\"provider\":\"{}\",\"endpoint\":\"{}:{}{} ({})\",\"ipv4_only\":{}}}", ENABLED.load(Ordering::Relaxed), escape_json(&cfg.provider), cfg.ip, cfg.port, escape_json(&cfg.path), escape_json(&cfg.host), cfg.ipv4_only));
}

#[no_mangle]
pub unsafe extern "C" fn dns_stats(_arg: *const u8, _len: usize, reply: Reply, slot: *mut c_void) {
    let cfg = config_lock().read().ok().map(|g| g.clone());
    let (provider, endpoint, ipv4_only) = match cfg { Some(c) => (escape_json(&c.provider), escape_json(&format!("{}:{}{} ({})", c.ip, c.port, c.path, c.host)), c.ipv4_only), None => ("unknown".into(), String::new(), true) };
    let doh_ok = DOH_OK.load(Ordering::Relaxed);
    let avg_rtt = if doh_ok > 0 { DOH_RTT_SUM_MS.load(Ordering::Relaxed) / doh_ok } else { 0 };
    let last_err = LAST_ERROR.lock().map(|e| escape_json(&e)).unwrap_or_default();
    let recent_json = RECENT.lock().map(|list| {
        let items: Vec<String> = list.iter().map(|it| format!("{{\"host\":\"{}\",\"ip\":\"{}\",\"source\":\"{}\",\"rtt_ms\":{}}}", escape_json(&it.host), escape_json(&it.ip), it.source, it.rtt_ms)).collect();
        format!("[{}]", items.join(","))
    }).unwrap_or_else(|_| "[]".into());
    send_reply(reply, slot, &format!("{{\"hooked\":{},\"enabled\":{},\"provider\":\"{}\",\"endpoint\":\"{}\",\"ipv4_only\":{},\"total_calls\":{},\"bypassed\":{},\"cache_hits\":{},\"doh_ok\":{},\"doh_nxdomain\":{},\"doh_fallbacks\":{},\"cache_entries\":{},\"last_rtt_ms\":{},\"avg_rtt_ms\":{},\"last_error\":\"{}\",\"recent\":{}}}", TARGET_GETADDRINFO.load(Ordering::Acquire) != 0, ENABLED.load(Ordering::Relaxed), provider, endpoint, ipv4_only, TOTAL_CALLS.load(Ordering::Relaxed), BYPASSED.load(Ordering::Relaxed), CACHE_HITS.load(Ordering::Relaxed), doh_ok, DOH_NXDOMAIN.load(Ordering::Relaxed), DOH_FALLBACKS.load(Ordering::Relaxed), doh::cache_len(), LAST_RTT_MS.load(Ordering::Relaxed), avg_rtt, last_err, recent_json));
}

#[no_mangle]
pub unsafe extern "C" fn dns_clear_cache(_arg: *const u8, _len: usize, reply: Reply, slot: *mut c_void) {
    doh::clear_all();
    TOTAL_CALLS.store(0, Ordering::Relaxed); BYPASSED.store(0, Ordering::Relaxed); CACHE_HITS.store(0, Ordering::Relaxed);
    DOH_OK.store(0, Ordering::Relaxed); DOH_NXDOMAIN.store(0, Ordering::Relaxed); DOH_FALLBACKS.store(0, Ordering::Relaxed);
    DOH_RTT_SUM_MS.store(0, Ordering::Relaxed); LAST_RTT_MS.store(0, Ordering::Relaxed); set_last_error(String::new());
    if let Ok(mut list) = RECENT.lock() { list.clear(); }
    send_reply(reply, slot, "{\"ok\":true}");
}

#[no_mangle]
pub unsafe extern "C" fn dns_probe(arg: *const u8, len: usize, reply: Reply, slot: *mut c_void) {
    let raw = read_arg(arg, len).trim();
    let host = if raw.is_empty() { "discord.com" } else { raw }.trim_end_matches('.').to_ascii_lowercase();
    let Ok(cfg) = config_lock().read().map(|g| g.clone()) else { send_reply(reply, slot, "{\"ok\":false,\"error\":\"config indisponivel\"}"); return; };
    let started = Instant::now();
    let res = doh::query(&cfg, &host, QTYPE_A);
    let rtt = started.elapsed().as_millis() as u64;
    let out = match res {
        Ok(DnsAnswer::Ips { ips, ttl }) => {
            let ips_json: Vec<String> = ips.iter().map(|ip| format!("\"{ip}\"")).collect();
            format!("{{\"ok\":true,\"provider\":\"{}\",\"host\":\"{}\",\"ips\":[{}],\"ttl\":{},\"rtt_ms\":{}}}", escape_json(&cfg.provider), escape_json(&host), ips_json.join(","), ttl, rtt)
        }
        Ok(DnsAnswer::NxDomain { ttl }) => format!("{{\"ok\":false,\"provider\":\"{}\",\"host\":\"{}\",\"error\":\"NXDOMAIN\",\"ttl\":{},\"rtt_ms\":{}}}", escape_json(&cfg.provider), escape_json(&host), ttl, rtt),
        Ok(DnsAnswer::NoData { ttl }) => format!("{{\"ok\":false,\"provider\":\"{}\",\"host\":\"{}\",\"error\":\"NODATA\",\"ttl\":{},\"rtt_ms\":{}}}", escape_json(&cfg.provider), escape_json(&host), ttl, rtt),
        Err(err) => format!("{{\"ok\":false,\"provider\":\"{}\",\"host\":\"{}\",\"error\":\"{}\",\"rtt_ms\":{}}}", escape_json(&cfg.provider), escape_json(&host), escape_json(&err), rtt),
    };
    send_reply(reply, slot, &out);
}
