//! mi-tt-dns: DoH/DoT-прокси для dnsmasq роутера.
//!
//! dnsmasq отправляет сюда вопросы для доменов, которые не идут через туннель (`server=127.0.0.1#порт`), прокси
//! передаёт их выбранному серверу по DNS-over-HTTPS (HTTP/1.1, keep-alive) или DNS-over-TLS в постоянных соединениях.
//! IP задаются без DNS. При сбое используется либо второй DoH без открытого DNS, либо DNS провайдера
//! из resolv-файла (прежний режим, в том числе для запуска до синхронизации часов).
//! TLS — rustls с криптографией RustCrypto (чистый Rust, без C), корневые сертификаты — webpki-roots.
//!
//!   mi-tt-dns --listen 127.0.0.1:5453 --doh https://cloudflare-dns.com/dns-query --ip 1.1.1.1 --ip 1.0.0.1 \
//!             [--fallback /tmp/resolv.conf.auto] [--status /tmp/mi-lumruri/run/dns-proxy.json]
//!   mi-tt-dns --listen … --dot dns.quad9.net --ip 9.9.9.9 …
//!   mi-tt-dns --probe 127.0.0.1:5453 example.com   — один вопрос A, код возврата 0 при ответе
//!   mi-tt-dns --version

use std::collections::{HashMap, VecDeque};
use std::sync::OnceLock;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
const IO_TIMEOUT: Duration = Duration::from_secs(5);
const FALLBACK_TIMEOUT: Duration = Duration::from_secs(2);
const WORKERS: usize = 8;
const MAX_MSG: usize = 4096;

#[derive(Clone, Copy, PartialEq)]
enum Proto {
    Doh,
    Dot,
}

struct Upstream {
    proto: Proto,
    /// Метка сокетов (SO_MARK): 0 — без метки; иначе соединения идут по правилу `ip rule fwmark` (в туннель).
    mark: u32,
    /// Устройство сокетов (SO_BINDTODEVICE): соединения только через этот интерфейс (TUN туннеля), как `curl --interface`.
    device: Option<String>,
    /// Имя сервера: SNI и проверка сертификата, у DoH — ещё и заголовок Host.
    host: String,
    /// Путь DoH (`/dns-query`); у DoT не используется.
    path: String,
    addrs: Vec<SocketAddr>,
    tls: Arc<ClientConfig>,
}

type Tls = StreamOwned<ClientConnection, TcpStream>;

/// Простаивающие соединения с сервером: берётся любое, после ответа возвращается.
struct Pool {
    up: Upstream,
    idle: Mutex<Vec<BufReader<Tls>>>,
    /// Следующий адрес для нового соединения (по кругу при сбоях).
    next: AtomicU64,
    fast_failover: bool,
}

#[derive(Default)]
struct Stats {
    queries: AtomicU64,
    history: Mutex<History>,
}

#[derive(Default)]
struct History {
    upstream_ok: u64,
    last_ok: Option<u64>,
    last_error: Option<String>,
    last_error_at: Option<u64>,
    last_backup_error: Option<String>,
    last_route: Option<&'static str>,
    totals: Failures,
    // Не больше одной записи на секунду с ошибками. Часы роутера при старте могут перескочить после NTP.
    recent: VecDeque<(u64, Failures)>,
}

#[derive(Default)]
struct Failures {
    backup: u64,
    provider: u64,
    failed: u64,
}

fn tick() -> u64 {
    static START: OnceLock<Instant> = OnceLock::new();
    START.get_or_init(Instant::now).elapsed().as_secs()
}

impl History {
    fn expire(&mut self, time: u64) {
        while self.recent.front().is_some_and(|(t, _)| time.saturating_sub(*t) >= 3600) {
            self.recent.pop_front();
        }
    }

    fn failure(&mut self, time: u64) -> &mut Failures {
        self.expire(time);
        if self.recent.back().map(|(t, _)| *t) != Some(time) {
            self.recent.push_back((time, Failures::default()));
        }
        &mut self.recent.back_mut().unwrap().1
    }

    fn hour(&mut self, time: u64) -> Failures {
        self.expire(time);
        let mut h = Failures::default();
        for (_, f) in &self.recent {
            h.backup += f.backup;
            h.provider += f.provider;
            h.failed += f.failed;
        }
        h
    }
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

impl Pool {
    fn new(up: Upstream, fast_failover: bool) -> Self {
        Pool { up, idle: Mutex::default(), next: AtomicU64::new(0), fast_failover }
    }

    fn connect(&self, started: Instant) -> Result<BufReader<Tls>, String> {
        let mut last = String::new();
        for a in connect_order(&self.up.addrs, self.next.fetch_add(1, Ordering::Relaxed) as usize) {
            if self.fast_failover && started.elapsed() >= Duration::from_secs(2) {
                return Err("timed out".into());
            }
            match self.connect_to(a) {
                Ok(s) => return Ok(s),
                Err(e) => last = format!("{a}: {e}"),
            }
        }
        Err(last)
    }

    fn connect_to(&self, a: SocketAddr) -> Result<BufReader<Tls>, String> {
        let tcp = if self.up.mark == 0 && self.up.device.is_none() {
            TcpStream::connect_timeout(&a, if self.fast_failover { Duration::from_millis(800) } else { CONNECT_TIMEOUT }).map_err(|e| e.to_string())?
        } else {
            connect_marked(a, self.up.mark, self.up.device.as_deref())?
        };
        let timeout = if self.fast_failover { Duration::from_secs(2) } else { IO_TIMEOUT };
        tcp.set_read_timeout(Some(timeout)).ok();
        tcp.set_write_timeout(Some(timeout)).ok();
        tcp.set_nodelay(true).ok();
        let name = ServerName::try_from(self.up.host.clone()).map_err(|e| e.to_string())?;
        let conn = ClientConnection::new(self.up.tls.clone(), name).map_err(|e| e.to_string())?;
        let mut s = StreamOwned::new(conn, tcp);
        // рукопожатие сразу: ошибка сертификата видна здесь, а не на первом вопросе
        while s.conn.is_handshaking() {
            s.conn.complete_io(&mut s.sock).map_err(|e| format!("TLS: {e}"))?;
        }
        Ok(BufReader::new(s))
    }

    /// Вопрос серверу: сначала по готовому соединению, при сбое — по новому (соединение могло закрыться сервером).
    fn query(&self, q: &[u8]) -> Result<Vec<u8>, String> {
        let started = Instant::now();
        let pooled = self.idle.lock().ok().and_then(|mut v| v.pop());
        if let Some(mut s) = pooled {
            if let Ok(r) = self.exchange(&mut s, q) {
                self.put(s);
                return Ok(r);
            }
        }
        let mut s = self.connect(started)?;
        let r = self.exchange(&mut s, q)?;
        self.put(s);
        Ok(r)
    }

    fn put(&self, s: BufReader<Tls>) {
        if let Ok(mut v) = self.idle.lock() {
            if v.len() < WORKERS {
                v.push(s);
            }
        }
    }

    fn exchange(&self, s: &mut BufReader<Tls>, q: &[u8]) -> Result<Vec<u8>, String> {
        match self.up.proto {
            Proto::Dot => {
                let mut out = Vec::with_capacity(q.len() + 2);
                out.extend_from_slice(&(q.len() as u16).to_be_bytes());
                out.extend_from_slice(q);
                s.get_mut().write_all(&out).map_err(|e| e.to_string())?;
                s.get_mut().flush().map_err(|e| e.to_string())?;
                let mut len = [0u8; 2];
                s.read_exact(&mut len).map_err(|e| e.to_string())?;
                let n = u16::from_be_bytes(len) as usize;
                let mut r = vec![0u8; n];
                s.read_exact(&mut r).map_err(|e| e.to_string())?;
                Ok(r)
            }
            Proto::Doh => {
                let head = format!(
                    "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/dns-message\r\nAccept: application/dns-message\r\nContent-Length: {}\r\n\r\n",
                    self.up.path, self.up.host, q.len()
                );
                let w = s.get_mut();
                w.write_all(head.as_bytes()).map_err(|e| e.to_string())?;
                w.write_all(q).map_err(|e| e.to_string())?;
                w.flush().map_err(|e| e.to_string())?;
                read_http(s)
            }
        }
    }
}

/// Порядок попыток: адреса IPv4 по кругу (нагрузка поровну), затем IPv6 по порядку — запасной путь. Без IPv4 — только IPv6.
fn connect_order(addrs: &[SocketAddr], turn: usize) -> Vec<SocketAddr> {
    let v4: Vec<SocketAddr> = addrs.iter().copied().filter(SocketAddr::is_ipv4).collect();
    let mut out: Vec<SocketAddr> = (0..v4.len()).map(|i| v4[(turn + i) % v4.len()]).collect();
    out.extend(addrs.iter().copied().filter(SocketAddr::is_ipv6));
    out
}

/// Соединение с меткой (SO_MARK) и/или привязкой к устройству (SO_BINDTODEVICE) — до connect. Привязка надёжнее метки:
/// правила прошивки в mangle OUTPUT могут переписать метку, и пакет уйдёт мимо туннеля; привязанный сокет — только через устройство.
#[cfg(target_os = "linux")]
fn connect_marked(a: SocketAddr, mark: u32, device: Option<&str>) -> Result<TcpStream, String> {
    let s = socket2::Socket::new(socket2::Domain::for_address(a), socket2::Type::STREAM, Some(socket2::Protocol::TCP)).map_err(|e| e.to_string())?;
    if mark != 0 {
        s.set_mark(mark).map_err(|e| format!("метка сокета: {e}"))?;
    }
    if let Some(d) = device {
        s.bind_device(Some(d.as_bytes())).map_err(|e| format!("интерфейс {d}: {e}"))?;
    }
    s.connect_timeout(&a.into(), CONNECT_TIMEOUT).map_err(|e| e.to_string())?;
    Ok(TcpStream::from(s))
}

#[cfg(not(target_os = "linux"))]
fn connect_marked(_a: SocketAddr, _mark: u32, _device: Option<&str>) -> Result<TcpStream, String> {
    Err("метка сокета и привязка к интерфейсу (--mark, --device) есть только в Linux".into())
}

/// Ответ HTTP/1.1: статус 200, тело по Content-Length или chunked. Соединение остаётся открытым.
fn read_http<R: BufRead>(s: &mut R) -> Result<Vec<u8>, String> {
    let mut line = String::new();
    s.read_line(&mut line).map_err(|e| e.to_string())?;
    if line.is_empty() {
        return Err("сервер закрыл соединение".into());
    }
    let status = line.split_whitespace().nth(1).unwrap_or("").to_string();
    let (mut len, mut chunked, mut close) = (None, false, false);
    loop {
        line.clear();
        s.read_line(&mut line).map_err(|e| e.to_string())?;
        let l = line.trim_end();
        if l.is_empty() {
            break;
        }
        if let Some((k, v)) = l.split_once(':') {
            let (k, v) = (k.trim().to_ascii_lowercase(), v.trim());
            match k.as_str() {
                "content-length" => len = v.parse::<usize>().ok(),
                "transfer-encoding" => chunked = v.eq_ignore_ascii_case("chunked"),
                "connection" => close = v.eq_ignore_ascii_case("close"),
                _ => {}
            }
        }
    }
    let body = if chunked {
        let mut b = Vec::new();
        loop {
            line.clear();
            s.read_line(&mut line).map_err(|e| e.to_string())?;
            let n = usize::from_str_radix(line.trim().split(';').next().unwrap_or(""), 16).map_err(|_| "ответ chunked не разобран")?;
            if n == 0 {
                line.clear();
                s.read_line(&mut line).ok();
                break;
            }
            if b.len() + n > MAX_MSG * 16 {
                return Err("ответ слишком большой".into());
            }
            let mut c = vec![0u8; n + 2];
            s.read_exact(&mut c).map_err(|e| e.to_string())?;
            b.extend_from_slice(&c[..n]);
        }
        b
    } else if let Some(n) = len {
        if n > MAX_MSG * 16 {
            return Err("ответ слишком большой".into());
        }
        let mut b = vec![0u8; n];
        s.read_exact(&mut b).map_err(|e| e.to_string())?;
        b
    } else {
        // без длины — тело до закрытия соединения (так отвечают ошибкой, например «505» у серверов только с HTTP/2)
        let mut b = Vec::new();
        s.take((MAX_MSG * 16) as u64).read_to_end(&mut b).map_err(|e| e.to_string())?;
        b
    };
    if status != "200" {
        return Err(format!("HTTP {status}"));
    }
    // «Connection: close»: ответ годен, а следующий вопрос по этому соединению не пройдёт и откроет новое
    let _ = close;
    Ok(body)
}

/// Запасной путь — обычный DNS провайдера (nameserver из resolv-файла, кроме локальных адресов).
fn fallback(resolv: &str, q: &[u8]) -> Result<Vec<u8>, String> {
    let text = std::fs::read_to_string(resolv).map_err(|e| format!("{resolv}: {e}"))?;
    let servers: Vec<IpAddr> = text
        .lines()
        .filter_map(|l| l.trim().strip_prefix("nameserver"))
        .filter_map(|v| v.trim().parse::<IpAddr>().ok())
        .filter(|ip| !ip.is_loopback() && !ip.is_unspecified())
        .collect();
    if servers.is_empty() {
        return Err("в resolv-файле нет DNS провайдера".into());
    }
    let mut last = String::new();
    for ip in servers {
        let sock = match UdpSocket::bind(if ip.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" }) {
            Ok(sock) => sock,
            Err(e) => { last = e.to_string(); continue; }
        };
        sock.set_read_timeout(Some(FALLBACK_TIMEOUT)).ok();
        let a = SocketAddr::new(ip, 53);
        if let Err(e) = sock.send_to(q, a) {
            last = e.to_string();
            continue;
        }
        let mut buf = [0u8; MAX_MSG];
        match sock.recv_from(&mut buf) {
            Ok((n, from)) if from == a && n >= 2 && buf[..2] == q[..2] => return Ok(buf[..n].to_vec()),
            Ok(_) => last = "чужой ответ".into(),
            Err(e) => last = e.to_string(),
        }
    }
    Err(last)
}

/// SERVFAIL на вопрос: тот же ID и вопрос, флаги QR+RD+RA, RCODE 2.
fn servfail(q: &[u8]) -> Vec<u8> {
    let mut r = q.to_vec();
    if r.len() >= 12 {
        r[2] = 0x80 | (q[2] & 0x01);
        r[3] = 0x82;
        r[6..12].fill(0);
    }
    r
}

// Только совпадающие запросы, которые сейчас выполняются. TTL и кэш остаются у dnsmasq.
#[derive(Default)]
struct Pending(Mutex<HashMap<Vec<u8>, Arc<OnceLock<Vec<u8>>>>>);

impl Pending {
    fn resolve(&self, q: &[u8], send: impl FnOnce() -> Vec<u8>) -> Vec<u8> {
        // Один стандартный вопрос без дополнительных записей (в т.ч. TSIG).
        if q.len() < 12 || q[2] & 0xf8 != 0 || q[4..12] != [0,1,0,0,0,0,0,0] {
            return send();
        }
        let key = &q[2..];
        let Ok(mut map) = self.0.lock() else { return send() };
        let slot = map.entry(key.to_vec()).or_default().clone();
        drop(map);
        let mut reply = slot.get_or_init(send).clone();
        if let Ok(mut map) = self.0.lock() {
            if map.get(key).is_some_and(|s| Arc::ptr_eq(s, &slot)) { map.remove(key); }
        }
        if reply.len() >= 2 { reply[..2].copy_from_slice(&q[..2]); }
        reply
    }
}

struct Proxy {
    pending: Pending,
    pool: Pool,
    backup: Option<Pool>,
    fallback: Option<String>,
    stats: Stats,
}

impl Proxy {
    fn answer(&self, q: &[u8]) -> Vec<u8> {
        self.stats.queries.fetch_add(1, Ordering::Relaxed);
        if q.len() < 12 {
            return Vec::new();
        }
        self.pending.resolve(q, || self.resolve(q, |p| p.query(q), |file| fallback(file, q)))
    }

    fn resolve(&self, q: &[u8], query: impl Fn(&Pool) -> Result<Vec<u8>, String>,
               provider: impl FnOnce(&str) -> Result<Vec<u8>, String>) -> Vec<u8> {
        let checked = |r: Vec<u8>| {
            if r.len() < 12 || r[..2] != q[..2] || r[2] & 0x80 == 0 {
                Err("сервер вернул чужой ответ".to_string())
            } else if r[3] & 15 == 2 {
                Err("SERVFAIL".to_string())
            } else {
                Ok(r) // NXDOMAIN и отказы фильтра — ответы, их не обходим.
            }
        };
        let error = match query(&self.pool).and_then(checked) {
            Ok(r) => {
                let mut h = self.stats.history.lock().unwrap();
                h.upstream_ok += 1;
                h.last_ok = Some(now());
                h.last_route = Some("primary");
                return r;
            }
            Err(e) => e,
        };
        let at = now();
        // В режиме второго DoH даже его отказ не должен приводить к открытому запросу.
        let result = if let Some(backup) = &self.backup {
            query(backup).and_then(checked)
        } else if let Some(file) = &self.fallback {
            if error == "SERVFAIL" { Err(error.clone()) } else { provider(file).and_then(checked) }
        } else {
            Err(error.clone())
        };
        let mut h = self.stats.history.lock().unwrap();
        h.last_error = Some(error);
        h.last_error_at = Some(at);
        h.last_backup_error = None;
        match result {
            Ok(r) if self.backup.is_some() => {
                h.totals.backup += 1;
                h.failure(tick()).backup += 1;
                h.last_route = Some("backup");
                r
            }
            Ok(r) => {
                h.totals.provider += 1;
                h.failure(tick()).provider += 1;
                h.last_route = Some("provider");
                r
            }
            Err(e) => {
                if self.backup.is_some() { h.last_backup_error = Some(e); }
                h.totals.failed += 1;
                h.failure(tick()).failed += 1;
                h.last_route = Some("failed");
                servfail(q)
            }
        }
    }

    fn status_json(&self, upstream: &str) -> String {
        let mut h = self.stats.history.lock().unwrap();
        let hour = h.hour(tick());
        let status = serde_json::json!({
            "at": now(), "upstream": upstream, "queries": self.stats.queries.load(Ordering::Relaxed),
            "upstream_ok": h.upstream_ok, "backup_ok": h.totals.backup, "fallback": h.totals.provider,
            "failed": h.totals.failed, "last_ok": h.last_ok, "last_route": h.last_route,
            "last_error": h.last_error, "last_error_at": h.last_error_at, "last_backup_error": h.last_backup_error,
            "hour_errors": hour.backup + hour.provider + hour.failed, "hour_backup": hour.backup,
            "hour_fallback": hour.provider, "hour_failed": hour.failed,
        });
        format!("{status}\n")
    }
}

fn tls_config(alpn: &[u8]) -> Result<Arc<ClientConfig>, String> {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let mut c = ClientConfig::builder_with_provider(Arc::new(rustls_rustcrypto::provider()))
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_root_certificates(roots)
        .with_no_client_auth();
    c.alpn_protocols = vec![alpn.to_vec()];
    Ok(Arc::new(c))
}

#[derive(Clone)]
struct Args {
    backup_doh: Option<String>,
    backup_ips: Vec<IpAddr>,
    listen: SocketAddr,
    proto: Proto,
    target: String,
    ips: Vec<IpAddr>,
    fallback: Option<String>,
    status: Option<String>,
    mark: u32,
    device: Option<String>,
}

fn usage(m: &str) -> ! {
    eprintln!("mi-tt-dns: {m}\n  mi-tt-dns --listen 127.0.0.1:5453 (--doh URL | --dot HOST[:port]) --ip IP [--ip IP…] [--fallback resolv | --backup-doh URL --backup-ip IP] [--status file] [--mark 0x4000] [--device mitt0]\n  mi-tt-dns --probe 127.0.0.1:5453 example.com\n  mi-tt-dns --version");
    std::process::exit(2)
}

fn parse_args(v: &[String]) -> Args {
    let mut a = Args { backup_doh: None, backup_ips: vec![], listen: "127.0.0.1:5453".parse().unwrap(), proto: Proto::Doh, target: String::new(), ips: Vec::new(), fallback: None, status: None, mark: 0, device: None };
    let mut it = v.iter();
    while let Some(k) = it.next() {
        let mut val = || it.next().cloned().unwrap_or_else(|| usage(&format!("{k}: нет значения")));
        match k.as_str() {
            "--listen" => a.listen = val().parse().unwrap_or_else(|_| usage("--listen: адрес:порт")),
            "--doh" => { a.proto = Proto::Doh; a.target = val(); }
            "--dot" => { a.proto = Proto::Dot; a.target = val(); }
            "--ip" => a.ips.push(val().parse().unwrap_or_else(|_| usage("--ip: IP-адрес"))),
            "--backup-doh" => a.backup_doh = Some(val()),
            "--backup-ip" => a.backup_ips.push(val().parse().unwrap_or_else(|_| usage("--backup-ip: IP-адрес"))),
            "--fallback" => a.fallback = Some(val()),
            "--status" => a.status = Some(val()),
            "--device" => a.device = Some(val()),
            "--mark" => {
                let v = val();
                a.mark = v.strip_prefix("0x").map_or_else(|| v.parse().ok(), |h| u32::from_str_radix(h, 16).ok()).unwrap_or_else(|| usage("--mark: число, например 0x4000"));
            }
            _ => usage(&format!("неизвестный параметр {k}")),
        }
    }
    if a.backup_doh.is_some() == a.backup_ips.is_empty() {
        usage("для резерва нужны --backup-doh и --backup-ip");
    }
    if a.backup_doh.is_some() { a.fallback = None; }
    if a.target.is_empty() || a.ips.is_empty() {
        usage("нужны --doh или --dot и хотя бы один --ip");
    }
    a
}

/// Сервер из параметров: DoH — https://host[:port]/path, DoT — host[:port] (порт 853).
fn upstream(a: &Args) -> Result<Upstream, String> {
    let (host, port, path) = match a.proto {
        Proto::Doh => {
            let rest = a.target.strip_prefix("https://").ok_or("--doh: ссылка https://…")?;
            let (hp, path) = rest.split_once('/').map(|(h, p)| (h, format!("/{p}"))).unwrap_or((rest, "/dns-query".into()));
            let (h, p) = hp.rsplit_once(':').and_then(|(h, p)| p.parse::<u16>().ok().map(|p| (h, p))).unwrap_or((hp, 443));
            (h.to_string(), p, path)
        }
        Proto::Dot => {
            let (h, p) = a.target.rsplit_once(':').and_then(|(h, p)| p.parse::<u16>().ok().map(|p| (h, p))).unwrap_or((a.target.as_str(), 853));
            (h.to_string(), p, String::new())
        }
    };
    if host.is_empty() || !host.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'.' || c == b'-') {
        return Err(format!("имя сервера «{host}» не подходит"));
    }
    let tls = tls_config(if a.proto == Proto::Doh { b"http/1.1" } else { b"dot" })?;
    Ok(Upstream { proto: a.proto, mark: a.mark, device: a.device.clone(), host, path, addrs: a.ips.iter().map(|ip| SocketAddr::new(*ip, port)).collect(), tls })
}

/// Вопрос A о домене: ID случайный от времени, флаг RD.
fn build_query(name: &str) -> Vec<u8> {
    let id = (now() as u16) ^ 0x5a5a;
    let mut q = vec![(id >> 8) as u8, id as u8, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
    for l in name.trim_end_matches('.').split('.') {
        q.push(l.len() as u8);
        q.extend_from_slice(l.as_bytes());
    }
    q.extend_from_slice(&[0, 0, 1, 0, 1]);
    q
}

fn probe(addr: &str, name: &str, aaaa: bool) -> i32 {
    let Ok(a) = addr.parse::<SocketAddr>() else { return 2 };
    let Ok(s) = UdpSocket::bind(if a.is_ipv6() { "[::1]:0" } else { "127.0.0.1:0" }) else { return 1 };
    s.set_read_timeout(Some(Duration::from_secs(8))).ok();
    let mut q = build_query(name);
    if aaaa {
        let n = q.len();
        q[n - 3] = 28;
    }
    if s.send_to(&q, a).is_err() {
        return 1;
    }
    let mut buf = [0u8; MAX_MSG];
    match s.recv(&mut buf) {
        Ok(n) if n >= 4 && buf[..2] == q[..2] && buf[3] & 0x0f == 0 => {
            println!("ok");
            0
        }
        Ok(n) if n >= 4 => {
            println!("rcode {}", buf[3] & 0x0f);
            1
        }
        _ => {
            println!("нет ответа");
            1
        }
    }
}

fn make_proxy(a: &Args) -> Result<Proxy, String> {
    let backup = if let Some(target) = &a.backup_doh {
        let args = Args { proto: Proto::Doh, target: target.clone(), ips: a.backup_ips.clone(), ..a.clone() };
        Some(Pool::new(upstream(&args)?, true))
    } else {
        None
    };
    Ok(Proxy {
        pending: Pending::default(), pool: Pool::new(upstream(a)?, backup.is_some()),
        backup, fallback: a.fallback.clone(), stats: Stats::default(),
    })
}

pub fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("--version") => {
            println!("mi-tt-dns {}", env!("CARGO_PKG_VERSION"));
            return;
        }
        Some("--probe" | "--probe6") => std::process::exit(probe(args.get(1).map(String::as_str).unwrap_or(""), args.get(2).map(String::as_str).unwrap_or("example.com"), args[0] == "--probe6")),
        _ => {}
    }
    let a = parse_args(&args);
    let proxy = Arc::new(make_proxy(&a).unwrap_or_else(|e| usage(&e)));
    let label = format!("{}{}", if a.proto == Proto::Doh { "doh " } else { "dot " }, a.target);

    let udp = UdpSocket::bind(a.listen).unwrap_or_else(|e| usage(&format!("{}: {e}", a.listen)));
    let tcp = TcpListener::bind(a.listen).unwrap_or_else(|e| usage(&format!("{} (TCP): {e}", a.listen)));
    eprintln!("mi-tt-dns: {label} на {}", a.listen);

    // состояние для панели и диагностики раз в 15 секунд
    if let Some(path) = a.status.clone() {
        let p = proxy.clone();
        let label = label.clone();
        std::thread::spawn(move || loop {
            let tmp = format!("{path}.t");
            if std::fs::write(&tmp, p.status_json(&label)).is_ok() {
                let _ = std::fs::rename(&tmp, &path);
            }
            std::thread::sleep(Duration::from_secs(15));
        });
    }

    // TCP (dnsmasq переходит на него при усечённых ответах): поток на соединение, вопросы с длиной впереди
    {
        let p = proxy.clone();
        std::thread::spawn(move || {
            for c in tcp.incoming().flatten() {
                let p = p.clone();
                std::thread::spawn(move || {
                    let mut c = c;
                    c.set_read_timeout(Some(Duration::from_secs(10))).ok();
                    loop {
                        let mut len = [0u8; 2];
                        if c.read_exact(&mut len).is_err() {
                            break;
                        }
                        let n = u16::from_be_bytes(len) as usize;
                        let mut q = vec![0u8; n];
                        if c.read_exact(&mut q).is_err() {
                            break;
                        }
                        let r = p.answer(&q);
                        let mut out = (r.len() as u16).to_be_bytes().to_vec();
                        out.extend_from_slice(&r);
                        if c.write_all(&out).is_err() {
                            break;
                        }
                    }
                });
            }
        });
    }

    // UDP: приём в одном потоке, ответы — в пуле рабочих потоков
    let (tx, rx) = mpsc::channel::<(Vec<u8>, SocketAddr)>();
    let rx = Arc::new(Mutex::new(rx));
    for _ in 0..WORKERS {
        let (p, rx, sock) = (proxy.clone(), rx.clone(), udp.try_clone().expect("udp"));
        std::thread::spawn(move || loop {
            let job = rx.lock().ok().and_then(|r| r.recv().ok());
            let Some((q, from)) = job else { return };
            let r = p.answer(&q);
            if !r.is_empty() {
                let _ = sock.send_to(&r, from);
            }
        });
    }
    let mut buf = [0u8; MAX_MSG];
    loop {
        match udp.recv_from(&mut buf) {
            Ok((n, from)) => {
                let _ = tx.send((buf[..n].to_vec(), from));
            }
            Err(_) => std::thread::sleep(Duration::from_millis(50)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn simultaneous_questions_keep_their_ids() {
        let pending = Pending::default();
        let q = build_query("example.com");
        let mut other = q.clone();
        other[..2].copy_from_slice(&[42,7]);
        let (tx, rx) = mpsc::channel();
        std::thread::scope(|s| {
            let a = s.spawn(|| pending.resolve(&q, || {
                tx.send(()).unwrap();
                for _ in 0..1000 {
                    if pending.0.lock().unwrap().values().any(|v| Arc::strong_count(v) >= 3) { break; }
                    std::thread::sleep(Duration::from_millis(1));
                }
                q.clone()
            }));
            rx.recv().unwrap();
            assert_eq!(pending.resolve(&other, || panic!("duplicate")), other);
            assert_eq!(a.join().unwrap(), q);
        });
        assert!(pending.0.lock().unwrap().is_empty());
    }

    #[test]
    fn ipv6_only_after_all_ipv4() {
        let a = |s: &str| s.parse::<SocketAddr>().unwrap();
        let addrs = [a("1.1.1.1:443"), a("1.0.0.1:443"), a("[2606:4700:4700::1111]:443"), a("[2606:4700:4700::1001]:443")];
        assert_eq!(connect_order(&addrs, 0), addrs);
        assert_eq!(connect_order(&addrs, 1), [addrs[1], addrs[0], addrs[2], addrs[3]]);
        assert_eq!(connect_order(&addrs, 2), addrs);
        let only6 = [addrs[2], addrs[3]];
        assert_eq!(connect_order(&only6, 1), only6);
        assert!(connect_order(&[], 3).is_empty());
    }

    #[test]
    fn http_response_content_length_and_chunked() {
        let r = b"HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: 3\r\n\r\nabcHTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nde\r\n1\r\nf\r\n0\r\n\r\n";
        let mut s = BufReader::new(&r[..]);
        assert_eq!(read_http(&mut s).unwrap(), b"abc");
        assert_eq!(read_http(&mut s).unwrap(), b"def");
        let mut bad = BufReader::new(&b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n"[..]);
        assert_eq!(read_http(&mut bad).unwrap_err(), "HTTP 400");
    }

    #[test]
    fn servfail_keeps_id_and_question() {
        let q = build_query("example.com");
        let r = servfail(&q);
        assert_eq!((r[..2] == q[..2], r[2] & 0x80, r[3] & 0x0f, &r[12..]), (true, 0x80, 2, &q[12..]));
    }

    #[test]
    fn hour_expires_while_idle() {
        let mut h = History::default();
        h.failure(1).backup += 1;
        h.failure(1).provider += 1;
        h.failure(2).failed += 1;
        assert_eq!(h.recent.len(), 2);
        assert_eq!(h.hour(3600).backup, 1);
        assert_eq!(h.hour(3601).provider, 0);
        assert_eq!(h.hour(3601).failed, 1);
        assert_eq!(h.hour(3602).failed, 0);
    }

    #[test]
    fn encrypted_backup_never_uses_provider() {
        let args = "--dot dns.example --ip 192.0.2.1 --backup-doh https://dns.google/dns-query --backup-ip 2001:4860:4860::8888 --fallback file";
        let a = parse_args(&args.split_whitespace().map(String::from).collect::<Vec<_>>());
        assert!(a.fallback.is_none());
        let mut p = make_proxy(&a).unwrap();
        p.fallback = Some("forbidden".into());
        let q = build_query("example.com");
        let mut r = servfail(&q);
        r[3] = 0x83;
        let forbidden = |_: &str| panic!("plaintext DNS");
        assert_eq!(p.resolve(&q, |pool| {
            assert!(pool.up.proto == Proto::Dot);
            Ok(r.clone())
        }, forbidden), r);
        assert_eq!(p.resolve(&q, |pool| if pool.up.proto == Proto::Dot { Ok(servfail(&q)) } else { Ok(r.clone()) }, forbidden), r);
        assert_eq!(p.resolve(&q, |_| Err("timeout".into()), forbidden), servfail(&q));
        let status = || serde_json::from_str::<serde_json::Value>(&p.status_json("dot")).unwrap();
        let s = status();
        assert_eq!(s["last_route"], "failed");
        assert_eq!(s["last_backup_error"], "timeout");
        assert!(s["last_error_at"].as_u64().unwrap() > 0);
        assert_eq!(s["hour_errors"], 2);
        assert_eq!(s["hour_backup"], 1);
        assert_eq!(s["hour_failed"], 1);
        assert_eq!(s["fallback"], 0);
        p.resolve(&q, |_| Ok(r.clone()), forbidden);
        assert_eq!(status()["last_route"], "primary");
        assert_eq!(status()["last_error_at"], s["last_error_at"]);
    }

    #[test]
    fn provider_fallback_only_when_configured() {
        let args = "--doh https://dns.example/q --ip 192.0.2.1 --fallback file";
        let mut p = make_proxy(&parse_args(&args.split_whitespace().map(String::from).collect::<Vec<_>>())).unwrap();
        let q = build_query("example.com");
        let mut r = servfail(&q);
        r[3] = 0x80;
        assert_eq!(p.resolve(&q, |_| Ok(vec![0]), |_| Ok(r.clone())), r);
        p.fallback = None;
        assert_eq!(p.resolve(&q, |_| Err("offline".into()), |_| panic!()), servfail(&q));
        let s: serde_json::Value = serde_json::from_str(&p.status_json("test")).unwrap();
        assert_eq!(s["hour_fallback"], 1);
        assert_eq!(s["failed"], 1);
    }

    #[test]
    fn upstream_from_args() {
        let a = parse_args(&["--doh".into(), "https://dns.example:8443/q".into(), "--ip".into(), "203.0.113.1".into()]);
        let u = upstream(&a).unwrap();
        assert_eq!((u.host.as_str(), u.path.as_str(), u.addrs[0].port()), ("dns.example", "/q", 8443));
        let d = parse_args(&["--dot".into(), "dns.quad9.net".into(), "--ip".into(), "9.9.9.9".into()]);
        assert_eq!(upstream(&d).unwrap().addrs[0], "9.9.9.9:853".parse().unwrap());
    }
}
