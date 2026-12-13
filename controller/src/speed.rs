//! Измерения запускает только служба. Из CGI принимаем числа и режим, но не URL, имена интерфейсов или команды.
use crate::{auth::now, store::write_atomic};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    fs,
    path::Path,
    process::{Command, Stdio},
    time::{Duration, Instant},
};

#[derive(Deserialize, Serialize, Default)]
#[serde(deny_unknown_fields, default)]
pub struct Options {
    pub tunnel: Option<u8>,
    pub streams: Option<u8>,
    pub budget_mb: Option<u32>,
    pub compare: bool,
}
impl Options {
    pub fn parse(b: &[u8]) -> Option<Self> {
        let o: Self = serde_json::from_slice(b).ok()?;
        (o.tunnel.is_none_or(|t| t <= crate::plan::MAX_TUN)
            && matches!(o.streams, None | Some(1 | 4 | 8))
            && matches!(o.budget_mb, None | Some(50 | 200 | 500))
            && (!o.compare || o.tunnel.is_some()))
        .then_some(o)
    }
}

fn read(p: &Path) -> Option<Value> {
    serde_json::from_slice(&fs::read(p).ok()?).ok()
}
pub fn history(dir: &Path) -> Vec<Value> {
    read(&dir.join("speed-history.json"))
        .and_then(|v| v.as_array().cloned())
        .unwrap_or_default()
}
pub fn recent_pair(dir: &Path, now: u64) -> [Option<u64>; 2] {
    let Some(v) = read(&dir.join("quality.json")) else {
        return [None, None];
    };
    let mut speeds = [None, None];
    for (i, key) in ["primary", "backup"].iter().enumerate() {
        let p = &v[*key];
        if p["at"].as_u64().is_none_or(|t| t > now || now - t > 900) {
            return [None, None];
        }
        speeds[i] = p["mbps"].as_f64().map(|x| x.round() as u64);
    }
    if v["primary"]["streams"] != v["backup"]["streams"]
        || v["primary"]["size"] != v["backup"]["size"]
        || speeds.contains(&None)
    {
        return [None, None];
    }
    speeds
}

fn save(dir: &Path, report: &Value) -> Result<(), String> {
    write_atomic(&dir.join("speed.json"), report.to_string().as_bytes())?;
    if report["state"] == "done" {
        let mut h = history(dir);
        h.insert(0, report.clone());
        h.truncate(12);
        write_atomic(&dir.join("speed-history.json"), json!(h).to_string().as_bytes())?;
    }
    Ok(())
}

fn curl(dev: Option<&str>) -> Command {
    let mut c = Command::new(std::env::var("MITT_SPEED_CURL").unwrap_or_else(|_| "curl".into()));
    c.args([
        "-q",
        "-4",
        "-s",
        "--noproxy",
        "*",
        "-o",
        "/dev/null",
        "--connect-timeout",
        "5",
        "--max-time",
        "12",
    ]);
    if let Some(d) = dev {
        c.args(["--interface", d]);
    }
    c.stderr(Stdio::null());
    c
}

fn received(status: i32, s: &str, limit: u64, upload: bool) -> Result<u64, String> {
    let mut fields = s.split_whitespace();
    let code = fields.next().unwrap_or("000");
    let bytes = fields
        .next()
        .and_then(|x| x.split('.').next()?.parse::<u64>().ok())
        .unwrap_or(0);
    if status != 0 && !(status == 28 && !upload && bytes > 0) {
        return Err(format!("curl код {status}"));
    }
    if code != "200" {
        return Err(format!("HTTP {code}"));
    }
    if bytes == 0 || bytes > limit || (status == 0 && bytes != limit) {
        return Err("size".into());
    }
    Ok(bytes)
}
fn stream(dev: Option<&str>, size: u64, upload: bool) -> Result<u64, String> {
    let mut c = curl(dev);
    if upload {
        c.args([
            "-X",
            "POST",
            "-T",
            "-",
            "-H",
            "Expect:",
            "-H",
            "Transfer-Encoding:",
            "-H",
            &format!("Content-Length: {size}"),
            "-H",
            "Content-Type: application/octet-stream",
            "-w",
            "%{http_code} %{size_upload}",
            "https://speed.cloudflare.com/__up",
        ])
        .stdin(Stdio::piped());
    } else {
        c.args([
            "--max-filesize",
            &size.to_string(),
            "-w",
            "%{http_code} %{size_download}",
            &format!("https://speed.cloudflare.com/__down?bytes={size}"),
        ]);
    }
    let mut child = c.stdout(Stdio::piped()).spawn().map_err(|_| "curl")?;
    if let Some(mut input) = child.stdin.take() {
        use std::io::Read;
        // Не буферизуем тело в памяти и не пишем на flash.
        let _ = std::io::copy(&mut std::io::repeat(0).take(size), &mut input);
    }
    let out = child.wait_with_output().map_err(|_| "curl")?;
    received(
        out.status.code().unwrap_or(-1),
        &String::from_utf8_lossy(&out.stdout),
        size,
        upload,
    )
}
fn transfer(dev: Option<&str>, bytes: u64, count: u8, upload: bool) -> Value {
    let started = Instant::now();
    let total = std::thread::scope(|s| {
        let workers: Vec<_> = (0..count)
            .map(|_| {
                std::thread::Builder::new()
                    .stack_size(128 * 1024)
                    .spawn_scoped(s, move || stream(dev, bytes / u64::from(count), upload))
            })
            .collect();
        workers.into_iter().try_fold(0u64, |sum, w| {
            Ok::<_, String>(sum + w.map_err(|_| "worker")?.join().map_err(|_| "worker")??)
        })
    });
    let elapsed = started.elapsed().as_secs_f64().max(0.001);
    match total {
        Ok(b) => json!({"bytes":b,"mbps":(b as f64*8.0/elapsed/100000.0).round()/10.0,"ms":(elapsed*1000.0).round() as u64}),
        Err(e) => json!({"error":e}),
    }
}

fn ping_stats(text: &str) -> Value {
    let mut times = Vec::new();
    for line in text.lines() {
        if let Some(v) = line
            .split_once("time=")
            .and_then(|(_, v)| v.split_whitespace().next()?.parse::<f64>().ok())
        {
            times.push(v);
        }
    }
    let n = times.len();
    let loss = text
        .lines()
        .find(|l| l.contains("packet loss"))
        .and_then(|l| l.split_whitespace().find_map(|s| s.strip_suffix('%')?.parse::<f64>().ok()));
    let mean = (n > 0).then(|| times.iter().sum::<f64>() / n as f64);
    let jitter = (n > 1).then(|| times.windows(2).map(|x| (x[1] - x[0]).abs()).sum::<f64>() / (n - 1) as f64);
    json!({"latency":mean,"jitter":jitter,"loss":loss})
}
fn ping(dev: Option<&str>) -> Value {
    let mut c = Command::new("ping");
    if let Some(d) = dev {
        c.args(["-I", d]);
    }
    let out = c.args(["-c", "5", "-w", "7", "1.1.1.1"]).env("LC_ALL", "C").output();
    out.map(|o| ping_stats(&String::from_utf8_lossy(&o.stdout)))
        .unwrap_or(Value::Null)
}

// Системные счётчики включают параллельный трафик. Это нагрузка интерфейса, а не только теста.
fn packets(dev: &str) -> Option<u64> {
    let d = Path::new("/sys/class/net").join(dev).join("statistics");
    let counter = |name: &str| fs::read_to_string(d.join(name)).ok()?.trim().parse::<u64>().ok();
    counter("rx_packets")?.checked_add(counter("tx_packets")?)
}
fn stat() -> String {
    fs::read_to_string("/proc/stat").unwrap_or_default()
}
fn link(dev: &str) -> bool {
    crate::tunnel::wait(0, &["tun-up", dev]).unwrap_or(false)
}
fn trial_config(cfg: &str, proto: &str, mtu: u16) -> Option<String> {
    let (main, tun) = cfg.rsplit_once("\n[listener.tun]\n")?;
    if !tun.contains("\nincluded_routes = []\n") || !tun.contains("\nchange_system_dns = false") {
        return None;
    }
    let pos = main.rfind("\nupstream_protocol = ")?;
    let end = main[pos + 1..].find('\n').map_or(main.len(), |i| pos + 1 + i);
    let mut out = format!(
        "{}\nupstream_protocol = \"{}\"{}\n[listener.tun]\n",
        &main[..pos],
        proto,
        &main[end..]
    );
    for line in tun.lines() {
        if line.starts_with("device_name = ") {
            out.push_str("device_name = \"mlbench0\"")
        } else if line.starts_with("mtu_size = ") {
            out.push_str(&format!("mtu_size = {mtu}"))
        } else {
            out.push_str(line)
        }
        out.push('\n');
    }
    Some(out)
}
fn trial(run: &Path, cfg: &str, proto: &str, mtu: u16, bytes: u64, streams: u8) -> Value {
    let fail = || json!({"error":"TUN"});
    if Path::new("/sys/class/net/mlbench0").exists() {
        return fail();
    }
    let Some(text) = trial_config(cfg, proto, mtu) else {
        return fail();
    };
    let p = run.join("run/bench-client.toml");
    let mut opts = fs::OpenOptions::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    use std::io::Write;
    let Ok(mut file) = opts.write(true).create_new(true).open(&p) else {
        return fail();
    };
    let result = (|| {
        file.write_all(text.as_bytes()).ok()?;
        drop(file);
        let mut client = Command::new(run.join("bin/trusttunnel_client"))
            .arg("-c")
            .arg(&p)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .ok()?;
        let pidfile = run.join("run/bench.pid");
        if write_atomic(&pidfile, client.id().to_string().as_bytes()).is_err() {
            let _ = client.kill();
            let _ = client.wait();
            return None;
        }
        let mut result = fail();
        for _ in 0..50 {
            std::thread::sleep(Duration::from_millis(200));
            if !matches!(client.try_wait(), Ok(None)) {
                break;
            }
            if link("mlbench0") {
                result = transfer(Some("mlbench0"), bytes, streams, false);
                break;
            }
        }
        let _ = client.kill();
        let _ = client.wait();
        let _ = fs::remove_file(pidfile);
        Some(result)
    })();
    let _ = fs::remove_file(p);
    result.unwrap_or_else(fail)
}

pub fn run(root: &str) -> Result<(), String> {
    let run = Path::new(root);
    let dir = run.join("run");
    let req = fs::read(dir.join("speed.request.run")).map_err(|e| e.to_string())?;
    let o = Options::parse(&req).ok_or("options")?;
    let render = run.join("render");
    let list = fs::read_to_string(render.join("tunnels.list")).unwrap_or_default();
    let n = o.tunnel.or_else(|| list.split_whitespace().next()?.parse().ok()).unwrap_or(0);
    let dev = format!("mitt{n}");
    let tr = render.join(crate::render::tun_subdir(n));
    let ts = dir.join(crate::render::tun_subdir(n));
    let row = list.lines().find(|l| l.split_whitespace().nth(1) == Some(&dev));
    let profile = row.and_then(|l| l.split_whitespace().nth(2));
    let streams = o.streams.unwrap_or(1);
    let budget = o.budget_mb.unwrap_or(50);
    let full = o.streams.is_some();
    let cfg = if o.compare && row.is_some_and(|l| l.ends_with(" trusttunnel")) {
        fs::read_to_string(tr.join("client.toml")).ok()
    } else {
        None
    };
    let parts = (if full { 4 } else { 2 }) + (if cfg.is_some() { 6 } else { 0 });
    let size = u64::from(budget) * 1_000_000 / parts;
    let started = now();
    let mut v = json!({"started":started,"at":started,"state":"running","tunnel_no":n,"profile":profile,"streams":streams,
        "budget_mb":budget,"ping":{"primary":null,"backup":null},"direct":null,"tunnel":null});
    save(&dir, &v)?;
    let servers = fs::read_to_string(tr.join("servers.addr")).unwrap_or_default();
    std::thread::scope(|s| {
        let mut jobs = vec![];
        for line in servers.lines().take(2) {
            let mut fields = line.split_whitespace();
            if let (Some(key @ ("primary" | "backup")), Some(h), Some(port)) = (fields.next(), fields.next(), fields.next())
            {
                let host = if h.contains(':') { format!("[{h}]") } else { h.to_owned() };
                jobs.push((
                    key,
                    s.spawn(move || {
                        let out = curl(None)
                            .args(["-k", "-I", "-w", "%{time_connect}", &format!("https://{host}:{port}/")])
                            .output()
                            .ok()?;
                        let secs = String::from_utf8_lossy(&out.stdout).trim().parse::<f64>().ok()?;
                        (secs > 0.0).then_some((secs * 1000.0).round() as u64)
                    }),
                ));
            }
        }
        for (k, h) in jobs {
            v["ping"][k] = json!(h.join().ok().flatten())
        }
    });
    let ready = row.is_some() && link(&dev);
    let role = if fs::read_to_string(ts.join("endpoint")).unwrap_or_default().trim() == "backup"
        && tr.join("client-backup.toml").exists()
    {
        "backup"
    } else {
        "primary"
    };
    v["role"] = json!(role);
    v["mtu"] = json!(
        fs::read_to_string(format!("/sys/class/net/{dev}/mtu"))
            .ok()
            .and_then(|s| s.trim().parse::<u16>().ok())
    );
    for (key, via) in [("direct", None), ("tunnel", Some(dev.as_str()))] {
        if via.is_some() && !ready {
            v[key] = json!({"error":"туннель не поднят"});
            continue;
        }
        let wan = crate::health::wan_dev(&fs::read_to_string("/proc/net/route").unwrap_or_default());
        let interface = via.or(wan.as_deref());
        let start = Instant::now();
        let initial = interface.and_then(packets);
        let before = stat();
        v[key] = transfer(via, size, streams, false);
        if full {
            v[format!("{key}_up")] = transfer(via, size, streams, true);
        }
        v[format!("{key}_cpu")] = json!(crate::health::cpu_load(&before, &stat()).1);
        if let Some(delta) = interface.and_then(packets).and_then(|current| current.checked_sub(initial?)) {
            v[format!("{key}_pps")] = json!((delta as f64 / start.elapsed().as_secs_f64().max(0.001)).round() as u64);
        }
        if full {
            v[format!("{key}_icmp")] = ping(via);
        }
        save(&dir, &v)?;
    }
    if let Some(text) = cfg {
        let mut rows = Vec::new();
        for mtu in [1280, 1350, 1400] {
            for protocol in ["http2", "http3"] {
                if fs::read_to_string(tr.join("client.toml")).as_deref().ok() != Some(&text) {
                    return Err("profile changed".into());
                }
                let down = trial(run, &text, protocol, mtu, size, streams);
                rows.push(json!({"mtu":mtu,"protocol":protocol,"download":down}));
                v["trials"] = json!(rows);
                save(&dir, &v)?;
            }
        }
    }
    if v["tunnel"]["mbps"].is_number()
        && fs::read_to_string(render.join("tunnels.list")).ok().as_ref() == Some(&list)
        && fs::read_to_string(tr.join("servers.addr")).ok().as_ref() == Some(&servers)
        && (fs::read_to_string(ts.join("endpoint")).unwrap_or_default().trim() == "backup") == (role == "backup")
    {
        let path = ts.join("quality.json");
        let mut quality = read(&path).unwrap_or_else(|| json!({}));
        quality[role] = json!({"at":now(),"size":size,"streams":streams,"mbps":v["tunnel"]["mbps"]});
        let _ = write_atomic(&path, quality.to_string().as_bytes());
    }
    v["state"] = json!("done");
    v["at"] = json!(now());
    save(&dir, &v)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn matching_speed_history() {
        let dir = std::env::temp_dir().join(format!("mitt-pair-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let path = dir.join("quality.json");
        let p = json!({"at":1000,"mbps":87,"streams":4,"size":1000});
        fs::write(&path, json!({"primary":p,"backup":p}).to_string()).unwrap();
        assert_eq!(recent_pair(&dir, 1001), [Some(87), Some(87)]);
        assert_eq!(recent_pair(&dir, 1901), [None, None]);
        let mut b = p.clone();
        b["streams"] = json!(1);
        fs::write(&path, json!({"primary":p,"backup":b}).to_string()).unwrap();
        assert_eq!(recent_pair(&dir, 1001), [None, None]);
        fs::remove_file(path).unwrap();
        fs::remove_dir(dir).unwrap();
    }
    #[test]
    fn limits() {
        for input in [
            r#"{"tunnel":16}"#,
            r#"{"budget_mb":5000}"#,
            r#"{"streams":3}"#,
            r#"{"url":"x"}"#,
        ] {
            assert!(Options::parse(input.as_bytes()).is_none())
        }
        assert!(Options::parse(br#"{"streams":8,"budget_mb":200,"tunnel":1}"#).is_some());
        assert!(received(0, "503 4000", 4000, false).is_err());
        assert!(received(0, "200 1024", 4000, false).is_err());
        assert_eq!(received(28, "200 1024", 4000, false).unwrap(), 1024);
        assert!(received(28, "200 1024", 4000, true).is_err());
    }
    #[test]
    fn icmp() {
        let v = ping_stats("time=12.0 ms\ntime=16 ms\n5 packets transmitted, 2 packets received, 60% packet loss");
        assert_eq!(v, json!({"latency":14.0,"jitter":4.0,"loss":60.0}));
        assert_eq!(ping_stats("")["loss"], Value::Null);
    }
    #[test]
    fn trial_isolation() {
        let text = "a\nupstream_protocol = \"http2\"\n[listener.tun]\ndevice_name = \"mitt1\"\nincluded_routes = []\nmtu_size = 1350\nchange_system_dns = false\n";
        let cfg = trial_config(text, "http3", 1400).unwrap();
        assert_eq!(
            cfg,
            text.replace("http2", "http3")
                .replace("mitt1", "mlbench0")
                .replace("1350", "1400")
        );
        assert!(trial_config(&text.replace("[]", "[1]"), "http2", 1280).is_none());
    }
}
