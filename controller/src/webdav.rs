//! Один каталог WebDAV на роутер. Пароль остаётся в отдельном файле 0600.
//! Программы читаются из RAM, сетевой диск нужен для хранения проверенных tar.
use crate::{api::Response, auth, history::Journal, store::write_atomic};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};
use std::{fs, net::Ipv4Addr};

pub const TARGET: &str = "webdav";
pub const DELTA: &str = "/tmp/mi-lumruri/run/webdav-days.json";
const MAX_HISTORY: u64 = 16 * 1024 * 1024;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    url: String,
    #[serde(default)]
    ip: String,
    user: String,
    password: String,
}

fn safe_name(s: &str) -> bool {
    !s.is_empty()
        && s != "."
        && s != ".."
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"-._~".contains(&c))
}

impl Settings {
    fn validate(&self) -> Result<String, String> {
        let invalid = "Укажите HTTPS-адрес папки без пароля, параметров и пробелов";
        let url = self.url.strip_prefix("https://").ok_or(invalid)?;
        let mut parts = url.split('/');
        let authority = parts.next().ok_or(invalid)?;
        let (host, port) = authority.split_once(':').unwrap_or((authority, "443"));
        let port = port.parse::<u16>().ok().filter(|n| *n > 0).ok_or(invalid)?;
        if self.url.len() > 1024
            || !host.split('.').all(|l| {
                !l.is_empty()
                    && l.len() <= 63
                    && l.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
            })
            || !parts.all(safe_name)
        {
            return Err(invalid.into());
        }
        if !self.ip.is_empty() && self.ip.parse::<Ipv4Addr>().is_err() {
            return Err("Проверьте IPv4-адрес".into());
        }
        if self.user.is_empty()
            || self.user.contains(':')
            || self.password.is_empty()
            || self.user.len() > 128
            || self.password.len() > 1024
            || self
                .user
                .chars()
                .chain(self.password.chars())
                .any(char::is_control)
        {
            return Err("Проверьте логин и пароль WebDAV".into());
        }
        Ok(format!("{host}:{port}:{}", self.ip))
    }

    fn load(p: &Path) -> Result<Self, String> {
        let s: Self = fs::read(p)
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .ok_or("WebDAV не настроен")?;
        s.validate()?;
        Ok(s)
    }

    fn credentials(&self) -> String {
        let user = format!("{}:{}", self.user, self.password)
            .replace('\\', "\\\\")
            .replace('"', "\\\"");
        format!("user = \"{user}\"\n")
    }

    // Не следуем редиректам. Секрет передаётся только в stdin curl, не в argv или в журнал.
    fn request(
        &self,
        method: &str,
        name: &str,
        path: &Path,
        dest: &str,
        limit: u64,
    ) -> Result<u16, String> {
        let resolve = self.validate()?;
        if !safe_name(name) || (!dest.is_empty() && !safe_name(dest)) {
            return Err("Недопустимое имя файла WebDAV".into());
        }
        let mut cmd = Command::new("curl");
        cmd.args([
            "-q",
            "--config",
            "-",
            "-sS",
            "--globoff",
            "--proto",
            "=https",
            "--noproxy",
            "*",
            "--connect-timeout",
            "4",
            "--max-time",
            if limit <= 1024 { "5" } else { "90" },
            "--max-filesize",
            &limit.to_string(),
            "-w",
            "%{http_code}",
            "-X",
            method,
        ]);
        if !self.ip.is_empty() {
            cmd.args(["--resolve", &resolve]);
        }
        if method == "PUT" {
            cmd.arg("-T").arg(path);
        }
        if method == "MOVE" {
            cmd.args([
                "-H",
                &format!("Destination: {}/{dest}", self.url),
                "-H",
                "Overwrite: T",
            ]);
        }
        if method == "GET" {
            cmd.arg("-o").arg(path);
        } else {
            cmd.args(["-o", if cfg!(windows) { "NUL" } else { "/dev/null" }]);
        }
        let mut child = cmd
            .arg(format!("{}/{name}", self.url))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| "Не удалось запустить curl")?;
        let sent = child
            .stdin
            .take()
            .unwrap()
            .write_all(self.credentials().as_bytes());
        let out = child.wait_with_output().map_err(|_| "Ошибка curl")?;
        let status = String::from_utf8_lossy(&out.stdout)
            .parse::<u16>()
            .unwrap_or(0);
        if sent.is_err() || !out.status.success() {
            return Err(format!(
                "WebDAV недоступен (curl {})",
                out.status.code().unwrap_or(-1)
            ));
        }
        Ok(status)
    }

    fn require(code: u16) -> Result<(), String> {
        if matches!(code, 200 | 201 | 204) {
            Ok(())
        } else {
            Err(format!("WebDAV вернул HTTP {code}"))
        }
    }

    fn publish(&self, name: &str, file: &Path, limit: u64) -> Result<(), String> {
        let tmp = format!("mitt-{}.part", auth::hex(&auth::random_bytes::<16>()));
        let result = (|| {
            Self::require(self.request("PUT", &tmp, file, "", limit)?)?;
            Self::require(self.request("MOVE", &tmp, file, name, limit)?)
        })();
        if result.is_err() {
            let _ = self.request("DELETE", &tmp, file, "", limit);
        }
        result
    }

    fn probe(&self, run: &Path) -> Result<(), String> {
        let id = auth::hex(&auth::random_bytes::<16>());
        let name = format!("mitt-test-{id}.txt");
        let p = run.join(&name);
        fs::create_dir_all(run).map_err(|_| "Нет доступа к RAM")?;
        write_atomic(&p, id.as_bytes())?;
        let result = (|| {
            self.publish(&name, &p, 1024)?;
            let _ = fs::remove_file(&p);
            let get = self.request("GET", &name, &p, "", 1024);
            Self::require(self.request("DELETE", &name, &p, "", 1024)?)?;
            Self::require(get?)?;
            if fs::read_to_string(&p).ok().as_ref() != Some(&id) {
                return Err("Проверка содержимого WebDAV не прошла".into());
            }
            Ok(())
        })();
        let _ = fs::remove_file(p);
        result
    }
}

pub fn configured(config: &Path) -> bool {
    Settings::load(&config.with_file_name("webdav.json")).is_ok()
}

pub fn public(config: &Path) -> Value {
    let Ok(s) = Settings::load(&config.with_file_name("webdav.json")) else {
        return Value::Null;
    };
    let sync = fs::read(crate::manage::run_dir().join("webdav-sync.json"))
        .ok()
        .and_then(|b| serde_json::from_slice::<Value>(&b).ok());
    json!({"url":s.url, "user":s.user, "ip":s.ip, "sync":sync})
}

pub fn save(config: &Path, body: &[u8]) -> Response {
    let p = config.with_file_name("webdav.json");
    let run = crate::manage::run_dir();
    let old = Settings::load(&p).ok();
    let Ok(mut next) = serde_json::from_slice::<Option<Settings>>(body) else {
        return Response::error(400, "bad_request", "Проверьте настройки WebDAV");
    };
    if let Some(s) = &mut next {
        s.url = s.url.trim().trim_end_matches('/').to_owned();
        if let Some(prev) = &old
            && s.password.is_empty()
            && (s.url.as_str(), &s.ip, &s.user) == (prev.url.as_str(), &prev.ip, &prev.user)
        {
            s.password.clone_from(&prev.password);
        }
        if let Err(m) = s.validate() {
            return Response::error(422, "bad_webdav", m);
        }
    }
    let changed = next.as_ref().is_none_or(|s| {
        old.as_ref()
            .is_some_and(|o| s.url != o.url || s.user != o.user)
    });
    if changed {
        let modules = crate::modules::load_installed(&config.with_file_name("modules.json"));
        let history = crate::manage::read_config(&config.to_string_lossy())
            .ok()
            .and_then(|c| c.history);
        if modules.modules.values().any(|m| m.path == TARGET)
            || history.is_some_and(|h| h.target == TARGET)
            || run.join("module.request").exists()
            || run.join("module.request.run").exists()
        {
            return Response::error(
                409,
                "webdav_in_use",
                "Сначала переключите модули и журнал на другой накопитель",
            );
        }
    }
    if let Some(s) = next {
        if let Err(m) = s.probe(&run) {
            return Response::error(422, "webdav_probe", m);
        }
        if let Err(m) = write_atomic(&p, &serde_json::to_vec(&s).unwrap()) {
            return Response::error(500, "write_failed", m);
        }
    } else if p.exists() && fs::remove_file(p).is_err() {
        return Response::error(500, "write_failed", "Не удалось удалить настройки WebDAV");
    }
    if changed {
        for name in ["webdav-base.json", "webdav-days.json", "webdav-sync.json"] {
            let _ = fs::remove_file(run.join(name));
        }
    }
    Response {
        status: 200,
        body: json!({"ok":true,"issues":[]}),
    }
}

// База неизменна на протяжении загрузки роутера. Каждый снимок содержит базу + ВСЕ
// приращения этого запуска, поэтому повторная отправка не удваивает счётчики.
pub fn combined(mut base: Journal, delta: Journal, months: u8, now: u64) -> Journal {
    for d in delta.days {
        if let Some(old) = base.days.iter_mut().find(|x| x.t == d.t) {
            old.wan = old.wan.saturating_add(d.wan);
            old.vpn = old.vpn.saturating_add(d.vpn);
            for (mac, n) in d.dev {
                let v = old.dev.entry(mac).or_default();
                *v = v.saturating_add(n);
            }
        } else {
            base.days.push(d);
        }
    }
    let keep = u64::from(months.clamp(1, 24)) * 31 * 86400;
    base.days.retain(|d| d.t.saturating_add(keep) > now);
    base.days.sort_by_key(|d| d.t);
    base
}

fn read_days(path: &Path) -> Result<Journal, String> {
    let b = crate::api::read_limited(&path.to_string_lossy(), MAX_HISTORY)?;
    let bad = "Некорректный журнал WebDAV";
    #[derive(Deserialize)]
    struct Snapshot {
        days: Vec<crate::history::Day>,
    }
    let j: Snapshot = serde_json::from_slice(&b).map_err(|_| bad)?;
    if j.days.len() > 750
        || j.days.iter().any(|d| {
            d.t > 32_503_680_000
                || d.dev.len() > 512
                || d.dev.values().any(|v| *v > u64::MAX / 1024)
        })
    {
        return Err(bad.into());
    }
    Ok(Journal { days: j.days })
}

fn sync(s: &Settings, run: &Path, months: u8) -> Result<(), String> {
    let base = run.join("webdav-base.json");
    let file = run.join("webdav-snapshot.json");
    let name = "traffic-days.json";
    if !base.exists() {
        let j = match s.request("GET", name, &file, "", MAX_HISTORY)? {
            404 => Journal::default(),
            200 => read_days(&file)?,
            code => return Err(format!("WebDAV вернул HTTP {code}")),
        };
        write_atomic(&base, &serde_json::to_vec(&j).unwrap())?;
    }
    let delta = run.join("webdav-days.json");
    if !delta.exists() {
        return Ok(());
    }
    let j = combined(read_days(&base)?, read_days(&delta)?, months, auth::now());
    let bytes = serde_json::to_vec(&j).unwrap();
    if bytes.len() as u64 > MAX_HISTORY {
        return Err("Журнал больше 16 МБ".into());
    }
    write_atomic(&file, &bytes)?;
    s.publish(name, &file, MAX_HISTORY)
}

pub fn cli(args: &[&str]) -> Result<(), String> {
    match args {
        ["webdav", cfg, "history", run, months] => {
            let run = Path::new(run);
            let result = Settings::load(Path::new(cfg))
                .and_then(|s| sync(&s, run, months.parse().map_err(|_| "Срок журнала")?));
            let _ = fs::remove_file(run.join("webdav-snapshot.json"));
            let status = json!({"at": auth::now(), "error": result.as_ref().err()});
            write_atomic(&run.join("webdav-sync.json"), status.to_string().as_bytes())?;
            result
        }
        ["webdav", cfg, op @ ("get" | "put"), asset, path, size] => {
            let s = Settings::load(Path::new(cfg))?;
            let limit = size.parse::<u64>().map_err(|_| "Размер модуля")?;
            let p = Path::new(path);
            if *op == "get" {
                Settings::require(s.request("GET", asset, p, "", limit)?)?;
                if !fs::metadata(p).is_ok_and(|m| m.len() == limit) {
                    return Err("Неверный размер модуля".into());
                }
                Ok(())
            } else {
                s.publish(asset, p, limit)
            }
        }
        _ => Err(
            "webdav <настройки> get|put <архив> <файл> <размер> | history <run> <месяцы>".into(),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn address_and_password() {
        let mut s = Settings {
            url: "https://dav.example:8443/router".into(),
            ip: "192.168.1.2".into(),
            user: "router".into(),
            password: "a\"b\\c".into(),
        };
        assert_eq!(s.validate().unwrap(), "dav.example:8443:192.168.1.2");
        assert_eq!(s.credentials(), "user = \"router:a\\\"b\\\\c\"\n");
        for bad in [
            "http://dav",
            "https://a@b",
            "https://dav/../path",
            "https://dav/a?b",
            "https://dav/a\nb",
            "https://dav/%2e%2e",
        ] {
            s.url = bad.into();
            assert!(s.validate().is_err());
        }
    }
    #[test]
    fn retries_do_not_double_count() {
        let j = |n| Journal {
            days: vec![crate::stats::Hour {
                t: 86400,
                wan: n,
                vpn: n,
                dev: [("dev".into(), n)].into(),
            }],
        };
        let base = j(20);
        for _ in 0..2 {
            assert_eq!(combined(base.clone(), j(4), 1, 86405), j(24));
        }
        assert!(combined(base, j(7), 1, 86400 * 40).days.is_empty());
    }
}
