//! Каталог стратегий Zapret (zapret2, nfqws2) и аргументы nfqws2 по выбору из него.
//! Стратегии взяты из StressOzz/Zapret-Manager (Apache-2.0, см. NOTICE): общая и YouTube — круговой режим
//! (`circular` сам переключает стратегию для сайта, соединения с которым срываются) или одна из его групп;
//! отдельные профили — Discord (TLS, discord.media, голос по UDP); YouTube по QUIC — отдельный выбор (вид `quic`).
//! Блобы и списки хостов лежат рядом с nfqws2 (`--chdir` без пути = каталог программы).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

use serde::Deserialize;

use crate::model::ZapretConfig;
use crate::plan::ZAPRET_DESYNC_MARK;

pub const AUTO: &str = "auto";

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Catalog {
    pub revision: u64,
    /// Имя блоба в аргументах → файл.
    pub blobs: BTreeMap<String, String>,
    /// Список хостов (`youtube`, `discord`) → файл.
    pub hostlists: BTreeMap<String, String>,
    /// Дополнительные Lua: сценарий подключается (`--lua-init`), только если аргумент стратегии вызывает `when`.
    #[serde(default)]
    pub extras: Vec<Extra>,
    pub strategies: Vec<Strategy>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Extra {
    /// Имя функции `--lua-desync`, ради которой нужен сценарий.
    pub when: String,
    /// Файл `*.lua.gz` рядом с nfqws2.
    pub lua: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Strategy {
    pub id: String,
    pub name: String,
    pub kind: Kind,
    /// Совпадает по аргументам с другой стратегией того же вида: выбрать её можно (id мог быть сохранён раньше),
    /// но подбор её не проверяет — результат был бы тем же.
    #[serde(default)]
    pub same_as: Option<String>,
    pub profiles: Vec<ZProfile>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    General,
    Youtube,
    Discord,
    Video,
    Quic,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Proto {
    Tcp,
    Udp,
}

impl Proto {
    pub fn as_str(self) -> &'static str {
        match self {
            Proto::Tcp => "tcp",
            Proto::Udp => "udp",
        }
    }
}

/// Профиль nfqws2: фильтры (порты, протокол L7, списки хостов) и аргументы Lua-обработки.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ZProfile {
    pub proto: Proto,
    /// Порты назначения через запятую, диапазоны через дефис (как в `--filter-tcp`).
    pub ports: String,
    #[serde(default)]
    pub l7: Vec<String>,
    #[serde(default)]
    pub hostlist: Option<String>,
    #[serde(default)]
    pub hostlist_exclude: Vec<String>,
    pub args: Vec<String>,
}

/// Принимаем только прямую HTTPS-ссылку на медиасегмент. Ссылки с
/// signatureCipher требуют плеера, их пропускаем. Не сохраняем URL в журнале.
pub fn media_url(body: &str) -> Option<String> {
    let valid = |url: &str| {
        let Some((host, query)) = url.strip_prefix("https://").and_then(|u| u.split_once("/videoplayback?")) else { return false };
        host.ends_with(".googlevideo.com") && host.len() < 254 && !query.is_empty()
            && host.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-'))
            && url.len() < 8192 && url.bytes().all(|c| c.is_ascii_graphic() && !b"{}[]\\\"".contains(&c))
    };
    if valid(body.trim()) { return Some(body.trim().to_owned()); }
    body.split("\"url\":").skip(1).filter_map(|s| {
        let mut d = serde_json::Deserializer::from_str(s.trim_start());
        let url = String::deserialize(&mut d).ok()?;
        (valid(&url) && !url.contains("mime=audio")).then_some(url)
    }).next()
}

fn builtin() -> Catalog {
    serde_json::from_str(include_str!("../data/zapret-strategies.json")).expect("каталог стратегий Zapret")
}

// Отдельный канал обновляет приёмы в уже известных профилях. Порты, файлы и
// фильтры закреплены в программе, чтобы пакет подходил к установленным ресурсам.
pub fn signed_catalog(path: &std::path::Path, key: &std::path::Path) -> Result<Catalog, String> {
    use ed25519_compact::{PublicKey, Signature};
    use data_encoding::HEXLOWER;
    let read = |p: &std::path::Path| crate::api::read_limited(&p.to_string_lossy(), 256 * 1024).map_err(|e| e.to_string());
    let key = read(key)?;
    let hex = |s: &[u8]| HEXLOWER.decode(s.trim_ascii()).map_err(|_| "bad hex");
    let pk = PublicKey::from_slice(&hex(&key)?).map_err(|_| "bad key")?;
    let data = read(path)?;
    if data.get(128) != Some(&b'\n') { return Err("bad envelope".into()); }
    let sig = Signature::from_slice(&hex(&data[..128])?).map_err(|_| "bad signature")?;
    pk.verify(&data[129..], &sig).map_err(|_| "bad signature")?;
    let body = data[129..].strip_prefix(b"mi-lumruri-zapret-v1\n").ok_or("bad format")?;
    let new: Catalog = serde_json::from_slice(body).map_err(|e| e.to_string())?;
    let mut base = builtin();
    if new.revision < base.revision || new.strategies.len() != base.strategies.len() { return Err("incompatible revision".into()); }
    for (old, next) in base.strategies.iter_mut().zip(new.strategies) {
        if old.kind != next.kind || old.id != next.id || old.profiles.len() != next.profiles.len() {
            return Err("incompatible profiles".into());
        }
        for (dst, src) in old.profiles.iter_mut().zip(next.profiles) {
            if dst.proto != src.proto || dst.ports != src.ports || dst.l7 != src.l7 || dst.hostlist != src.hostlist
                || dst.hostlist_exclude != src.hostlist_exclude || src.args.is_empty() || src.args.len() > 128 {
                return Err("incompatible filters".into());
            }
            for a in &src.args {
                if !["--lua-desync=", "--payload=", "--in-range=", "--out-range="].iter().any(|k| a.starts_with(k))
                    || a.len() > 1024 || a.contains(|c: char| !c.is_ascii_graphic() || "*?[]'\"\\$`/".contains(c))
                    || blob_refs(a).any(|b| !base.blobs.contains_key(b) && b != "cloned_tls" && !b.starts_with("fake_default_") && !b.starts_with("0x")) {
                    return Err("incompatible arguments".into());
                }
            }
            dst.args = src.args;
        }
    }
    base.revision = new.revision;
    Ok(base)
}

pub fn catalog() -> &'static Catalog {
    static C: OnceLock<Catalog> = OnceLock::new();
    C.get_or_init(|| {
        if let (Some(file), Some(key)) = (std::env::var_os("MI_TT_ZCAT"), std::env::var_os("MI_TT_ZKEY")) {
            if let Ok(c) = signed_catalog(file.as_ref(), key.as_ref()) { return c; }
        }
        builtin()
    })
}

impl Catalog {
    pub fn find(&self, kind: Kind, id: &str) -> Option<&Strategy> {
        self.strategies.iter().find(|s| s.kind == kind && s.id == id)
    }
}

/// Проверка выбора: `None` — стратегия есть в каталоге и нужного вида, иначе код и сообщение.
pub fn check(kind: Kind, id: &str) -> Option<(&'static str, String)> {
    let c = catalog();
    if id == AUTO || c.find(kind, id).is_some() {
        None
    } else if c.strategies.iter().any(|s| s.id == id) {
        Some(("wrong_kind", format!("«{id}» — стратегия {}, а здесь нужна стратегия {}", what(if kind == Kind::General { Kind::Youtube } else { Kind::General }), what(kind))))
    } else {
        Some(("unknown_strategy", format!("стратегии «{id}» нет в каталоге")))
    }
}

fn what(k: Kind) -> &'static str {
    match k {
        Kind::General => "для всех сайтов",
        Kind::Youtube => "для YouTube",
        Kind::Quic => "для QUIC",
        Kind::Discord => "для Discord",
        Kind::Video => "для Google Video",
    }
}

/// Профили по порядку проверки nfqws2 (первый подходящий): постоянные, YouTube, QUIC (UDP — с TCP не пересекается),
/// общая стратегия — последней: без списка хостов она перехватила бы весь TCP.
pub fn selected(cfg: &ZapretConfig) -> Vec<&'static ZProfile> {
    let c = catalog();
    // неизвестный выбор отклоняет проверка настроек; здесь на всякий случай — круговой режим
    let pick = |kind, id: &str| &c.find(kind, id).or_else(|| c.find(kind, AUTO)).expect("auto есть в каталоге").profiles;
    let video = c.find(Kind::Video, &cfg.video).into_iter().flat_map(|s| &s.profiles);
    pick(Kind::Discord, &cfg.discord).iter().chain(video).chain(pick(Kind::Youtube, &cfg.youtube)).chain(pick(Kind::Quic, &cfg.quic)).chain(pick(Kind::General, &cfg.strategy)).collect()
}

/// Имена блобов в параметрах `--lua-desync` (`blob=`, `seqovl_pattern=`, `pattern=`).
fn blob_refs(arg: &str) -> impl Iterator<Item = &str> {
    arg.strip_prefix("--lua-desync=")
        .into_iter()
        .flat_map(|d| d.split(':'))
        .filter_map(|p| p.split_once('='))
        .filter(|(k, _)| matches!(*k, "blob" | "seqovl_pattern" | "pattern"))
        .map(|(_, v)| v)
}

/// Аргументы nfqws2: очередь, метка своих пакетов, Lua-библиотеки, используемые блобы, затем профили через `--new`.
pub fn nfqws2_args(cfg: &ZapretConfig, qnum: u16) -> Vec<String> {
    render_args(&selected(cfg), qnum)
}

/// Стратегии каталога одного вида, кроме кругового режима и повторов (`same_as`), — кандидаты подбора, по порядку каталога.
pub fn candidates(kind: Kind) -> Vec<&'static str> {
    catalog().strategies.iter().filter(|s| s.kind == kind && s.id != AUTO && s.same_as.is_none()).map(|s| s.id.as_str()).collect()
}

/// Для Discord на проверку идёт только выбранный кандидат, без перекрывающего auto.
pub fn test_args(id: &str, qnum: u16) -> Result<Vec<String>, String> {
    let c = catalog();
    match c.strategies.iter().find(|s| s.id == id) {
        Some(s) if s.id != AUTO => {
            let prefix = c.find(Kind::Discord, AUTO).into_iter().flat_map(|d| &d.profiles)
                .filter(|p| matches!(s.kind, Kind::Youtube | Kind::General) && p.proto == Proto::Tcp);
            Ok(render_args(&prefix.chain(&s.profiles).collect::<Vec<_>>(), qnum))
        },
        Some(_) => Err("круговой режим (auto) подбором не проверяется".into()),
        None => Err(format!("стратегии «{id}» нет в каталоге")),
    }
}

fn render_args(profiles: &[&ZProfile], qnum: u16) -> Vec<String> {
    let c = catalog();
    let used: BTreeSet<&str> = profiles.iter().flat_map(|p| p.args.iter().flat_map(|a| blob_refs(a))).collect();
    let mut a: Vec<String> = vec![format!("--qnum={qnum}"), format!("--fwmark=0x{ZAPRET_DESYNC_MARK:x}"), "--chdir".into()];
    a.extend(["zapret-lib", "zapret-antidpi", "zapret-auto"].map(|l| format!("--lua-init=@{l}.lua.gz")));
    if profiles.iter().any(|p| p.args.iter().any(|a| a.contains("=wssize_fixer:"))) {
        a.push("--ipcache-hostname=1".into());
    }
    // сценарии каталога подключаются только вместе с использующей их стратегией
    let mut extra: Vec<&str> = Vec::new();
    for e in &c.extras {
        let calls = |a: &String| a.strip_prefix("--lua-desync=").is_some_and(|d| d.split(':').next() == Some(e.when.as_str()));
        if profiles.iter().any(|p| p.args.iter().any(calls)) && !extra.contains(&e.lua.as_str()) {
            extra.push(&e.lua);
        }
    }
    a.extend(extra.into_iter().map(|l| format!("--lua-init=@{l}")));
    a.extend(c.blobs.iter().filter(|(n, _)| used.contains(n.as_str())).map(|(n, f)| format!("--blob={n}:@{f}")));
    for (i, p) in profiles.iter().enumerate() {
        if i > 0 {
            a.push("--new".into());
        }
        a.push(format!("--filter-{}={}", p.proto.as_str(), p.ports));
        if !p.l7.is_empty() {
            a.push(format!("--filter-l7={}", p.l7.join(",")));
        }
        a.extend(p.hostlist.iter().map(|h| format!("--hostlist={}", c.hostlists[h])));
        a.extend(p.hostlist_exclude.iter().map(|h| format!("--hostlist-exclude={}", c.hostlists[h])));
        a.extend(p.args.iter().cloned());
    }
    a
}

/// Порты очереди NFQUEUE по протоколу: объединение портов выбранных профилей.
pub fn queue(cfg: &ZapretConfig) -> Vec<(Proto, String)> {
    let profiles = selected(cfg);
    [Proto::Tcp, Proto::Udp]
        .into_iter()
        .filter_map(|proto| {
            let mut ports: Vec<&str> = profiles.iter().filter(|p| p.proto == proto).flat_map(|p| p.ports.split(',')).collect();
            ports.sort_by_key(|x| (x.split('-').next().and_then(|n| n.parse::<u16>().ok()), *x));
            ports.dedup();
            (!ports.is_empty()).then(|| (proto, ports.join(",")))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Config;
    use crate::validate::validate_config;

    #[test]
    fn catalog_is_consistent() {
        let c = catalog();
        let profiles: Vec<&ZProfile> = c.strategies.iter().flat_map(|s| &s.profiles).collect();
        for p in &profiles {
            // блобы, которые профиль создаёт сам (tls_client_hello_clone:blob=…), объявлять не нужно
            let mut own = BTreeSet::new();
            for a in &p.args {
                assert!(a.starts_with("--") && !a.contains(|ch: char| ch.is_whitespace() || "*?[]'\"\\$`".contains(ch)), "аргумент без пробелов и спецсимволов оболочки: {a}");
                if let Some(b) = a.strip_prefix("--lua-desync=tls_client_hello_clone:").and_then(|r| r.split(':').find_map(|x| x.strip_prefix("blob="))) {
                    own.insert(b);
                    continue;
                }
                for b in blob_refs(a) {
                    assert!(c.blobs.contains_key(b) || own.contains(b) || b.starts_with("fake_default_") || b.starts_with("0x"), "блоб {b} не объявлен: {a}");
                }
            }
            for h in p.hostlist.iter().chain(&p.hostlist_exclude) {
                assert!(c.hostlists.contains_key(h), "нет списка хостов {h}");
            }
            assert!(!p.ports.is_empty() && p.ports.split(',').all(|x| x.split('-').all(|n| n.parse::<u16>().is_ok_and(|n| n > 0))), "порты {}", p.ports);
            // до разделения очереди по протоколам (план) TCP-порты — только одиночные
            assert!(p.proto == Proto::Udp || p.ports.split(',').all(|x| x.parse::<u16>().is_ok()), "{}", p.ports);
        }
        // каждый объявленный блоб используется, файлы — простые имена
        for (b, f) in &c.blobs {
            assert!(profiles.iter().any(|p| p.args.iter().any(|a| blob_refs(a).any(|x| x == b))), "лишний блоб {b}");
            assert!(f.ends_with(".bin") && !f.contains('/'), "{f}");
        }
        let ids: BTreeSet<(&str, String)> = c.strategies.iter().map(|s| (s.id.as_str(), format!("{:?}", s.kind))).collect();
        assert_eq!(ids.len(), c.strategies.len(), "id стратегий уникальны в своём виде");
        assert!(c.find(Kind::General, AUTO).is_some() && c.find(Kind::Youtube, AUTO).is_some() && c.find(Kind::Quic, AUTO).is_some());
        for e in &c.extras {
            assert!(e.lua.ends_with(".lua.gz") && !e.lua.contains('/'), "{}", e.lua);
            assert!(c.strategies.iter().any(|s| s.profiles.iter().any(|p| p.args.iter().any(|a| a.starts_with(&format!("--lua-desync={}", e.when))))), "лишний сценарий {}", e.lua);
        }
        assert!(c.strategies.iter().filter(|s| s.kind == Kind::General).count() >= 8);
        for s in &c.strategies {
            assert!(!s.profiles.is_empty() && !s.name.is_empty(), "{}", s.id);
            let circular = s.profiles.iter().any(|p| p.args.iter().any(|a| a.contains("=circular:")));
            // круговой режим — у auto общей и YouTube-стратегии; QUIC по умолчанию — один обычный профиль
            assert_eq!(circular, s.id == AUTO && s.kind != Kind::Quic, "круговой режим — только у auto: {}", s.id);
            if s.id != AUTO {
                assert!(!s.profiles.iter().flat_map(|p| &p.args).any(|a| a.contains(":strategy=") || a.ends_with(":final")), "{}", s.id);
            }
        }
    }

    #[test]
    fn duplicates_are_marked_and_skipped_by_the_test() {
        let c = catalog();
        let args = |s: &Strategy| s.profiles.iter().map(|p| (p.proto.as_str(), p.ports.clone(), p.hostlist.clone(), p.args.clone())).collect::<Vec<_>>();
        for s in &c.strategies {
            match &s.same_as {
                Some(o) => {
                    let orig = c.find(s.kind, o).unwrap_or_else(|| panic!("{}: нет стратегии {o}", s.id));
                    assert!(orig.same_as.is_none() && args(orig) == args(s), "{} не совпадает с {o}", s.id);
                    assert!(!candidates(s.kind).contains(&s.id.as_str()), "{} проверяется подбором", s.id);
                }
                // без пометки одинаковых стратегий нет: подбор не должен тратить время на повторы
                None if s.id != AUTO => {
                    let twin = c.strategies.iter().find(|x| x.id != s.id && x.kind == s.kind && x.same_as.is_none() && args(x) == args(s));
                    assert!(twin.is_none(), "{} совпадает с {}: пометьте same_as", s.id, twin.map(|x| x.id.as_str()).unwrap_or_default());
                }
                None => {}
            }
        }
    }

    #[test]
    fn quic_choice_replaces_the_profile_and_loads_its_lua() {
        let z = |quic: &str| ZapretConfig { quic: quic.into(), ..Default::default() };
        // по умолчанию — прежний профиль (fake_default_quic), без дополнительных сценариев
        let a = nfqws2_args(&z("auto"), 200);
        assert!(a.iter().any(|x| x == "--lua-desync=fake:blob=fake_default_quic:repeats=2"), "{a:#?}");
        assert!(!a.iter().any(|x| x.contains("quic-upgrade")), "{a:#?}");
        // q5 вызывает quic_upgrade: сценарий подключён один раз, блоб объявлен; прежнего профиля QUIC нет
        let a = nfqws2_args(&z("q5"), 200);
        assert_eq!(a.iter().filter(|x| *x == "--lua-init=@quic-upgrade.lua.gz").count(), 1, "{a:#?}");
        assert!(a.iter().any(|x| x == "--lua-desync=quic_upgrade") && a.iter().any(|x| x.starts_with("--blob=blob_quic_initial_www_google_com:@")), "{a:#?}");
        assert!(!a.iter().any(|x| x.contains("fake_default_quic")), "{a:#?}");
        // очередь от выбора не меняется: UDP 443 и порты Discord
        assert_eq!(queue(&z("q5")), queue(&ZapretConfig::default()));
    }

    #[test]
    fn auto_args_have_circular_and_profiles() {
        let a = nfqws2_args(&ZapretConfig::default(), 200);
        assert_eq!(&a[..6], ["--qnum=200", "--fwmark=0x40000000", "--chdir", "--lua-init=@zapret-lib.lua.gz", "--lua-init=@zapret-antidpi.lua.gz", "--lua-init=@zapret-auto.lua.gz"]);
        assert!(a.iter().any(|x| x.contains("=circular:")), "{a:#?}");
        assert!(a.iter().filter(|x| *x == "--new").count() >= 4, "{a:#?}");
        // блобы загружаются до профилей, только используемые, из файлов каталога
        let first_new = a.iter().position(|x| x == "--new").unwrap();
        assert!(a.contains(&"--blob=blob_stun:@stun.bin".to_string()));
        assert!(a.iter().skip(first_new).all(|x| !x.starts_with("--blob=")));
        // фильтры профилей
        for want in ["--filter-tcp=443", "--filter-udp=443", "--filter-l7=tls,discord", "--hostlist=zapret-hosts-discord.txt", "--hostlist=zapret-hosts-youtube.txt",
            "--hostlist-exclude=zapret-hosts-youtube.txt", "--filter-udp=19294-19344,50000-50100"] {
            assert!(a.iter().any(|x| x == want), "нет {want}: {a:#?}");
        }
        // общий профиль последний: без списка хостов он перехватил бы Discord
        let last = &a[a.iter().rposition(|x| x == "--new").unwrap()..];
        assert!(last.contains(&"--hostlist-exclude=zapret-hosts-youtube.txt".to_string()) && !last.iter().any(|x| x.starts_with("--hostlist=")), "{last:#?}");

        let v3 = nfqws2_args(&ZapretConfig { strategy: "v3".into(), youtube: "yv4".into(), ..Default::default() }, 201);
        assert_eq!(v3[0], "--qnum=201");
        let last = &v3[v3.iter().rposition(|x| x == "--new").unwrap()..];
        assert!(last.iter().any(|x| x == "--lua-desync=hostfakesplit:host=ozon.ru:tcp_ts=-600000:tcp_md5:repeats=4"), "{last:#?}");
        assert!(!last.iter().any(|x| x.contains("strategy=") || x.contains("circular")), "{last:#?}");
        // у выбранной YouTube-стратегии кругового режима нет; круговой остаётся только у Discord
        assert_eq!(v3.iter().filter(|x| x.contains("=circular:")).count(), 1, "{v3:#?}");
        assert!(v3.iter().any(|x| x.starts_with("--lua-desync=tls_client_hello_clone:blob=cloned_tls")));
        // загружаются только блобы выбранных профилей (cloned_tls создаёт сам профиль)
        let blobs: Vec<&str> = v3.iter().filter(|x| x.starts_with("--blob=")).map(String::as_str).collect();
        assert_eq!(blobs, ["--blob=blob_stun:@stun.bin", "--blob=blob_tls_clienthello_www_4pda_to:@tls_clienthello_www_4pda_to.bin", "--blob=blob_tls_clienthello_www_google_com:@tls_clienthello_www_google_com.bin"]);
    }

    #[test]
    fn catalog_authenticates_body_and_rejects_bad_options() {
        let kp = ed25519_compact::KeyPair::from_seed(ed25519_compact::Seed::new(crate::auth::random_bytes::<32>()));
        let path = std::env::temp_dir().join(format!("mi-zcat-{}", crate::auth::hex(&crate::auth::random_bytes::<8>())));
        std::fs::create_dir(&path).unwrap();
        let key = path.join("key");
        let file = path.join("catalog");
        std::fs::write(&key, crate::auth::hex(kp.pk.as_ref())).unwrap();
        let sign = |body: &str| {
            let msg = format!("mi-lumruri-zapret-v1\n{body}");
            let sig = crate::auth::hex(kp.sk.sign(msg.as_bytes(), None).as_ref());
            format!("{sig}\n{msg}")
        };
        let raw = include_str!("../data/zapret-strategies.json");
        std::fs::write(&file, sign(raw)).unwrap();
        assert_eq!(signed_catalog(&file, &key).unwrap().revision, builtin().revision);
        std::fs::write(&file, sign(raw) + " ").unwrap();
        assert!(signed_catalog(&file, &key).is_err());
        std::fs::write(&file, sign(&raw.replace("--payload=", "--lua-init="))).unwrap();
        assert!(signed_catalog(&file, &key).is_err());
        std::fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn media_is_limited_to_cdn() {
        assert!(media_url("https://badgooglevideo.com/videoplayback?a").is_none());
        assert!(media_url("https://127.0.0.1@cdn.googlevideo.com/videoplayback?a").is_none());
        assert_eq!(media_url(r#"{"url":"https://r1.googlevideo.com/videoplayback?a\u0026b"}"#).as_deref(), Some("https://r1.googlevideo.com/videoplayback?a&b"));
    }

    #[test]
    fn independent_profiles() {
        let z = ZapretConfig { video: "gv2".into(), discord: "d1".into(), ..Default::default() };
        let a = nfqws2_args(&z, 200);
        assert!(a.iter().any(|x| x.contains("wssize_fixer")));
        assert!(a.iter().position(|x| x.ends_with("hosts-video.txt")).unwrap() < a.iter().position(|x| x.ends_with("hosts-youtube.txt")).unwrap());
        let discord = candidates(Kind::Discord);
        assert_eq!(discord, (1..=15).map(|i| format!("d{i}")).collect::<Vec<_>>());
        let original = &catalog().find(Kind::Discord, AUTO).unwrap().profiles;
        for id in discord {
            let profiles = &catalog().find(Kind::Discord, id).unwrap().profiles;
            assert_eq!(profiles.len(), original.len());
            assert_eq!(profiles[0].hostlist.as_deref(), Some("discord"));
            assert_eq!(profiles[0].ports, "443");
            assert_eq!(profiles[0].proto, Proto::Tcp);
            for (p, default) in profiles[1..].iter().zip(&original[1..]) {
                assert_eq!((&p.proto, &p.ports, &p.l7), (&default.proto, &default.ports, &default.l7));
                // d2 и d3 сохраняют свои прежние профили для медиа и голоса.
                if !matches!(id, "d2" | "d3") {
                    assert_eq!(p.args, default.args, "{id}");
                }
            }
            let args = test_args(id, 201).unwrap();
            assert_eq!(args.iter().filter(|x| x.ends_with("hosts-discord.txt")).count(), 1);
            assert!(!args.iter().any(|x| x.contains("circular")));
        }
    }

    #[test]
    fn selected_order_and_queue() {
        let p = selected(&ZapretConfig::default());
        assert_eq!(p.len(), 6);
        assert_eq!(p[0].hostlist.as_deref(), Some("discord"));
        assert!(std::ptr::eq(p[3], &catalog().find(Kind::Youtube, AUTO).unwrap().profiles[0]));
        assert!(std::ptr::eq(p[4], &catalog().find(Kind::Quic, AUTO).unwrap().profiles[0]));
        assert!(std::ptr::eq(p[5], &catalog().find(Kind::General, AUTO).unwrap().profiles[0]));
        assert_eq!(
            queue(&ZapretConfig::default()),
            [(Proto::Tcp, "443,2053,2083,2087,2096,8443".to_string()), (Proto::Udp, "443,19294-19344,50000-50100".to_string())]
        );
    }

    #[test]
    fn test_args_put_permanent_tcp_profiles_first() {
        // как в работе: постоянные TCP-профили (Discord) раньше проверяемой стратегии, UDP-профилей нет
        let always: Vec<&ZProfile> = selected(&ZapretConfig::default()).into_iter().filter(|p| p.proto == Proto::Tcp && catalog().find(Kind::Discord, AUTO).unwrap().profiles.iter().any(|a| std::ptr::eq(a, *p))).collect();
        assert!(!always.is_empty() && always[0].hostlist.as_deref() == Some("discord"));
        for id in candidates(Kind::General).into_iter().chain(candidates(Kind::Youtube)) {
            let s = catalog().strategies.iter().find(|s| s.id == id).unwrap();
            let want: Vec<&ZProfile> = always.iter().copied().chain(&s.profiles).collect();
            assert_eq!(test_args(id, 201).unwrap(), render_args(&want, 201), "{id}");
            let a = test_args(id, 201).unwrap();
            assert!(!a.iter().any(|x| x.starts_with("--filter-udp")), "{id}: {a:#?}");
            // профиль Discord — первый, проверяемая стратегия — последней
            let first = a.iter().position(|x| x.starts_with("--filter-tcp")).unwrap();
            assert_eq!(a[first + 1..first + 3], ["--filter-l7=tls,discord", "--hostlist=zapret-hosts-discord.txt"], "{id}");
        }
    }

    #[test]
    fn queue_fits_multiport_for_every_choice() {
        // multiport принимает до 15 портов, диапазон считается за два
        let c = catalog();
        let ids = |k: Kind| c.strategies.iter().filter(|s| s.kind == k).map(|s| s.id.clone()).chain([AUTO.to_string()]).collect::<Vec<_>>();
        for strategy in ids(Kind::General) {
            for youtube in ids(Kind::Youtube) {
                let z = ZapretConfig { strategy: strategy.clone(), youtube: youtube.clone(), ..Default::default() };
                for (proto, ports) in queue(&z) {
                    let n: usize = ports.split(',').map(|x| if x.contains('-') { 2 } else { 1 }).sum();
                    assert!(n <= 15, "{strategy}/{youtube} {}: {n} позиций: {ports}", proto.as_str());
                }
            }
        }
    }

    fn cfg(z: serde_json::Value) -> Config {
        serde_json::from_value(serde_json::json!({ "version": 1, "default_action": { "type": "direct" }, "zapret": z })).unwrap()
    }

    #[test]
    fn acceleration_config() {
        use serde_json::json;
        for packets in [2, 12, 64] {
            let input = json!({"mode":"manual","packets":packets});
            let z: ZapretConfig = serde_json::from_value(json!({"acceleration":input})).unwrap();
            assert_eq!(z.acceleration.unwrap().packets(), packets);
            assert_eq!(serde_json::to_value(z).unwrap()["acceleration"], input);
        }
        let z: ZapretConfig = serde_json::from_value(json!({"acceleration":{"mode":"compatible"}})).unwrap();
        assert_eq!(z.acceleration.unwrap().packets(), 12);
        for bad in [json!({"mode":"unknown"}),json!({"mode":"compatible","packets":12}),json!({"mode":"manual"}),
                    json!({"mode":"manual","packets":1}),json!({"mode":"manual","packets":65}),json!({"mode":"manual","packets":2.5})] {
            assert!(serde_json::from_value::<ZapretConfig>(json!({"acceleration":bad})).is_err(), "{bad}");
        }
    }

    #[test]
    fn unknown_strategy_rejected() {
        let codes = |z| validate_config(&cfg(z)).into_iter().map(|i| format!("{}:{}", i.path, i.code)).collect::<Vec<_>>();
        assert!(codes(serde_json::json!({})).is_empty(), "по умолчанию — auto");
        assert!(codes(serde_json::json!({ "strategy": "v10", "youtube": "yv22" })).is_empty());
        assert_eq!(codes(serde_json::json!({ "strategy": "nope" })), ["zapret.strategy:unknown_strategy"]);
        assert_eq!(codes(serde_json::json!({ "strategy": "yv1", "youtube": "v1" })), ["zapret.strategy:wrong_kind", "zapret.youtube:wrong_kind"]);
        assert!(codes(serde_json::json!({ "quic": "q13" })).is_empty());
        assert_eq!(codes(serde_json::json!({ "quic": "yv1" })), ["zapret.quic:wrong_kind"]);
        assert_eq!(codes(serde_json::json!({ "quic": "q99" })), ["zapret.quic:unknown_strategy"]);
        // поля 0.2.0 при новой стратегии не принимаются
        assert!(serde_json::from_value::<Config>(serde_json::json!({ "version": 1, "default_action": { "type": "direct" }, "zapret": { "strategy": "auto", "pos": 2 } })).is_err());
        assert!(serde_json::from_value::<Config>(serde_json::json!({ "version": 1, "default_action": { "type": "direct" }, "zapret": { "tcp_ports": [443] } })).is_err());
        assert!(serde_json::from_value::<Config>(serde_json::json!({ "version": 1, "default_action": { "type": "direct" }, "zapret": { "strategy": "auto", "x": 1 } })).is_err());
    }

    #[test]
    fn zapret_section_from_0_2_0_reads_as_auto() {
        for z in [
            serde_json::json!({ "strategy": "multisplit", "pos": 2, "tcp_ports": [80, 443] }),
            serde_json::json!({ "strategy": "multidisorder", "pos": 1 }),
            serde_json::json!({ "strategy": "multisplit" }),
        ] {
            let c = cfg(z.clone());
            assert_eq!(c.zapret, Some(ZapretConfig::default()), "{z}");
            assert!(validate_config(&c).is_empty());
            // записывается уже в новом виде
            assert_eq!(serde_json::to_value(&c.zapret).unwrap(), serde_json::json!({ "strategy": "auto", "youtube": "auto" }));
        }
    }
}
