//! Peer discovery: an address book of other public nodes, so the network does not depend on one
//! seed server.
//!
//! - `--peer` URLs are *seeds*: always kept, used to find others and as a fallback.
//! - Nodes learn more peers with `getPeers` and from nodes that `announce` themselves.
//!   Every new address is checked before it is used: public address only (never loopback,
//!   private or link-local – a node must not be tricked into calling devices in its own
//!   network), reachable, and on the same network (genesis hash).
//! - A few random good peers are *active*; they are rotated now and then, so the load spreads
//!   over all public nodes instead of everyone polling the seeds.
//! - Peers on another network or sending invalid blocks are banned for a day; peers that stay
//!   unreachable are dropped.
//! - The book is saved as `peers.json` in the data folder.
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::path::PathBuf;

pub const MAX_KNOWN: usize = 1000;
pub const MAX_ACTIVE: usize = 8;
pub const MAX_CANDIDATES: usize = 256;
/// how many addresses getPeers hands out
pub const SHARE: usize = 50;
pub const BAN_MS: i64 = 24 * 3600 * 1000;
/// a peer unreachable this long (and failing) is forgotten
pub const FORGET_MS: i64 = 3 * 24 * 3600 * 1000;
/// only peers seen within this time are shared with others
pub const SHARE_FRESH_MS: i64 = 3600 * 1000;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Entry {
    pub last_ok: i64,
    pub fails: u32,
    pub added: i64,
}

#[derive(Default)]
pub struct PeerBook {
    pub seeds: Vec<String>,
    pub known: HashMap<String, Entry>,
    pub active: Vec<String>,
    pub candidates: VecDeque<String>,
    pub banned: HashMap<String, i64>,
    /// our own public URL (--advertise) and URLs that turned out to be ourselves
    pub own: HashSet<String>,
    path: Option<PathBuf>,
}

#[derive(Serialize, Deserialize)]
struct Saved {
    known: HashMap<String, Entry>,
    banned: HashMap<String, i64>,
}

/// Splits "host[:port]" or "[v6]:port"; None if malformed (port must be 1-65535)
fn split_authority(a: &str) -> Option<(&str, Option<u16>)> {
    let port = |p: &str| p.parse::<u16>().ok().filter(|x| *x > 0);
    if let Some(r) = a.strip_prefix('[') {
        let i = r.find(']')?;
        let rest = &r[i + 1..];
        let pt = if rest.is_empty() { None } else { Some(port(rest.strip_prefix(':')?)?) };
        return Some((&r[..i], pt));
    }
    match a.split_once(':') {
        None => Some((a, None)),
        Some((h, p)) => Some((h, Some(port(p)?))),
    }
}

/// Canonical peer URL: http(s)://host[:port] – no path, query, user info or fragment
pub fn normalize(url: &str) -> Option<String> {
    let u = url.trim().trim_end_matches('/');
    let (scheme, rest) = u.split_once("://")?;
    if (scheme != "http" && scheme != "https") || rest.is_empty() || rest.len() > 253 || rest.contains(['/', '?', '#', '@', ' ', '\\']) {
        return None;
    }
    let (host, _) = split_authority(rest)?;
    if host.is_empty() || !host.bytes().all(|b| b.is_ascii_alphanumeric() || b".-:".contains(&b)) {
        return None;
    }
    Some(format!("{}://{}", scheme, rest.to_ascii_lowercase()))
}

pub fn host_port(url: &str) -> Option<(String, u16)> {
    let (scheme, rest) = url.split_once("://")?;
    let (host, port) = split_authority(rest)?;
    Some((host.to_string(), port.unwrap_or(if scheme == "https" { 443 } else { 80 })))
}

/// Addresses on the public internet only
pub fn is_global(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => {
            let o = a.octets();
            !(a.is_private() || a.is_loopback() || a.is_link_local() || a.is_unspecified() || a.is_broadcast()
                || a.is_multicast() || a.is_documentation()
                || o[0] == 0 || (o[0] == 100 && (64..128).contains(&o[1]))      // 0/8, CGNAT 100.64/10
                || (o[0] == 192 && o[1] == 0 && o[2] == 0) || o[0] >= 240        // IETF, reserved
                || (o[0] == 198 && (o[1] == 18 || o[1] == 19)))                 // benchmarking
        }
        IpAddr::V6(a) => {
            if let Some(v4) = a.to_ipv4_mapped() {
                return is_global(IpAddr::V4(v4));
            }
            let s = a.segments();
            !(a.is_loopback() || a.is_unspecified() || a.is_multicast()
                || (s[0] & 0xfe00) == 0xfc00          // unique local
                || (s[0] & 0xffc0) == 0xfe80          // link local
                || (s[0] == 0x2001 && s[1] == 0xdb8)) // documentation
        }
    }
}

/// Test setups may allow private addresses (RJ_ALLOW_PRIVATE_PEERS=1)
pub fn allow_private() -> bool {
    std::env::var("RJ_ALLOW_PRIVATE_PEERS").map(|v| v == "1").unwrap_or(false)
}

/// Every address the host name resolves to must be public
pub async fn resolves_public(url: &str) -> Result<(), String> {
    if allow_private() {
        return Ok(());
    }
    let (host, port) = host_port(url).ok_or("bad url")?;
    let addrs: Vec<IpAddr> = tokio::net::lookup_host((host.as_str(), port)).await
        .map_err(|e| format!("DNS: {}", e))?.map(|s| s.ip()).collect();
    if addrs.is_empty() {
        return Err("no address".into());
    }
    if let Some(bad) = addrs.iter().find(|ip| !is_global(**ip)) {
        return Err(format!("not a public address ({})", bad));
    }
    Ok(())
}

pub fn rand_below(n: usize) -> usize {
    if n == 0 {
        return 0;
    }
    let mut b = [0u8; 8];
    let _ = getrandom::getrandom(&mut b);
    (u64::from_le_bytes(b) % n as u64) as usize
}

fn shuffle<T>(v: &mut [T]) {
    for i in (1..v.len()).rev() {
        v.swap(i, rand_below(i + 1));
    }
}

impl PeerBook {
    pub fn new(seeds: Vec<String>, own: Option<String>, path: Option<PathBuf>) -> Self {
        let mut b = PeerBook { seeds, path, ..Default::default() };
        if let Some(o) = own {
            b.own.insert(o);
        }
        if let Some(p) = &b.path {
            if let Ok(s) = std::fs::read_to_string(p) {
                if let Ok(sv) = serde_json::from_str::<Saved>(&s) {
                    b.known = sv.known.into_iter().filter(|(u, _)| normalize(u).as_deref() == Some(u.as_str())).take(MAX_KNOWN).collect();
                    b.banned = sv.banned;
                }
            }
        }
        b
    }

    pub fn save(&self) {
        let Some(p) = &self.path else { return };
        let sv = Saved { known: self.known.clone(), banned: self.banned.clone() };
        if let Ok(s) = serde_json::to_string(&sv) {
            let tmp = p.with_extension("json.tmp");
            if std::fs::write(&tmp, s).is_ok() {
                let _ = std::fs::rename(&tmp, p);
            }
        }
    }

    fn is_banned(&self, url: &str, now: i64) -> bool {
        self.banned.get(url).map_or(false, |until| *until > now)
    }

    /// A peer address someone told us about – checked later (verify) before it is used
    pub fn add_candidate(&mut self, url: &str, now: i64) -> bool {
        let Some(u) = normalize(url) else { return false };
        if self.own.contains(&u) || self.seeds.contains(&u) || self.known.contains_key(&u) || self.is_banned(&u, now)
            || self.candidates.contains(&u) || self.candidates.len() >= MAX_CANDIDATES {
            return false;
        }
        self.candidates.push_back(u);
        true
    }

    pub fn next_candidate(&mut self) -> Option<String> {
        self.candidates.pop_front()
    }

    /// Candidate checked: same network and reachable
    pub fn verified(&mut self, url: &str, now: i64) {
        if self.known.len() >= MAX_KNOWN && !self.known.contains_key(url) {
            // make room: forget the peer seen longest ago
            if let Some(old) = self.known.iter().min_by_key(|(_, e)| e.last_ok).map(|(u, _)| u.clone()) {
                self.known.remove(&old);
                self.active.retain(|a| *a != old);
            }
        }
        let e = self.known.entry(url.to_string()).or_insert(Entry { added: now, ..Default::default() });
        e.last_ok = now;
        e.fails = 0;
    }

    pub fn ok(&mut self, url: &str, now: i64) {
        if let Some(e) = self.known.get_mut(url) {
            e.last_ok = now;
            e.fails = 0;
        }
    }

    pub fn fail(&mut self, url: &str, now: i64) {
        let Some(e) = self.known.get_mut(url) else { return };
        e.fails = e.fails.saturating_add(1);
        if e.fails >= 2 {
            self.active.retain(|a| a != url);
        }
        if e.fails >= 5 && now - e.last_ok > FORGET_MS {
            self.known.remove(url);
        }
    }

    pub fn ban(&mut self, url: &str, now: i64) {
        if self.seeds.iter().any(|s| s == url) {
            return; // seeds are chosen by the operator
        }
        self.known.remove(url);
        self.active.retain(|a| a != url);
        self.banned.insert(url.to_string(), now + BAN_MS);
        self.banned.retain(|_, until| *until > now);
    }

    /// Marks an address as ourselves (a node found its own URL in a peer list)
    pub fn is_self(&mut self, url: &str) {
        self.own.insert(url.to_string());
        self.known.remove(url);
        self.active.retain(|a| a != url);
    }

    /// Keep up to MAX_ACTIVE good peers active; with `rotate` one of them is swapped for another
    pub fn refresh_active(&mut self, rotate: bool) {
        self.active.retain(|a| self.known.get(a).map_or(false, |e| e.fails < 2));
        let mut dropped = None;
        if rotate && self.active.len() >= MAX_ACTIVE {
            let i = rand_below(self.active.len());
            dropped = Some(self.active.remove(i));
        }
        // FIX 2026-12-06: the peer just rotated out is not picked again in the same round
        // (before, it came straight back now and then, so rotation did nothing)
        let mut pool: Vec<String> = self.known.iter()
            .filter(|(u, e)| e.fails == 0 && !self.active.contains(u) && !self.own.contains(*u) && dropped.as_ref() != Some(*u))
            .map(|(u, _)| u.clone()).collect();
        shuffle(&mut pool);
        for u in pool {
            if self.active.len() >= MAX_ACTIVE {
                break;
            }
            self.active.push(u);
        }
        // nobody else to take: keep the old peer rather than run with one less
        if let Some(d) = dropped {
            if self.active.len() < MAX_ACTIVE && !self.active.contains(&d) {
                self.active.push(d);
            }
        }
    }

    /// Healthy discovered peers in use (seeds not counted)
    pub fn healthy_active(&self) -> usize {
        self.active.iter().filter(|a| self.known.get(*a).map_or(false, |e| e.fails == 0)).count()
    }

    /// Addresses for getPeers: recently reachable peers, our own URL and the seeds
    pub fn share(&self, now: i64) -> Vec<String> {
        let mut v: Vec<String> = self.known.iter().filter(|(_, e)| e.fails == 0 && now - e.last_ok < SHARE_FRESH_MS).map(|(u, _)| u.clone()).collect();
        shuffle(&mut v);
        v.truncate(SHARE);
        for s in self.own.iter().chain(self.seeds.iter()) {
            if v.len() < SHARE + 4 && !v.contains(s) && normalize(s).is_some() {
                v.push(s.clone());
            }
        }
        v
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urls_are_normalized_and_checked() {
        assert_eq!(normalize("https://RJChain.pw/").as_deref(), Some("https://rjchain.pw"));
        assert_eq!(normalize("http://1.2.3.4:8545").as_deref(), Some("http://1.2.3.4:8545"));
        assert_eq!(normalize("http://[2001:db8::1]:80").as_deref(), Some("http://[2001:db8::1]:80"));
        for bad in ["ftp://x.org", "https://", "https://x.org/path", "https://u@x.org", "https://x.org?a=1", "x.org", "https://x.org:0", "https://x y.org", "https://x.org:abc"] {
            assert!(normalize(bad).is_none(), "{}", bad);
        }
        assert_eq!(host_port("https://rjchain.pw"), Some(("rjchain.pw".into(), 443)));
        assert_eq!(host_port("http://1.2.3.4:8545"), Some(("1.2.3.4".into(), 8545)));
    }

    #[test]
    fn only_public_addresses() {
        for ip in ["127.0.0.1", "10.0.0.1", "192.168.1.5", "172.16.0.1", "169.254.1.1", "100.64.0.1", "0.0.0.0", "::1", "fd00::1", "fe80::1", "::ffff:192.168.0.1", "224.0.0.1"] {
            assert!(!is_global(ip.parse().unwrap()), "{}", ip);
        }
        for ip in ["1.1.1.1", "130.61.77.146", "2606:4700::1111"] {
            assert!(is_global(ip.parse().unwrap()), "{}", ip);
        }
    }

    #[test]
    fn book_learns_rotates_bans_and_persists() {
        let path = std::env::temp_dir().join(format!("rj-peers-{}.json", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let mut b = PeerBook::new(vec!["https://seed.org".into()], Some("https://me.org".into()), Some(path.clone()));
        assert!(!b.add_candidate("https://seed.org", 0), "seed is not a candidate");
        assert!(!b.add_candidate("https://me.org/", 0), "own url is not a candidate");
        for i in 0..12 {
            assert!(b.add_candidate(&format!("https://p{}.org", i), 0));
        }
        assert!(!b.add_candidate("https://p1.org", 0), "no duplicates");
        while let Some(c) = b.next_candidate() {
            b.verified(&c, 1);
        }
        b.refresh_active(false);
        assert_eq!(b.active.len(), MAX_ACTIVE);
        // rotation always swaps in a different peer (checked many times: it is random)
        for _ in 0..500 {
            let before = b.active.clone();
            b.refresh_active(true);
            assert_eq!(b.active.len(), MAX_ACTIVE);
            assert!(b.active.iter().any(|a| !before.contains(a)), "rotation brought in a new peer");
        }
        // a failing peer leaves the active set, a banned one is gone for a day
        let a0 = b.active[0].clone();
        b.fail(&a0, 2);
        b.fail(&a0, 2);
        assert!(!b.active.contains(&a0));
        b.ban("https://p3.org", 2);
        assert!(!b.known.contains_key("https://p3.org"));
        assert!(!b.add_candidate("https://p3.org", 3));
        assert!(b.add_candidate("https://p3.org", 3 + BAN_MS));
        b.ban("https://seed.org", 2);
        assert!(!b.banned.contains_key("https://seed.org"), "seeds are never banned");
        let shared = b.share(10);
        assert!(shared.contains(&"https://me.org".to_string()) && shared.contains(&"https://seed.org".to_string()));
        assert!(!shared.contains(&a0), "failing peers are not shared");
        b.save();
        let again = PeerBook::new(vec![], None, Some(path.clone()));
        assert_eq!(again.known.len(), b.known.len());
        assert!(again.banned.contains_key("https://p3.org"));
        let _ = std::fs::remove_file(&path);
    }
}
