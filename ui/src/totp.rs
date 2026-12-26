//! Optional second factor: TOTP (RFC 6238, SHA-1, 6 digits, 30 seconds), as authenticator apps expect.
//! Off until a secret file exists. Deleting the file turns it off again.

use std::io::Write;
use std::path::Path;

pub const STEP: i64 = 30;
const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

fn sha1(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [0x6745_2301, 0xEFCD_AB89, 0x98BA_DCFE, 0x1032_5476, 0xC3D2_E1F0];
    let mut m = data.to_vec();
    m.push(0x80);
    while m.len() % 64 != 56 {
        m.push(0);
    }
    m.extend_from_slice(&((data.len() as u64) * 8).to_be_bytes());
    for block in m.chunks(64) {
        let mut w = [0u32; 80];
        for (i, c) in block.chunks(4).enumerate() {
            w[i] = u32::from_be_bytes([c[0], c[1], c[2], c[3]]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = h;
        for (i, x) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | (!b & d), 0x5A82_7999),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC),
                _ => (b ^ c ^ d, 0xCA62_C1D6),
            };
            let t = a.rotate_left(5).wrapping_add(f).wrapping_add(e).wrapping_add(k).wrapping_add(*x);
            (e, d, c, b, a) = (d, c, b.rotate_left(30), a, t);
        }
        for (x, v) in h.iter_mut().zip([a, b, c, d, e]) {
            *x = x.wrapping_add(v);
        }
    }
    let mut out = [0u8; 20];
    for (o, v) in out.chunks_mut(4).zip(h) {
        o.copy_from_slice(&v.to_be_bytes());
    }
    out
}

/// the 6 digit code for one time step
pub fn code(key: &[u8], step: u64) -> u32 {
    let mut pad = [0u8; 64];
    if key.len() > 64 {
        pad[..20].copy_from_slice(&sha1(key));
    } else {
        pad[..key.len()].copy_from_slice(key);
    }
    let mut inner: Vec<u8> = pad.iter().map(|b| b ^ 0x36).collect();
    inner.extend_from_slice(&step.to_be_bytes());
    let mut outer: Vec<u8> = pad.iter().map(|b| b ^ 0x5c).collect();
    outer.extend_from_slice(&sha1(&inner));
    let d = sha1(&outer);
    let at = (d[19] & 0x0f) as usize;
    (u32::from_be_bytes([d[at], d[at + 1], d[at + 2], d[at + 3]]) & 0x7fff_ffff) % 1_000_000
}

/// the time step the typed code belongs to (one step of clock drift allowed), if it is right and newer than `used`
pub fn check(key: &[u8], typed: &str, now: i64, used: u64) -> Option<u64> {
    if typed.len() != 6 || !typed.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let typed: u32 = typed.parse().ok()?;
    let at = (now / STEP).max(1) as u64;
    (at - 1..=at + 1).find(|s| *s > used && code(key, *s) == typed)
}

pub fn encode(data: &[u8]) -> String {
    let (mut out, mut buf, mut bits) = (String::new(), 0u32, 0);
    for b in data {
        buf = (buf << 8) | u32::from(*b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(ALPHABET[((buf >> bits) & 31) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(ALPHABET[((buf << (5 - bits)) & 31) as usize] as char);
    }
    out
}

pub fn decode(text: &str) -> Option<Vec<u8>> {
    let (mut out, mut buf, mut bits) = (Vec::new(), 0u32, 0);
    for c in text.trim().bytes() {
        let v = ALPHABET.iter().position(|a| *a == c.to_ascii_uppercase())? as u32;
        buf = (buf << 5) | v;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
        }
    }
    (out.len() >= 16).then_some(out)
}

/// None: the second factor is off. Some(None): it is on but the file cannot be used, so nobody gets in.
pub fn load(path: &Path) -> Option<Option<Vec<u8>>> {
    match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Ok(m) if m.is_file() && m.len() <= 256 => Some(std::fs::read_to_string(path).ok().and_then(|t| decode(&t))),
        _ => Some(None),
    }
}

/// writes a new secret, readable only by its owner; never replaces an existing one
pub fn enable(path: &Path) -> Result<String, String> {
    let mut key = [0u8; 20];
    getrandom::getrandom(&mut key).map_err(|_| "no random numbers available")?;
    let secret = encode(&key);
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    let mut f = o.open(path).map_err(|e| match e.kind() {
        std::io::ErrorKind::AlreadyExists => format!("a second factor is already set up; delete {} first", path.display()),
        k => format!("cannot write {} ({k})", path.display()),
    })?;
    f.write_all(format!("{secret}\n").as_bytes()).map_err(|e| format!("cannot write the secret ({})", e.kind()))?;
    Ok(secret)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc_6238_vectors() {
        let key = b"12345678901234567890";
        for (time, want) in [(59, 287_082), (1_111_111_109, 81_804), (1_234_567_890, 5_924), (2_000_000_000, 279_037)] {
            assert_eq!(code(key, time / 30), want);
        }
        assert_eq!(encode(key), "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
        assert_eq!(decode(&encode(key)).unwrap(), key);
        assert!(decode("").is_none() && decode("not base32 !").is_none());
    }

    #[test]
    fn one_step_of_drift_and_no_replay() {
        let key = b"12345678901234567890";
        assert_eq!(check(key, "287082", 59, 0), Some(1));
        assert_eq!(check(key, "287082", 89, 0), Some(1));
        assert_eq!(check(key, "287082", 130, 0), None);
        assert_eq!(check(key, "287082", 59, 1), None);
        assert_eq!(check(key, "+87082", 59, 0), None);
    }

    #[test]
    fn the_file_is_never_replaced_and_fails_closed() {
        let p = std::env::temp_dir().join(format!("vorwatch-ui-totp-{}", std::process::id()));
        let _ = std::fs::remove_file(&p);
        assert!(load(&p).is_none());
        let s = enable(&p).unwrap();
        assert_eq!(load(&p), Some(decode(&s)));
        assert!(enable(&p).is_err());
        std::fs::write(&p, "damaged!").unwrap();
        assert_eq!(load(&p), Some(None));
        let _ = std::fs::remove_file(p);
    }
}
