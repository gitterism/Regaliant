//! Cheat files in the format the PS5 cheat loaders use (etaHEN, KytyPS5): JSON with a "mods"
//! list, each mod a name, an optional "enabled" and "memory" patches `{offset, on, off}` (hex
//! strings; offsets relative to the executable). The file is `<title id>.json` (`PPSA01341.json`)
//! in the `cheats` folder of the settings folder (`%APPDATA%\Regaliant\cheats`, portable:
//! `user\cheats`).
//!
//! A mod whose "enabled" is false is left out; true or no field applies it (KytyPS5's rule). The
//! mods are applied to the main executable as it loads, after the port's own patches (`titlefix`),
//! and only where the executable holds each patch's "off" bytes: a mod with one patch that does not
//! match (another game version, or another mod changed those bytes first) is left out whole, and
//! logged. A file made with another base address is placed as KytyPS5 does: by the first enabled
//! patch's "off" bytes, found once in the executable. Every applied mod is logged.
//! `DS_CHEATS=0` turns them off (the launcher's safe mode sets it).

use serde_json::Value;

/// One patch of a mod: `on` written at `offset` where the executable holds `off`.
#[derive(Debug, Clone, PartialEq)]
pub struct Patch {
    pub offset: u64,
    pub on: Vec<u8>,
    pub off: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Mod {
    pub name: String,
    pub enabled: bool,
    pub patches: Vec<Patch>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct CheatFile {
    pub id: Option<String>,
    pub version: Option<String>,
    pub process: Option<String>,
    pub mods: Vec<Mod>,
}

/// What `apply_to` did.
#[derive(Debug, Default, PartialEq)]
pub struct Outcome {
    pub applied: Vec<String>,
    /// Mods left out because a patch did not match, with the reason.
    pub skipped: Vec<(String, String)>,
    /// Mods turned off in the file.
    pub off: usize,
}

/// Bytes from hex digits (spaces allowed).
fn hex_bytes(s: &str) -> Result<Vec<u8>, String> {
    let digits: Vec<u8> = s.bytes().filter(|c| !c.is_ascii_whitespace()).collect();
    if digits.is_empty() || digits.len() % 2 != 0 || !digits.iter().all(u8::is_ascii_hexdigit) {
        return Err(format!("\"{s}\" is not an even number of hex digits"));
    }
    let nibble = |c: u8| (c as char).to_digit(16).unwrap_or(0) as u8;
    Ok(digits.chunks(2).map(|p| (nibble(p[0]) << 4) | nibble(p[1])).collect())
}

/// An offset: a hex string ("355A75" or "0x355A75") or a number.
fn offset_of(v: Option<&Value>) -> Result<u64, String> {
    match v {
        Some(Value::String(s)) => {
            let t = s.trim();
            let t = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")).unwrap_or(t);
            u64::from_str_radix(t, 16).map_err(|_| format!("offset \"{s}\" is not a hex number"))
        }
        Some(Value::Number(n)) => n.as_u64().ok_or_else(|| format!("offset {n} is not a whole number")),
        _ => Err("a patch has no offset".into()),
    }
}

pub fn parse(text: &str) -> Result<CheatFile, String> {
    let v: Value = serde_json::from_str(text.trim_start_matches('\u{feff}')).map_err(|e| format!("not valid JSON: {e}"))?;
    let text_of = |k: &str| v.get(k).and_then(Value::as_str).map(str::to_string);
    let list = v.get("mods").and_then(Value::as_array).ok_or("no \"mods\" list")?;
    let mut mods = Vec::new();
    for (i, m) in list.iter().enumerate() {
        let name = m.get("name").and_then(Value::as_str).map(str::to_string).unwrap_or_else(|| format!("mod {}", i + 1));
        let enabled = match m.get("enabled") {
            None => true,
            Some(Value::Bool(b)) => *b,
            Some(x) => return Err(format!("'{name}': \"enabled\" must be true or false, not {x}")),
        };
        let memory = m.get("memory").and_then(Value::as_array).ok_or_else(|| format!("'{name}': no \"memory\" list"))?;
        let mut patches = Vec::new();
        for e in memory {
            let offset = offset_of(e.get("offset")).map_err(|x| format!("'{name}': {x}"))?;
            let bytes = |k: &str| -> Result<Vec<u8>, String> {
                let s = e.get(k).and_then(Value::as_str).ok_or_else(|| format!("'{name}': a patch has no \"{k}\" bytes"))?;
                hex_bytes(s).map_err(|x| format!("'{name}': \"{k}\": {x}"))
            };
            let (on, off) = (bytes("on")?, bytes("off")?);
            if on.len() != off.len() {
                return Err(format!("'{name}': \"on\" and \"off\" differ in length at offset {offset:#x}"));
            }
            patches.push(Patch { offset, on, off });
        }
        mods.push(Mod { name, enabled, patches });
    }
    Ok(CheatFile { id: text_of("id"), version: text_of("version"), process: text_of("process"), mods })
}

fn find_once(image: &[u8], pat: &[u8]) -> Option<usize> {
    let mut hits = image.windows(pat.len()).enumerate().filter(|(_, w)| *w == pat).map(|(i, _)| i);
    let first = hits.next()?;
    hits.next().is_none().then_some(first)
}

/// Whether `p`'s "off" bytes are at its offset moved by `delta`.
fn matches_at(image: &[u8], p: &Patch, delta: i64) -> bool {
    i64::try_from(p.offset)
        .ok()
        .and_then(|o| o.checked_add(delta))
        .and_then(|a| usize::try_from(a).ok())
        .and_then(|a| image.get(a..a.checked_add(p.off.len())?))
        == Some(&p.off[..])
}

/// The shortest lone pattern trusted to move a file's offsets.
const LONE_ANCHOR: usize = 8;
/// The fewest bytes a whole mod needs to show that the offsets are right as they are.
const MOD_PROOF: usize = 4;

/// How far the file's offsets are from the executable's. 0 when the first enabled patch matches
/// where it is, or a whole enabled mod of at least `MOD_PROOF` bytes does. Else the distance to
/// the one place the first enabled patch's "off" bytes occur, trusted only if those bytes are at
/// least `LONE_ANCHOR` long or a second enabled patch matches at the same distance. None: no
/// distance can be trusted.
pub fn base_delta(image: &[u8], f: &CheatFile) -> Option<i64> {
    let enabled = || f.mods.iter().filter(|m| m.enabled);
    let first = enabled().flat_map(|m| m.patches.iter()).next()?;
    let whole = |m: &Mod| {
        m.patches.iter().map(|p| p.off.len()).sum::<usize>() >= MOD_PROOF
            && m.patches.iter().all(|p| matches_at(image, p, 0))
    };
    if matches_at(image, first, 0) || enabled().any(whole) {
        return Some(0);
    }
    let found = find_once(image, &first.off)?;
    let delta = i64::try_from(found).ok()?.checked_sub(i64::try_from(first.offset).ok()?)?;
    let agreeing = enabled().flat_map(|m| m.patches.iter()).filter(|p| p.offset != first.offset && matches_at(image, p, delta)).count();
    (first.off.len() >= LONE_ANCHOR || agreeing > 0).then_some(delta)
}

/// Applies the enabled mods whose patches all match, each mod whole or not at all.
pub fn apply_to(image: &mut [u8], f: &CheatFile, delta: i64) -> Outcome {
    let mut out = Outcome::default();
    for m in &f.mods {
        if !m.enabled {
            out.off += 1;
            continue;
        }
        let mut spots = Vec::new();
        let mut why = None;
        for p in &m.patches {
            let at = i64::try_from(p.offset).ok().and_then(|o| o.checked_add(delta)).and_then(|a| usize::try_from(a).ok());
            let Some((at, end)) = at.and_then(|a| Some((a, a.checked_add(p.off.len())?))) else {
                why = Some(format!("offset {:#x} is outside the executable", p.offset));
                break;
            };
            match image.get(at..end) {
                Some(b) if b == &p.off[..] => spots.push((at, &p.on)),
                Some(_) => {
                    why = Some(format!("unexpected bytes at eboot+{at:#x} (another game version, or another cheat changed them)"));
                    break;
                }
                None => {
                    why = Some(format!("eboot+{at:#x} is outside the executable"));
                    break;
                }
            }
        }
        match why {
            Some(w) => out.skipped.push((m.name.clone(), w)),
            None if spots.is_empty() => out.skipped.push((m.name.clone(), "it has no patches".into())),
            None => {
                for (at, on) in spots {
                    image[at..at + on.len()].copy_from_slice(on);
                }
                out.applied.push(m.name.clone());
            }
        }
    }
    out
}

/// Applies `<title id>.json` from the cheats folder to the main executable's image.
pub fn apply(image: &mut [u8]) {
    if std::env::var("DS_CHEATS").ok().as_deref() == Some("0") {
        crate::info!("cheats off (DS_CHEATS=0)");
        return;
    }
    let title = crate::hle::libs::savedata::title_id();
    let path = crate::paths().user.join("cheats").join(format!("{title}.json"));
    let text = match std::fs::read(&path) {
        Ok(b) => String::from_utf8_lossy(&b).into_owned(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
        Err(e) => {
            crate::warn!("cheat file {}: {e}", path.display());
            return;
        }
    };
    let f = match parse(&text) {
        Ok(f) => f,
        Err(e) => {
            crate::warn!("cheat file {}: {e}; no cheats applied", path.display());
            return;
        }
    };
    if f.process.as_deref().is_some_and(|p| !p.eq_ignore_ascii_case("eboot.bin")) {
        crate::warn!("cheat file {}: made for {:?}, not eboot.bin; no cheats applied", path.display(), f.process.as_deref().unwrap_or(""));
        return;
    }
    if f.id.as_deref().is_some_and(|id| !id.eq_ignore_ascii_case(&title)) {
        crate::warn!("cheat file {}: made for {:?}, this is {title}; no cheats applied", path.display(), f.id.as_deref().unwrap_or(""));
        return;
    }
    if f.mods.iter().all(|m| !m.enabled) {
        crate::info!("cheat file {}: {} cheats, none enabled", path.display(), f.mods.len());
        return;
    }
    let Some(delta) = base_delta(image, &f) else {
        crate::warn!("cheat file {} (version {:?}) does not match this executable; no cheats applied", path.display(), f.version.as_deref().unwrap_or("?"));
        return;
    };
    if delta != 0 {
        crate::info!("cheat file {}: offsets moved by {delta:#x} to match this executable", path.display());
    }
    let out = apply_to(image, &f, delta);
    for name in &out.applied {
        crate::info!("cheat applied: {name}");
    }
    for (name, why) in &out.skipped {
        crate::warn!("cheat '{name}' not applied: {why}");
    }
    crate::info!("cheat file {}: {} applied, {} not applied, {} off", path.display(), out.applied.len(), out.skipped.len(), out.off);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> &'static str {
        r#"{
            "name": "Test", "id": "PPSA01341", "version": "01.007.000", "process": "eboot.bin",
            "mods": [
                {"name": "first", "type": "checkbox", "enabled": true,
                 "memory": [{"offset": "4", "on": "9090", "off": "75 14"}]},
                {"name": "second", "enabled": false,
                 "memory": [{"offset": "0x8", "on": "AA", "off": "08"}]},
                {"name": "third",
                 "memory": [{"offset": 10, "on": "BBCC", "off": "0A0B"}, {"offset": "C", "on": "DD", "off": "0C"}]}
            ]
        }"#
    }

    fn image() -> Vec<u8> {
        let mut v: Vec<u8> = (0..32).collect();
        v[4] = 0x75;
        v[5] = 0x14;
        v
    }

    #[test]
    fn parses_the_cheat_loader_format() {
        let f = parse(sample()).unwrap();
        assert_eq!(f.id.as_deref(), Some("PPSA01341"));
        assert_eq!(f.mods.len(), 3);
        assert_eq!(f.mods[0].patches[0], Patch { offset: 4, on: vec![0x90, 0x90], off: vec![0x75, 0x14] });
        assert!(!f.mods[1].enabled);
        // No "enabled" field: applied (KytyPS5's rule).
        assert!(f.mods[2].enabled);
        assert_eq!(f.mods[2].patches[0].offset, 10);
        assert_eq!(f.mods[2].patches[1].offset, 0xc);
    }

    #[test]
    fn a_byte_order_mark_is_allowed() {
        assert!(parse(&format!("\u{feff}{}", sample())).is_ok());
    }

    #[test]
    fn rejects_bad_hex_and_lengths() {
        assert!(hex_bytes("7").is_err());
        assert!(hex_bytes("zz").is_err());
        assert!(hex_bytes("").is_err());
        assert_eq!(hex_bytes("de AD").unwrap(), vec![0xde, 0xad]);
        let bad = r#"{"mods": [{"name": "x", "memory": [{"offset": "0", "on": "9090", "off": "75"}]}]}"#;
        assert!(parse(bad).unwrap_err().contains("differ in length"));
        assert!(parse("{}").is_err());
    }

    #[test]
    fn applies_enabled_mods_that_match() {
        let f = parse(sample()).unwrap();
        let mut img = image();
        assert_eq!(base_delta(&img, &f), Some(0));
        let out = apply_to(&mut img, &f, 0);
        assert_eq!(out.applied, vec!["first".to_string(), "third".to_string()]);
        assert_eq!(out.off, 1);
        assert!(out.skipped.is_empty());
        assert_eq!(&img[4..6], &[0x90, 0x90]);
        assert_eq!(img[8], 8, "a mod turned off is left alone");
        assert_eq!(&img[10..13], &[0xbb, 0xcc, 0xdd]);
    }

    #[test]
    fn a_mod_with_one_mismatch_is_left_out_whole() {
        let f = parse(sample()).unwrap();
        let mut img = image();
        img[12] = 0xff;
        let out = apply_to(&mut img, &f, 0);
        assert_eq!(out.applied, vec!["first".to_string()]);
        assert_eq!(out.skipped.len(), 1);
        assert_eq!(&img[10..12], &[10, 11], "its matching patch is not written either");
    }

    #[test]
    fn two_mods_on_the_same_bytes_apply_once() {
        let two = r#"{"mods": [
            {"name": "x2", "memory": [{"offset": "4", "on": "0202", "off": "7514"}]},
            {"name": "x5", "memory": [{"offset": "4", "on": "0505", "off": "7514"}]}]}"#;
        let f = parse(two).unwrap();
        let mut img = image();
        let out = apply_to(&mut img, &f, 0);
        assert_eq!(out.applied, vec!["x2".to_string()]);
        assert_eq!(out.skipped[0].0, "x5");
        assert_eq!(&img[4..6], &[2, 2]);
    }

    #[test]
    fn a_file_made_with_another_base_is_moved() {
        let moved = r#"{"mods": [{"name": "m", "memory": [{"offset": "404", "on": "9090", "off": "7514"}, {"offset": "408", "on": "AA", "off": "08"}]}]}"#;
        let f = parse(moved).unwrap();
        let mut img = image();
        assert_eq!(base_delta(&img, &f), Some(4 - 0x404));
        let out = apply_to(&mut img, &f, 4 - 0x404);
        assert_eq!(out.applied.len(), 1);
        assert_eq!(&img[4..6], &[0x90, 0x90]);
    }

    #[test]
    fn a_short_lone_pattern_does_not_move_the_file() {
        let f = parse(r#"{"mods": [{"name": "m", "memory": [{"offset": "404", "on": "9090", "off": "7514"}]}]}"#).unwrap();
        assert_eq!(base_delta(&image(), &f), None);
    }

    #[test]
    fn a_later_mod_shows_the_offsets_are_right() {
        let f = parse(r#"{"mods": [
            {"name": "changed", "memory": [{"offset": "0", "on": "00", "off": "EE"}]},
            {"name": "whole", "memory": [{"offset": "8", "on": "00000000", "off": "08090A0B"}]}]}"#).unwrap();
        assert_eq!(base_delta(&image(), &f), Some(0));
    }

    #[test]
    fn enabled_must_be_a_boolean() {
        assert!(parse(r#"{"mods": [{"name": "x", "enabled": "false", "memory": []}]}"#).is_err());
    }

    #[test]
    fn no_match_or_two_matches_is_no_base() {
        let f = parse(r#"{"mods": [{"name": "m", "memory": [{"offset": "0", "on": "00", "off": "EE"}]}]}"#).unwrap();
        assert_eq!(base_delta(&image(), &f), None);
        let mut twice = image();
        twice[20] = 0x75;
        twice[21] = 0x14;
        let f = parse(r#"{"mods": [{"name": "m", "memory": [{"offset": "100", "on": "9090", "off": "7514"}]}]}"#).unwrap();
        assert_eq!(base_delta(&twice, &f), None);
    }

    #[test]
    fn offsets_past_the_end_are_left_out() {
        let f = parse(r#"{"mods": [{"name": "far", "memory": [{"offset": "1F", "on": "0000", "off": "1F00"}]}]}"#).unwrap();
        let mut img = image();
        let out = apply_to(&mut img, &f, 0);
        assert!(out.applied.is_empty());
        assert!(out.skipped[0].1.contains("outside"));
    }
}
