//! parse-rules subcommand, port of Go parsecmd.go (awk mirror parser).
use nora_adblock_engine::domain::{is_protected_bare_domain, is_shared_suffix_bare};
use nora_adblock_engine::wildcard::{valid_wildcard_pattern, wildcard_equivalent_protected};
use std::collections::HashSet;
use std::io::Write;
use std::path::{Path, PathBuf};

pub fn mirror_rule_line_full(line: &str) -> Option<(String, bool, bool)> {
    let mut s = line.trim_matches(|c| matches!(c, ' ' | '\t' | '\x0b' | '\x0c' | '\r'));
    if s.is_empty() || s.starts_with('!') || s.starts_with('#') {
        return None;
    }
    // 补漏: 例外行 (@@) 带 domain= 是作用域放行, 解析成裸域
    // 进放行侧即变全局放行, 整行丢弃 (与 engine lists 同口径)。
    let exception = s.starts_with("@@");
    if let Some(rest) = s.strip_prefix("@@||") {
        s = rest;
    } else if let Some(rest) = s.strip_prefix("||") {
        s = rest;
    } else if let Some(rest) = s.strip_prefix('|') {
        s = rest;
    }
    let mut important = false;
    if let Some(i) = s.find('$') {
        for opt in s[i + 1..].split(',') {
            let opt = opt.trim().to_ascii_lowercase();
            if exception && opt.len() > 7 && opt.starts_with("domain=") {
                return None;
            }
            match opt.as_str() {
                "badfilter" => return None,
                "important" => important = true,
                _ => {}
            }
        }
    }
    if let Some(i) = s.find('^') {
        s = &s[..i];
    }
    if let Some(i) = s.find('$') {
        s = &s[..i];
    }
    let fields: Vec<&str> = s.split_whitespace().collect();
    let d = if fields.len() >= 2 && matches!(fields[0], "0.0.0.0" | "127.0.0.1" | "::") {
        fields[1]
    } else if fields.len() == 1 {
        fields[0]
    } else {
        return None;
    };
    if d.is_empty() {
        return None;
    }
    let mut d = d.to_ascii_lowercase();
    if d.ends_with('.') {
        d.pop();
    }
    if let Some(rest) = d.strip_prefix("*.").map(|r| r.to_string()) {
        d = rest;
    }
    if d.contains('/') {
        return None;
    }
    if d.contains('*') {
        if !valid_wildcard_pattern(&d) {
            return None;
        }
        return Some((d, true, important));
    }
    if !valid_plain_domain_awk(&d) {
        return None;
    }
    Some((d, false, important))
}

pub fn valid_plain_domain_awk(s: &str) -> bool {
    if s.is_empty() || !s.contains('.') {
        return false;
    }
    if !s.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'.' || c == b'-') {
        return false;
    }
    let b = s.as_bytes();
    if b[0] == b'-' || b[0] == b'.' || b[b.len() - 1] == b'-' || b[b.len() - 1] == b'.' {
        return false;
    }
    !(s.contains("..") || s.contains(".-") || s.contains("-."))
}

fn create_temp(dir: &Path, base: &str) -> std::io::Result<(PathBuf, std::fs::File)> {
    use std::os::unix::fs::OpenOptionsExt;
    for i in 0..100u32 {
        let name = format!(
            "{}.tmp-{}-{}-{}",
            base,
            std::process::id(),
            crate::sys::random_u16(),
            i
        );
        let p = dir.join(name);
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o644)
            .open(&p)
        {
            Ok(f) => return Ok((p, f)),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(std::io::Error::from_raw_os_error(crate::sys::EEXIST))
}

pub fn parse_rules_file(input: &Path, plain_out: &Path, wild_out: &Path) -> Result<(usize, usize), String> {
    let data = std::fs::read(input).map_err(|e| crate::lists::go_io_err(input, &e))?;
    let plain_dir = plain_out.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
    let wild_dir = wild_out.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
    let plain_base = plain_out.file_name().map(|s| s.to_string_lossy().to_string()).unwrap_or_default();
    let wild_base = wild_out.file_name().map(|s| s.to_string_lossy().to_string()).unwrap_or_default();
    let (plain_tmp, mut pf) = create_temp(plain_dir, &plain_base)
        .map_err(|e| crate::lists::go_io_err(plain_dir, &e))?;
    let (wild_tmp, mut wf) = match create_temp(wild_dir, &wild_base) {
        Ok(v) => v,
        Err(e) => {
            let _ = std::fs::remove_file(&plain_tmp);
            return Err(crate::lists::go_io_err(wild_dir, &e));
        }
    };
    let mut plain_seen: HashSet<String> = HashSet::new();
    let mut wild_seen: HashSet<String> = HashSet::new();
    let (mut plain_n, mut wild_n, mut dropped) = (0usize, 0usize, 0usize);
    let mut scan_err: Option<String> = None;
    let text = String::from_utf8_lossy(&data);
    for line in text.split('\n') {
        if line.len() > 1024 * 1024 {
            scan_err = Some("bufio.Scanner: token too long".to_string());
            break;
        }
        let Some((mut d, is_wild, important)) = mirror_rule_line_full(line) else {
            continue;
        };
        if !is_wild && (is_protected_bare_domain(&d) || is_shared_suffix_bare(&d)) {
            dropped += 1;
            continue;
        }
        if is_wild && wildcard_equivalent_protected(&d) {
            dropped += 1;
            continue;
        }
        if important {
            d = format!("!{d}");
        }
        let (seen, n, f) = if is_wild {
            (&mut wild_seen, &mut wild_n, &mut wf)
        } else {
            (&mut plain_seen, &mut plain_n, &mut pf)
        };
        *n += 1;
        if seen.insert(d.clone()) {
            if let Err(e) = writeln!(f, "{d}") {
                scan_err = Some(crate::sys::err_str(&e));
                break;
            }
        }
    }
    drop(pf);
    drop(wf);
    if let Some(e) = scan_err {
        let _ = std::fs::remove_file(&plain_tmp);
        let _ = std::fs::remove_file(&wild_tmp);
        return Err(e);
    }
    if let Err(e) = std::fs::rename(&plain_tmp, plain_out) {
        let _ = std::fs::remove_file(&plain_tmp);
        let _ = std::fs::remove_file(&wild_tmp);
        return Err(format!(
            "rename {} {}: {}",
            plain_tmp.display(),
            plain_out.display(),
            crate::sys::err_str(&e)
        ));
    }
    if let Err(e) = std::fs::rename(&wild_tmp, wild_out) {
        let _ = std::fs::remove_file(&wild_tmp);
        return Err(format!(
            "rename {} {}: {}",
            wild_tmp.display(),
            wild_out.display(),
            crate::sys::err_str(&e)
        ));
    }
    if dropped > 0 {
        eprintln!(
            "parse-rules: dropped {dropped} guard rule(s) (protected/shared bare or whole-domain wildcard)"
        );
    }
    Ok((plain_n, wild_n))
}

pub fn parse_rules_cmd(args: &[String]) -> i32 {
    if args.len() != 3 {
        eprintln!("usage: nora-adblockd parse-rules <input> <plain-out> <wild-out>");
        return 2;
    }
    match parse_rules_file(Path::new(&args[0]), Path::new(&args[1]), Path::new(&args[2])) {
        Ok((plain_n, wild_n)) => {
            println!("plain={plain_n} wild={wild_n}");
            0
        }
        Err(e) => {
            eprintln!("nora-adblockd: parse-rules: {e}");
            1
        }
    }
}
