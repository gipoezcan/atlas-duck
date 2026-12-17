//! `atlas-duck-server admin …` (SM-3.5, SM-8.1): parses the arguments into one [`Request`], sends
//! it over the admin socket of the running server and prints the answer. It reads no
//! configuration but `ATLAS_DUCK_ADMIN_SOCKET` and never opens a store or the master key.
//!
//! Exit codes: 0 done, 1 the operation failed (`admin_error` line with the code on stderr),
//! 2 usage, 3 the server is unreachable.

use std::io::Write;

use serde_json::{Map, Value};

use super::{
    AliasArg, DirArg, DryRunArg, IdArg, InstanceArgs, KeyFileArg, NameArg, NoArgs, Request,
    Response, RuleArgs, SwitchArg, UsernameArg,
};
use crate::cli::{EXIT_OK, EXIT_RUNTIME, EXIT_USAGE};
use crate::config::{ADMIN_SOCKET, DEFAULT_ADMIN_SOCKET};

pub const EXIT_UNREACHABLE: u8 = 3;

pub const USAGE: &str = "usage: atlas-duck-server admin <command>
  instances list
  instances add --alias A --product jira|confluence --url U [--default] [--ca-org] [--proxy P]
  instances remove --alias A
  instances default --alias A   (make A the default of its product; PATs are kept)
  rules list
  rules unmasked   (users' unmasked allow rules; recorded in the anchor chain)
  rules add --instance A --target jira_project:KEY|confluence_space:KEY
            --applies read|write|read_write --effect deny|always_ask
  rules remove --id ID
  users list
  users deactivate <username>
  maintenance on|off
  backup <dir>          (under <data>/backups or the temp directory)
  restore <bundle-dir>  (maintenance on first)
  restore --resume      (finish a restore a crash interrupted)
  backup --stdout       (a bundle as a tar stream on stdout; report on stderr)
  restore --stdin       (a bundle tar stream from stdin; maintenance on first)
  backups list | backups remove <name> | backups export <name> --stdout
  rotate-master-key --new-key-file <path>   (the mounted next key)
  master-key status
  retention run [--dry-run]
  anchor verify
  anchor head           (the pin for verify-export --anchor-chain-head)
  sandbox probe
";

/// What argv asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Parsed {
    Help,
    Run(Request),
}

/// Parses the arguments after `admin`; `None` is a usage error.
pub fn parse(args: &[String]) -> Option<Parsed> {
    let words: Vec<&str> = args.iter().map(String::as_str).collect();
    match words.as_slice() {
        ["--help"] | ["-h"] | ["help"] => Some(Parsed::Help),
        ["instances", "list"] => Some(Parsed::Run(Request::InstancesList(NoArgs {}))),
        ["instances", "remove", "--alias", alias] => {
            Some(Parsed::Run(Request::InstancesRemove(AliasArg {
                alias: (*alias).to_owned(),
            })))
        }
        ["instances", "default", "--alias", alias] => {
            Some(Parsed::Run(Request::InstancesDefault(AliasArg {
                alias: (*alias).to_owned(),
            })))
        }
        ["instances", "add", flags @ ..] => parse_add(flags).map(Parsed::Run),
        ["rules", "list"] => Some(Parsed::Run(Request::RulesList(NoArgs {}))),
        ["rules", "unmasked"] => Some(Parsed::Run(Request::RulesUnmasked(NoArgs {}))),
        ["rules", "remove", "--id", id] => Some(Parsed::Run(Request::RulesRemove(IdArg {
            id: (*id).to_owned(),
        }))),
        ["rules", "add", flags @ ..] => parse_rule_add(flags).map(Parsed::Run),
        ["users", "list"] => Some(Parsed::Run(Request::UsersList(NoArgs {}))),
        ["users", "deactivate", name] if !name.starts_with('-') => {
            Some(Parsed::Run(Request::UsersDeactivate(UsernameArg {
                username: (*name).to_owned(),
            })))
        }
        ["maintenance", "on"] => Some(Parsed::Run(Request::Maintenance(SwitchArg { on: true }))),
        ["maintenance", "off"] => Some(Parsed::Run(Request::Maintenance(SwitchArg { on: false }))),
        ["backup", dir] if !dir.starts_with('-') => Some(Parsed::Run(Request::Backup(DirArg {
            dir: (*dir).to_owned(),
        }))),
        ["backups", "list"] => Some(Parsed::Run(Request::BackupsList(NoArgs {}))),
        ["backups", "remove", name] if !name.starts_with('-') => {
            Some(Parsed::Run(Request::BackupsRemove(NameArg {
                name: (*name).to_owned(),
            })))
        }
        ["backups", "export", name, "--stdout"] if !name.starts_with('-') => {
            Some(Parsed::Run(Request::BackupsExport(NameArg {
                name: (*name).to_owned(),
            })))
        }
        ["backup", "--stdout"] => Some(Parsed::Run(Request::BackupStream(NoArgs {}))),
        ["restore", "--stdin"] => Some(Parsed::Run(Request::RestoreStream(NoArgs {}))),
        ["restore", "--resume"] => Some(Parsed::Run(Request::RestoreResume(NoArgs {}))),
        ["restore", dir] if !dir.starts_with('-') => Some(Parsed::Run(Request::Restore(DirArg {
            dir: (*dir).to_owned(),
        }))),
        ["rotate-master-key", "--new-key-file", path] if !path.starts_with('-') => {
            Some(Parsed::Run(Request::RotateMasterKey(KeyFileArg {
                new_key_file: (*path).to_owned(),
            })))
        }
        ["retention", "run"] => Some(Parsed::Run(Request::RetentionRun(DryRunArg {
            dry_run: false,
        }))),
        ["retention", "run", "--dry-run"] => Some(Parsed::Run(Request::RetentionRun(DryRunArg {
            dry_run: true,
        }))),
        ["master-key", "status"] => Some(Parsed::Run(Request::MasterKeyStatus(NoArgs {}))),
        ["anchor", "verify"] => Some(Parsed::Run(Request::AnchorVerify(NoArgs {}))),
        ["anchor", "head"] => Some(Parsed::Run(Request::AnchorHead(NoArgs {}))),
        ["sandbox", "probe"] => Some(Parsed::Run(Request::SandboxProbe(NoArgs {}))),
        _ => None,
    }
}

fn parse_add(flags: &[&str]) -> Option<Request> {
    let (mut alias, mut product, mut url, mut proxy) = (None, None, None, None);
    let (mut default, mut ca_org) = (false, false);
    let mut it = flags.iter();
    while let Some(f) = it.next() {
        let mut value = || it.next().map(|v| (*v).to_owned());
        match *f {
            "--alias" if alias.is_none() => alias = Some(value()?),
            "--product" if product.is_none() => product = Some(value()?),
            "--url" if url.is_none() => url = Some(value()?),
            "--proxy" if proxy.is_none() => proxy = Some(value()?),
            "--default" => default = true,
            "--ca-org" => ca_org = true,
            _ => return None,
        }
    }
    Some(Request::InstancesAdd(InstanceArgs {
        alias: alias?,
        product: product?,
        url: url?,
        default,
        ca_org,
        proxy,
    }))
}

/// `rules add`: the four flags, each once. `--applies` and `--effect` are the wire words (an
/// `allow` effect parses here and is refused by the server: admins cannot allow).
fn parse_rule_add(flags: &[&str]) -> Option<Request> {
    let (mut instance, mut target, mut applies, mut effect) = (None, None, None, None);
    let mut it = flags.iter();
    while let Some(f) = it.next() {
        let mut value = || it.next().map(|v| (*v).to_owned());
        match *f {
            "--instance" if instance.is_none() => instance = Some(value()?),
            "--target" if target.is_none() => target = Some(value()?),
            "--applies" if applies.is_none() => applies = Some(value()?),
            "--effect" if effect.is_none() => effect = Some(value()?),
            _ => return None,
        }
    }
    fn word<T: serde::de::DeserializeOwned>(s: String) -> Option<T> {
        serde_json::from_value(Value::String(s)).ok()
    }
    Some(Request::RulesAdd(RuleArgs {
        instance: instance?,
        target: target?,
        applies: word(applies?)?,
        effect: word(effect?)?,
    }))
}

fn error_line(code: &str) {
    let mut m = Map::new();
    m.insert("event".into(), Value::from("admin_error"));
    m.insert("code".into(), Value::from(code));
    crate::log::stderr_line("error", m);
}

/// Prints an answer's data: a list one JSON line per element, anything else one line.
pub fn print_data(out: &mut dyn Write, data: &Value) {
    match data {
        Value::Array(items) => {
            for v in items {
                let _ = writeln!(out, "{v}");
            }
        }
        v => {
            let _ = writeln!(out, "{v}");
        }
    }
}

/// The exit code of an answer (printing its data or its error).
pub fn finish(resp: &Response) -> u8 {
    if resp.ok {
        if let Some(d) = &resp.data {
            print_data(&mut std::io::stdout(), d);
        }
        EXIT_OK
    } else {
        if let Some(d) = &resp.data {
            print_data(&mut std::io::stdout(), d);
        }
        error_line(resp.error.as_deref().unwrap_or("admin/failed"));
        EXIT_RUNTIME
    }
}

/// Entry point of `atlas-duck-server admin …`.
pub fn run(args: &[String]) -> u8 {
    let req = match parse(args) {
        Some(Parsed::Run(r)) => r,
        Some(Parsed::Help) => {
            let _ = std::io::stdout().write_all(USAGE.as_bytes());
            return EXIT_OK;
        }
        None => {
            let _ = std::io::stderr().write_all(USAGE.as_bytes());
            return EXIT_USAGE;
        }
    };
    let path = std::env::var(ADMIN_SOCKET)
        .ok()
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| DEFAULT_ADMIN_SOCKET.to_owned());
    if matches!(
        req,
        Request::BackupStream(_) | Request::RestoreStream(_) | Request::BackupsExport(_)
    ) {
        return send_stream(std::path::Path::new(&path), &req);
    }
    match send(std::path::Path::new(&path), &req) {
        Ok(resp) => finish(&resp),
        Err(code) => {
            error_line(code);
            EXIT_UNREACHABLE
        }
    }
}

/// One request over the socket at `path`.
#[cfg(unix)]
pub fn send(path: &std::path::Path, req: &Request) -> Result<Response, &'static str> {
    use std::io::Read;
    use std::os::unix::net::UnixStream;
    use std::time::Duration;

    let mut s = UnixStream::connect(path).map_err(|_| "admin/server_unreachable")?;
    // Backups and rotations take a while; the server answers once the operation is done.
    let _ = s.set_read_timeout(Some(Duration::from_secs(3600)));
    let mut line = serde_json::to_vec(req).map_err(|_| "admin/internal")?;
    line.push(b'\n');
    s.write_all(&line).map_err(|_| "admin/server_unreachable")?;
    let mut buf = Vec::new();
    s.take(16 * 1024 * 1024)
        .read_to_end(&mut buf)
        .map_err(|_| "admin/server_unreachable")?;
    serde_json::from_slice(&buf).map_err(|_| "admin/bad_response")
}

/// No Unix socket on this platform: the admin CLI runs only inside the server's container.
#[cfg(not(unix))]
pub fn send(_path: &std::path::Path, _req: &Request) -> Result<Response, &'static str> {
    Err("admin/unsupported_platform")
}

/// A streaming request: `backup --stdout` copies the tar stream after the answer line to stdout
/// (the answer itself to stderr); `restore --stdin` sends stdin after the request line.
#[cfg(unix)]
pub fn send_stream(path: &std::path::Path, req: &Request) -> u8 {
    use std::io::{BufRead, BufReader, Read};
    use std::net::Shutdown;
    use std::os::unix::net::UnixStream;

    let Ok(mut s) = UnixStream::connect(path) else {
        error_line("admin/server_unreachable");
        return EXIT_UNREACHABLE;
    };
    let mut line = serde_json::to_vec(req).unwrap_or_default();
    line.push(b'\n');
    if s.write_all(&line).is_err() {
        error_line("admin/server_unreachable");
        return EXIT_UNREACHABLE;
    }
    if matches!(req, Request::RestoreStream(_)) {
        // Final review M2: a server that refuses early closes the socket while stdin is still
        // being copied; its answer line is still there to read.
        let sent = std::io::copy(&mut std::io::stdin().lock(), &mut s).is_ok();
        let _ = s.shutdown(Shutdown::Write);
        if !sent {
            let mut buf = Vec::new();
            let _ = s.read_to_end(&mut buf);
            if let Ok(resp) = serde_json::from_slice::<Response>(&buf) {
                return finish(&resp);
            }
            error_line("admin/stream_failed");
            return EXIT_RUNTIME;
        }
        let mut buf = Vec::new();
        if s.read_to_end(&mut buf).is_err() {
            error_line("admin/server_unreachable");
            return EXIT_UNREACHABLE;
        }
        return match serde_json::from_slice::<Response>(&buf) {
            Ok(resp) => finish(&resp),
            Err(_) => {
                error_line("admin/bad_response");
                EXIT_RUNTIME
            }
        };
    }
    let mut r = BufReader::new(s);
    let mut head = Vec::new();
    if r.read_until(b'\n', &mut head).is_err() {
        error_line("admin/server_unreachable");
        return EXIT_UNREACHABLE;
    }
    let Ok(resp) = serde_json::from_slice::<Response>(&head) else {
        error_line("admin/bad_response");
        return EXIT_RUNTIME;
    };
    if !resp.ok {
        return finish(&resp);
    }
    if let Some(d) = &resp.data {
        print_data(&mut std::io::stderr(), d);
    }
    let tar_bytes = resp
        .data
        .as_ref()
        .and_then(|d| d["tar_bytes"].as_u64())
        .unwrap_or(0);
    let mut out = std::io::stdout().lock();
    match copy_verified(&mut r, &mut out, tar_bytes) {
        Ok(()) => EXIT_OK,
        Err(code) => {
            error_line(code);
            EXIT_RUNTIME
        }
    }
}

#[cfg(not(unix))]
pub fn send_stream(_path: &std::path::Path, _req: &Request) -> u8 {
    error_line("admin/unsupported_platform");
    EXIT_UNREACHABLE
}

/// Final review I1: copies exactly `tar_bytes` of a streamed bundle to `out`, then checks the
/// server's trailer (length and SHA-256). A short stream or a mismatch is an error, so a
/// truncated `backup --stdout` never exits 0.
pub fn copy_verified<R: std::io::BufRead, W: Write>(
    r: &mut R,
    out: &mut W,
    tar_bytes: u64,
) -> Result<(), &'static str> {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    let mut left = tar_bytes;
    let mut buf = vec![0u8; 64 * 1024];
    while left > 0 {
        let want = buf.len().min(usize::try_from(left).unwrap_or(buf.len()));
        let got = r
            .read(&mut buf[..want])
            .map_err(|_| "admin/stream_truncated")?;
        if got == 0 {
            return Err("admin/stream_truncated");
        }
        h.update(&buf[..got]);
        out.write_all(&buf[..got])
            .map_err(|_| "admin/stream_failed")?;
        left -= got as u64;
    }
    out.flush().map_err(|_| "admin/stream_failed")?;
    let mut line = Vec::new();
    r.read_until(b'\n', &mut line)
        .map_err(|_| "admin/stream_truncated")?;
    let trailer: Value = serde_json::from_slice(&line).map_err(|_| "admin/stream_truncated")?;
    let sha = hex::encode(h.finalize());
    if trailer["tar_bytes"].as_u64() != Some(tar_bytes) || trailer["sha256"].as_str() != Some(&sha)
    {
        return Err("admin/stream_mismatch");
    }
    Ok(())
}
