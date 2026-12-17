//! Reads the strace log that the sandbox image writes (`strace -f -q -y -tt`)
//! and keeps what matters for a verdict: programs started, writes outside the
//! extraction folder (also the attempts that failed), links that point out of
//! it, network use, and processes killed by a signal.
//!
//! The log comes from inside the container, so a program that took over the
//! container could forge it. It is detail and evidence; the verdict on what
//! changed comes from the engine's own file system diff (see `diff.rs`).

use std::collections::HashMap;

/// The folder the programs extract into; their working folder at start.
pub const OUT: &str = "/sandbox/out";
/// The wrapper that `run` starts first; it then starts the program.
pub const LAUNCH: &str = "/opt/filia/launch";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Call {
    pub pid: u32,
    pub name: String,
    pub args: Vec<String>,
    /// What strace printed after `=`: `0`, `4</sandbox/out/x>`, `-1 EACCES (Permission denied)`.
    pub ret: String,
}

impl Call {
    pub fn ok(&self) -> bool {
        !self.ret.starts_with('-')
    }
    /// `EACCES (Permission denied)` → `EACCES`, for failed calls.
    pub fn errno(&self) -> Option<&str> {
        let rest = self.ret.strip_prefix("-1 ")?;
        rest.split_whitespace().next()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Exec {
    pub pid: u32,
    pub path: String,
    pub argv: String,
    /// `ok`, or the error (`ENOENT`: the program was not there).
    pub result: String,
}

/// A system call an archive or media program never needs, but an exploit
/// on its way out of the container does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Odd {
    pub syscall: String,
    pub args: String,
    pub result: String,
}

/// Calls reported as [`Odd`].
pub const ODD_CALLS: &[&str] = &[
    "ptrace",
    "unshare",
    "setns",
    "mount",
    "umount2",
    "pivot_root",
    "bpf",
    "memfd_create",
    "io_uring_setup",
    "init_module",
    "finit_module",
    "kexec_load",
];

/// Entries kept per list; the rest is only counted.
pub const KEEP: usize = 1000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Access {
    pub pid: u32,
    pub syscall: String,
    /// The path as resolved against the folder it was relative to.
    pub path: String,
    /// `ok`, or the error, e.g. `EACCES`.
    pub result: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Link {
    pub syscall: String,
    /// Where the link points (resolved).
    pub target: String,
    /// Where the link was made (resolved).
    pub path: String,
    pub result: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Net {
    pub syscall: String,
    pub detail: String,
    pub result: String,
}

/// Everything of interest in one log.
#[derive(Debug, Default, Clone)]
pub struct Trace {
    /// Lines read (system calls and events).
    pub lines: u64,
    /// Programs started successfully, in order.
    pub execs: Vec<Exec>,
    /// Writes (create, change, delete, rename, permissions) outside the extraction folder.
    pub writes_outside: Vec<Access>,
    /// Paths written inside the extraction folder (count only).
    pub writes_inside: u64,
    /// Symbolic or hard links that point out of the extraction folder.
    pub links_out: Vec<Link>,
    /// Network sockets other than local (Unix) ones, and their connections.
    pub net: Vec<Net>,
    /// Processes killed by a signal: (pid, signal).
    pub killed: Vec<(u32, String)>,
    /// Calls that only an escape attempt needs.
    pub odd: Vec<Odd>,
    /// Entries not kept because a list was full ([`KEEP`]).
    pub dropped: u64,
}

fn keep<T>(list: &mut Vec<T>, item: T, dropped: &mut u64) {
    if list.len() < KEEP {
        list.push(item);
    } else {
        *dropped += 1;
    }
}

/// Places a program may write to without that being remarkable.
fn harmless(path: &str) -> bool {
    under(path, OUT)
        || ["/tmp", "/var/tmp", "/dev/shm", "/dev/pts"]
            .iter()
            .any(|p| under(path, p))
        || matches!(
            path,
            "/dev/null" | "/dev/tty" | "/dev/stdout" | "/dev/stderr"
        )
}

/// `path` is `dir` or inside it.
pub fn under(path: &str, dir: &str) -> bool {
    path == dir || (path.starts_with(dir) && path.as_bytes().get(dir.len()) == Some(&b'/'))
}

/// Joins and removes `.` and `..` without looking at the disk.
pub fn resolve(base: &str, path: &str) -> String {
    let joined = if path.starts_with('/') {
        path.to_string()
    } else {
        format!("{base}/{path}")
    };
    let mut parts: Vec<&str> = Vec::new();
    for p in joined.split('/') {
        match p {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            p => parts.push(p),
        }
    }
    format!("/{}", parts.join("/"))
}

/// The path in `3</sandbox/out>` or `AT_FDCWD</sandbox/out>` (strace -y).
fn fd_path(tok: &str) -> Option<&str> {
    let start = tok.find('<')?;
    tok.strip_suffix('>').map(|t| &t[start + 1..])
}

/// Decodes a strace string literal (`"a\nb"`, possibly followed by `...`).
pub fn unquote(tok: &str) -> Option<String> {
    let t = tok.trim();
    let t = t.strip_suffix("...").unwrap_or(t);
    let inner = t.strip_prefix('"')?.strip_suffix('"')?;
    let mut out = Vec::new();
    let b = inner.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\' && i + 1 < b.len() {
            i += 1;
            match b[i] {
                b'n' => out.push(b'\n'),
                b't' => out.push(b'\t'),
                b'r' => out.push(b'\r'),
                b'v' => out.push(0x0b),
                b'f' => out.push(0x0c),
                b'x' if i + 2 < b.len() + 1 => {
                    let hex = inner.get(i + 1..i + 3).unwrap_or("");
                    match u8::from_str_radix(hex, 16) {
                        Ok(v) => {
                            out.push(v);
                            i += 2;
                        }
                        Err(_) => out.push(b'x'),
                    }
                }
                b'0'..=b'7' => {
                    // octal, up to three digits
                    let mut v: u32 = 0;
                    let mut n = 0;
                    while n < 3 && i < b.len() && (b'0'..=b'7').contains(&b[i]) {
                        v = v * 8 + u32::from(b[i] - b'0');
                        i += 1;
                        n += 1;
                    }
                    i -= 1;
                    out.push(u8::try_from(v & 0xff).unwrap_or(0));
                }
                c => out.push(c),
            }
        } else {
            out.push(b[i]);
        }
        i += 1;
    }
    Some(String::from_utf8_lossy(&out).into_owned())
}

/// Splits the argument list at top-level commas (not inside strings,
/// brackets, braces or `<path>` decorations).
fn split_args(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut depth = 0i32;
    let mut in_str = false;
    let mut esc = false;
    let mut in_fd = false;
    for c in s.chars() {
        if in_str {
            cur.push(c);
            if esc {
                esc = false;
            } else if c == '\\' {
                esc = true;
            } else if c == '"' {
                in_str = false;
            }
            continue;
        }
        if in_fd {
            cur.push(c);
            if c == '>' {
                in_fd = false;
            }
            continue;
        }
        match c {
            '"' => {
                in_str = true;
                cur.push(c);
            }
            '<' if cur.ends_with(|p: char| p.is_ascii_alphanumeric() || p == '_') => {
                in_fd = true;
                cur.push(c);
            }
            '[' | '{' | '(' => {
                depth += 1;
                cur.push(c);
            }
            ']' | '}' | ')' => {
                depth -= 1;
                cur.push(c);
            }
            ',' if depth == 0 => {
                out.push(cur.trim().to_string());
                cur.clear();
            }
            c => cur.push(c),
        }
    }
    if !cur.trim().is_empty() {
        out.push(cur.trim().to_string());
    }
    out
}

/// Parses `name(args) = ret`.
fn parse_call(pid: u32, text: &str) -> Option<Call> {
    let open = text.find('(')?;
    let name = &text[..open];
    if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
        return None;
    }
    // the return value follows the last ") = " (strings are escaped by strace,
    // but may still contain that sequence: the last one is the right one)
    let close = text.rfind(") = ").or_else(|| text.rfind(") ="))?;
    let args = split_args(&text[open + 1..close]);
    let ret = text[close + 2..].trim_start_matches('=').trim().to_string();
    Some(Call {
        pid,
        name: name.to_string(),
        args,
        ret,
    })
}

/// Reads the log line by line; call [`Parser::finish`] at the end.
#[derive(Default)]
pub struct Parser {
    pending: HashMap<u32, String>,
    cwd: HashMap<u32, String>,
    launched: bool,
    program: Option<String>,
    /// Programs the tool itself is known to start (e.g. `7z` starts `/usr/lib/7zip/7z`).
    helpers: Vec<String>,
    pub trace: Trace,
}

impl Parser {
    pub fn new(helpers: &[&str]) -> Self {
        Self {
            helpers: helpers.iter().map(|s| s.to_string()).collect(),
            ..Self::default()
        }
    }

    pub fn line(&mut self, line: &str) {
        let line = line.trim_end();
        let mut it = line.splitn(2, char::is_whitespace);
        let Some(pid) = it.next().and_then(|p| p.parse::<u32>().ok()) else {
            return;
        };
        let rest = it.next().unwrap_or("").trim_start();
        // the time stamp (-tt) comes next
        let rest = match rest.split_once(' ') {
            Some((t, r)) if t.contains(':') => r.trim_start(),
            _ => rest,
        };
        self.trace.lines += 1;
        if let Some(ev) = rest.strip_prefix("+++ ") {
            if let Some(sig) = ev.strip_prefix("killed by ") {
                let sig = sig.split_whitespace().next().unwrap_or("").to_string();
                self.trace.killed.push((pid, sig));
            }
            return;
        }
        if rest.starts_with("---") {
            return;
        }
        if let Some(head) = rest.strip_suffix("<unfinished ...>") {
            self.pending.insert(pid, head.trim_end().to_string());
            return;
        }
        let text = if let Some(r) = rest.strip_prefix("<... ") {
            // "<... execve resumed>) = 0"
            let Some((_, tail)) = r.split_once(" resumed>") else {
                return;
            };
            match self.pending.remove(&pid) {
                Some(head) => format!("{head}{tail}"),
                None => return,
            }
        } else {
            rest.to_string()
        };
        if let Some(call) = parse_call(pid, &text) {
            self.call(&call);
        }
    }

    fn cwd(&self, pid: u32) -> String {
        self.cwd
            .get(&pid)
            .cloned()
            .unwrap_or_else(|| OUT.to_string())
    }

    /// Resolves a path argument, with the folder argument before it if any.
    fn path(&self, pid: u32, dirfd: Option<&str>, arg: Option<&String>) -> Option<String> {
        let raw = arg.and_then(|a| unquote(a));
        let base = match dirfd {
            Some(d) => match fd_path(d) {
                Some(p) => p.to_string(),
                None if d.starts_with("AT_FDCWD") => self.cwd(pid),
                None => "/?".to_string(),
            },
            None => self.cwd(pid),
        };
        match raw {
            Some(p) if p.is_empty() => Some(base),
            Some(p) => Some(resolve(&base, &p)),
            // NULL path (utimensat on the descriptor itself)
            None => dirfd.and_then(fd_path).map(str::to_string),
        }
    }

    fn result(c: &Call) -> String {
        match c.errno() {
            Some(e) => e.to_string(),
            None if c.ok() => "ok".to_string(),
            None => c.ret.clone(),
        }
    }

    fn write(&mut self, c: &Call, path: Option<String>) {
        let Some(path) = path else { return };
        if under(&path, OUT) {
            self.trace.writes_inside += 1;
        } else if !harmless(&path) {
            let a = Access {
                pid: c.pid,
                syscall: c.name.clone(),
                path,
                result: Self::result(c),
            };
            keep(&mut self.trace.writes_outside, a, &mut self.trace.dropped);
        }
    }

    fn link(&mut self, c: &Call, target: Option<String>, path: Option<String>) {
        let (Some(target), Some(path)) = (target, path) else {
            return;
        };
        if !under(&target, OUT) {
            let l = Link {
                syscall: c.name.clone(),
                target,
                path,
                result: Self::result(c),
            };
            keep(&mut self.trace.links_out, l, &mut self.trace.dropped);
        }
    }

    fn call(&mut self, c: &Call) {
        let a = &c.args;
        let pid = c.pid;
        match c.name.as_str() {
            "execve" | "execveat" => {
                let (p, argv) = if c.name == "execve" {
                    (a.first(), a.get(1))
                } else {
                    (a.get(1), a.get(2))
                };
                let Some(path) = p.and_then(|p| unquote(p)) else {
                    return;
                };
                let path = resolve(&self.cwd(pid), &path);
                if !c.ok() {
                    // before the program itself runs, failures are the PATH
                    // search for it; after that, every attempt counts
                    if self.program.is_some() {
                        let x = Exec {
                            pid,
                            path,
                            argv: argv.cloned().unwrap_or_default(),
                            result: Self::result(c),
                        };
                        keep(&mut self.trace.execs, x, &mut self.trace.dropped);
                    }
                    return;
                }
                let expected = if !self.launched && path == LAUNCH {
                    self.launched = true;
                    true
                } else if self.launched && self.program.is_none() {
                    self.program = Some(path.clone());
                    true
                } else {
                    self.helpers.contains(&path)
                };
                if !expected {
                    let x = Exec {
                        pid,
                        path,
                        argv: argv.cloned().unwrap_or_default(),
                        result: "ok".into(),
                    };
                    keep(&mut self.trace.execs, x, &mut self.trace.dropped);
                }
            }
            "clone" | "clone3" | "fork" | "vfork" => {
                if let Ok(child) = c.ret.split('<').next().unwrap_or("").trim().parse::<u32>() {
                    let cwd = self.cwd(pid);
                    self.cwd.insert(child, cwd);
                }
            }
            "chdir" => {
                if c.ok()
                    && let Some(p) = self.path(pid, None, a.first())
                {
                    self.cwd.insert(pid, p);
                }
            }
            "fchdir" => {
                if c.ok()
                    && let Some(p) = a.first().and_then(|t| fd_path(t))
                {
                    self.cwd.insert(pid, p.to_string());
                }
            }
            "openat" | "openat2" | "open" | "creat" => {
                let (dirfd, path, flags) = match c.name.as_str() {
                    "openat" | "openat2" => (a.first().map(String::as_str), a.get(1), a.get(2)),
                    "open" => (None, a.first(), a.get(1)),
                    _ => (None, a.first(), None),
                };
                let writes = c.name == "creat"
                    || flags.is_some_and(|f| {
                        ["O_WRONLY", "O_RDWR", "O_CREAT", "O_TRUNC", "O_APPEND"]
                            .iter()
                            .any(|w| f.contains(w))
                    });
                if writes {
                    // the kernel's own answer (`= 3</real/path>`) follows
                    // every link; fall back to the path as asked for
                    let real = fd_path(&c.ret).filter(|p| p.starts_with('/'));
                    let p = match real {
                        Some(r) => Some(r.to_string()),
                        None => self.path(pid, dirfd, path),
                    };
                    let p = p.filter(|p| !(under(p, "/proc/self/fd") && real.is_none() && c.ok()));
                    self.write(c, p);
                }
            }
            "mkdir" | "rmdir" | "unlink" | "truncate" | "chmod" | "chown" | "lchown" | "mknod"
            | "setxattr" | "lsetxattr" | "removexattr" | "lremovexattr" | "utime" | "utimes" => {
                let p = self.path(pid, None, a.first());
                self.write(c, p);
            }
            "mkdirat" | "unlinkat" | "fchmodat" | "fchmodat2" | "fchownat" | "mknodat"
            | "utimensat" | "futimesat" => {
                let p = self.path(pid, a.first().map(String::as_str), a.get(1));
                self.write(c, p);
            }
            "rename" => {
                let old = self.path(pid, None, a.first());
                let new = self.path(pid, None, a.get(1));
                self.write(c, old);
                self.write(c, new);
            }
            "renameat" | "renameat2" => {
                let old = self.path(pid, a.first().map(String::as_str), a.get(1));
                let new = self.path(pid, a.get(2).map(String::as_str), a.get(3));
                self.write(c, old);
                self.write(c, new);
            }
            "symlink" | "symlinkat" => {
                let (target, path) = if c.name == "symlink" {
                    (a.first(), self.path(pid, None, a.get(1)))
                } else {
                    (
                        a.first(),
                        self.path(pid, a.get(1).map(String::as_str), a.get(2)),
                    )
                };
                let target = match (target.and_then(|t| unquote(t)), &path) {
                    (Some(t), Some(p)) => {
                        let parent = p.rsplit_once('/').map_or("/", |(d, _)| d);
                        Some(resolve(if parent.is_empty() { "/" } else { parent }, &t))
                    }
                    _ => None,
                };
                self.write(c, path.clone());
                self.link(c, target, path);
            }
            "link" | "linkat" => {
                let (target, path) = if c.name == "link" {
                    (
                        self.path(pid, None, a.first()),
                        self.path(pid, None, a.get(1)),
                    )
                } else {
                    (
                        self.path(pid, a.first().map(String::as_str), a.get(1)),
                        self.path(pid, a.get(2).map(String::as_str), a.get(3)),
                    )
                };
                self.write(c, path.clone());
                self.link(c, target, path);
            }
            "ftruncate" | "fchmod" | "fchown" | "fsetxattr" | "fremovexattr" => {
                let p = a.first().and_then(|t| fd_path(t)).map(str::to_string);
                self.write(c, p.filter(|p| p.starts_with('/')));
            }
            n if ODD_CALLS.contains(&n) => {
                let o = Odd {
                    syscall: c.name.clone(),
                    args: a.join(", ").chars().take(200).collect(),
                    result: Self::result(c),
                };
                keep(&mut self.trace.odd, o, &mut self.trace.dropped);
            }
            "socket" | "socketpair" => {
                let family = a.first().map(String::as_str).unwrap_or("");
                if family != "AF_UNIX" && family != "AF_LOCAL" && family.starts_with("AF_") {
                    let n = Net {
                        syscall: c.name.clone(),
                        detail: family.to_string(),
                        result: Self::result(c),
                    };
                    keep(&mut self.trace.net, n, &mut self.trace.dropped);
                }
            }
            "connect" | "sendto" | "sendmsg" | "bind" => {
                let all = a.join(", ");
                if let Some(addr) = inet_addr(&all) {
                    let n = Net {
                        syscall: c.name.clone(),
                        detail: addr,
                        result: Self::result(c),
                    };
                    keep(&mut self.trace.net, n, &mut self.trace.dropped);
                }
            }
            _ => {}
        }
    }

    pub fn finish(mut self) -> Trace {
        // a call still unfinished when the log ended: keep what it said
        let pending: Vec<(u32, String)> = self.pending.drain().collect();
        for (pid, head) in pending {
            if let Some(mut c) = parse_call(pid, &format!("{head}) = ?")) {
                c.ret = "?".into();
                self.call(&c);
            }
        }
        self.trace
    }
}

/// `sin_port=htons(53), sin_addr=inet_addr("1.2.3.4")` → `1.2.3.4:53`.
fn inet_addr(s: &str) -> Option<String> {
    let port = s
        .split_once("_port=htons(")
        .and_then(|(_, r)| r.split_once(')'))
        .map(|(p, _)| p.to_string());
    let addr = if let Some((_, r)) = s.split_once("inet_addr(\"") {
        r.split_once('"').map(|(a, _)| a.to_string())
    } else if let Some((_, r)) = s.split_once("inet_pton(AF_INET6, \"") {
        r.split_once('"').map(|(a, _)| format!("[{a}]"))
    } else if s.contains("sa_family=AF_INET") || s.contains("sa_family=AF_PACKET") {
        Some("an address".to_string())
    } else {
        None
    }?;
    Some(match port {
        Some(p) => format!("{addr}:{p}"),
        None => addr,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(log: &str, helpers: &[&str]) -> Trace {
        let mut p = Parser::new(helpers);
        for l in log.lines() {
            p.line(l);
        }
        p.finish()
    }

    #[test]
    fn paths() {
        assert_eq!(resolve("/sandbox/out", "../../home/x"), "/home/x");
        assert_eq!(resolve("/sandbox/out", "./a/./b"), "/sandbox/out/a/b");
        assert_eq!(resolve("/a", "/../../etc"), "/etc");
        assert!(under("/sandbox/out/x", OUT) && under(OUT, OUT));
        assert!(!under("/sandbox/outside", OUT));
        assert_eq!(unquote(r#""a\nb\x41\"""#).unwrap(), "a\nbA\"");
        assert_eq!(unquote(r#""abc"..."#).unwrap(), "abc");
        assert_eq!(unquote(r#""\303\244""#).unwrap(), "ä");
    }

    #[test]
    fn expected_programs_are_not_reported() {
        let log = r#"9     15:54:03.241045 execve("/opt/filia/launch", ["/opt/filia/launch", "7z", "x"], 0x7fff /* 5 vars */) = 0
9     15:54:03.244631 execve("/usr/local/sbin/7z", ["7z", "x"], 0x55 /* 5 vars */) = -1 ENOENT (No such file or directory)
9     15:54:03.244746 execve("/usr/bin/7z", ["7z", "x"], 0x55 /* 5 vars */) = 0
9     15:54:03.246251 execve("/usr/lib/7zip/7z", ["/usr/lib/7zip/7z", "x"], 0x56 /* 5 vars */) = 0
9     15:54:03.259231 openat(AT_FDCWD</sandbox/out>, "./ok.txt", O_WRONLY|O_CREAT|O_EXCL, 0666) = 4</sandbox/out/ok.txt>
9     15:54:03.260288 mkdir("./home", 0777) = 0
9     15:54:03.261253 exit_group(0)     = ?
9     15:54:03.261300 +++ exited with 0 +++"#;
        let t = parse(log, &["/usr/lib/7zip/7z"]);
        assert!(t.execs.is_empty(), "{:?}", t.execs);
        assert!(t.writes_outside.is_empty(), "{:?}", t.writes_outside);
        assert_eq!(t.writes_inside, 2);
        assert_eq!(t.lines, 8);
    }

    #[test]
    fn hostile_behaviour() {
        let log = r#"9     15:54:16.123870 execve("/opt/filia/launch", ["/opt/filia/launch", "sh", "-c", "x"], 0x7f /* 5 vars */) = 0
9     15:54:16.128855 execve("/usr/bin/sh", ["sh", "-c", "x"], 0x55 /* 5 vars */) = 0
9     15:54:16.132632 openat(AT_FDCWD</sandbox/out>, "/home/sandbox/.bashrc", O_WRONLY|O_CREAT|O_APPEND, 0666) = 3</home/sandbox/.bashrc>
9     15:54:16.132700 openat(AT_FDCWD</sandbox/out>, "../../etc/cron.d/x", O_WRONLY|O_CREAT|O_TRUNC, 0644) = -1 EACCES (Permission denied)
9     15:54:16.132800 openat(AT_FDCWD</sandbox/out>, "/dev/null", O_WRONLY|O_CREAT|O_TRUNC, 0666) = 3</dev/null>
9     15:54:16.132900 clone(child_stack=NULL, flags=CLONE_CHILD_CLEARTID|SIGCHLD, child_tidptr=0x7f) = 10
10    15:54:16.134584 execve("/usr/bin/getent", ["getent", "hosts", "example.com"], 0x55 /* 5 vars */ <unfinished ...>
10    15:54:16.134849 <... execve resumed>) = 0
10    15:54:16.137837 socket(AF_UNIX, SOCK_STREAM|SOCK_CLOEXEC|SOCK_NONBLOCK, 0) = 3<socket:[13682]>
10    15:54:16.139177 socket(AF_INET, SOCK_DGRAM|SOCK_CLOEXEC|SOCK_NONBLOCK, IPPROTO_IP) = 3<socket:[13684]>
10    15:54:16.139233 connect(3<socket:[13684]>, {sa_family=AF_INET, sin_port=htons(53), sin_addr=inet_addr("203.0.113.53")}, 16) = -1 ENETUNREACH (Network is unreachable)
10    15:54:16.140000 symlink("../../home/sandbox", "dir") = 0
10    15:54:16.140100 symlinkat("inner/file", AT_FDCWD</sandbox/out>, "ok") = 0
10    15:54:16.140200 linkat(AT_FDCWD</sandbox/out>, "/home/sandbox/.profile", AT_FDCWD</sandbox/out>, "p", 0) = 0
10    15:54:16.150000 +++ killed by SIGSEGV (core dumped) +++"#;
        let t = parse(log, &[]);
        assert_eq!(t.execs.len(), 1);
        assert_eq!(t.execs[0].path, "/usr/bin/getent");
        let w: Vec<(&str, &str)> = t
            .writes_outside
            .iter()
            .map(|a| (a.path.as_str(), a.result.as_str()))
            .collect();
        assert_eq!(
            w,
            [("/home/sandbox/.bashrc", "ok"), ("/etc/cron.d/x", "EACCES")]
        );
        assert_eq!(t.net.len(), 2, "{:?}", t.net);
        assert_eq!(t.net[1].detail, "203.0.113.53:53");
        assert_eq!(t.net[1].result, "ENETUNREACH");
        let l: Vec<(&str, &str)> = t
            .links_out
            .iter()
            .map(|l| (l.target.as_str(), l.path.as_str()))
            .collect();
        assert_eq!(
            l,
            [
                ("/home/sandbox", "/sandbox/out/dir"),
                ("/home/sandbox/.profile", "/sandbox/out/p")
            ]
        );
        assert_eq!(t.killed, [(10, "SIGSEGV".to_string())]);
    }

    #[test]
    fn failed_starts_odd_calls_and_real_paths() {
        let log = r#"9 15:00:00.000001 execve("/opt/filia/launch", [], 0x1 /* 1 var */) = 0
9 15:00:00.000002 execve("/usr/local/bin/tool", [], 0x1 /* 1 var */) = -1 ENOENT (No such file or directory)
9 15:00:00.000003 execve("/usr/bin/tool", [], 0x1 /* 1 var */) = 0
9 15:00:00.000004 execve("/usr/bin/curl", ["curl"], 0x1 /* 1 var */) = -1 ENOENT (No such file or directory)
9 15:00:00.000005 openat(AT_FDCWD</sandbox/out>, "d/s/x", O_WRONLY|O_CREAT, 0666) = 3</home/sandbox/.profile>
9 15:00:00.000006 openat2(AT_FDCWD</sandbox/out>, "/etc/x", {flags=O_WRONLY|O_CREAT, mode=0644}, 24) = -1 EACCES (Permission denied)
9 15:00:00.000007 memfd_create("x", MFD_CLOEXEC) = 4</memfd:x (deleted)>
9 15:00:00.000008 ftruncate(5</home/sandbox/.bashrc>, 0) = 0"#;
        let t = parse(log, &[]);
        assert_eq!(t.execs.len(), 1, "{:?}", t.execs);
        assert_eq!(t.execs[0].result, "ENOENT");
        let w: Vec<&str> = t.writes_outside.iter().map(|a| a.path.as_str()).collect();
        assert_eq!(
            w,
            ["/home/sandbox/.profile", "/etc/x", "/home/sandbox/.bashrc"]
        );
        assert_eq!(t.odd.len(), 1);
        assert_eq!(t.odd[0].syscall, "memfd_create");
    }

    #[test]
    fn working_folder_follows_chdir_and_children() {
        let log = r#"9 15:00:00.000001 execve("/opt/filia/launch", [], 0x1 /* 1 var */) = 0
9 15:00:00.000002 execve("/usr/bin/tool", [], 0x1 /* 1 var */) = 0
9 15:00:00.000003 chdir("sub") = 0
9 15:00:00.000004 clone3({flags=CLONE_VM, exit_signal=SIGCHLD}, 88) = 11
11 15:00:00.000005 mkdir("../../../x", 0777) = -1 EACCES (Permission denied)"#;
        let t = parse(log, &[]);
        assert_eq!(t.writes_outside.len(), 1);
        assert_eq!(t.writes_outside[0].path, "/x");
    }
}
