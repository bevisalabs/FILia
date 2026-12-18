//! FILia's eBPF sensor, user side (Linux only). Runs as root inside a
//! sandbox VM, loads `sensor.bpf.o` (bpf/sensor.bpf.c), follows the
//! processes of the program under test and prints one line per event on
//! stdout, in the line protocol of FILia's trace report:
//!
//! ```text
//! FILIA-SENSOR ready
//! SEQ NSECS PID UID COMM EVENT DETAILS... ret=N
//! FILIA-HB SEQ received=R kernel=K missing=M lost=L unreadable=U
//! FILIA-SENSOR end received=R kernel=K missing=M lost=L unreadable=U
//! ```
//!
//! A system call is printed once, at its exit, with its return value
//! (`ret=?` if it never returned). Every byte that comes from the guest's
//! programs (names, paths) is escaped as `\xNN` unless it is printable ASCII
//! other than space and backslash, so one event is always one line.
//! `missing` counts events the kernel numbered but that never arrived,
//! `lost` those the ring buffer had no room for, `unreadable` strings that
//! could not be read: any of them makes the trace incomplete.
//!
//! Usage: `filia-sensor --obj /opt/filia/sensor.bpf.o --uid 1000`

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("filia-sensor: the sandbox sensor runs inside Linux sandbox VMs only");
    std::process::exit(2);
}

#[cfg(target_os = "linux")]
fn main() {
    if let Err(e) = linux::run() {
        eprintln!("filia-sensor: {e}");
        std::process::exit(1);
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use aya::Ebpf;
    use aya::maps::{Array, MapData, RingBuf};
    use aya::programs::TracePoint;
    use std::collections::HashMap;
    use std::error::Error;
    use std::fmt::Write as _;
    use std::io::{BufWriter, Write};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, Instant};

    type Res<T> = Result<T, Box<dyn Error>>;

    /// The system calls the sensor reports (x86_64 numbers).
    const CALLS: &[(u32, &str)] = &[
        (2, "open"),
        (85, "creat"),
        (257, "openat"),
        (437, "openat2"),
        (87, "unlink"),
        (263, "unlinkat"),
        (90, "chmod"),
        (268, "fchmodat"),
        (88, "symlink"),
        (266, "symlinkat"),
        (86, "link"),
        (265, "linkat"),
        (82, "rename"),
        (264, "renameat"),
        (316, "renameat2"),
        (41, "socket"),
        (42, "connect"),
        (44, "sendto"),
        (49, "bind"),
        (50, "listen"),
        (10, "mprotect"),
        (9, "mmap"),
        (101, "ptrace"),
        (272, "unshare"),
        (308, "setns"),
        (165, "mount"),
        (166, "umount2"),
        (155, "pivot_root"),
        (321, "bpf"),
        (319, "memfd_create"),
        (175, "init_module"),
        (313, "finit_module"),
        (246, "kexec_load"),
        (425, "io_uring_setup"),
        (323, "userfaultfd"),
        (298, "perf_event_open"),
        (250, "keyctl"),
        (248, "add_key"),
        (310, "process_vm_readv"),
        (311, "process_vm_writev"),
        (105, "setuid"),
        (106, "setgid"),
        (113, "setreuid"),
        (117, "setresuid"),
        (126, "capset"),
        (157, "prctl"),
        (62, "kill"),
        (234, "tgkill"),
        (59, "execve"),
        (322, "execveat"),
        (56, "clone"),
        (435, "clone3"),
        (76, "truncate"),
        (161, "chroot"),
        (91, "fchmod"),
        (452, "fchmodat2"),
        (304, "open_by_handle_at"),
        (46, "sendmsg"),
        (307, "sendmmsg"),
        (428, "open_tree"),
        (429, "move_mount"),
        (430, "fsopen"),
        (431, "fsconfig"),
        (432, "fsmount"),
        (442, "mount_setattr"),
        (329, "pkey_mprotect"),
        (135, "personality"),
        (30, "shmat"),
        (114, "setregid"),
        (119, "setresgid"),
        (122, "setfsuid"),
        (123, "setfsgid"),
        (116, "setgroups"),
        (434, "pidfd_open"),
        (438, "pidfd_getfd"),
        (249, "request_key"),
        (176, "delete_module"),
        (320, "kexec_file_load"),
        (317, "seccomp"),
    ];

    const K_ENTER: u32 = 1;
    const K_EXIT: u32 = 2;
    const K_EXEC: u32 = 3;
    const K_FORK: u32 = 4;
    const K_PEXIT: u32 = 5;
    const K_SIGNAL: u32 = 6;
    const STR: usize = 256;
    /// Events taken from the ring buffer before the heartbeat and the stop
    /// signal are looked at again.
    const BATCH: usize = 4096;
    /// sizeof(struct event) in sensor.bpf.c
    const EVENT_SIZE: usize = 664;

    /// One event as the kernel side wrote it (struct event, little endian).
    #[derive(Clone)]
    struct Event {
        seq: u64,
        ts: u64,
        tgid: u32,
        uid: u32,
        kind: u32,
        nr: i64,
        ret: i64,
        args: [u64; 6],
        comm: Vec<u8>,
        s1: Option<Vec<u8>>,
        s2: Option<Vec<u8>>,
        sa: [u8; 28],
        tid: u32,
    }

    fn u32_at(b: &[u8], o: usize) -> u32 {
        u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
    }
    fn u64_at(b: &[u8], o: usize) -> u64 {
        let mut a = [0u8; 8];
        a.copy_from_slice(&b[o..o + 8]);
        u64::from_le_bytes(a)
    }
    fn cstr(b: &[u8]) -> Vec<u8> {
        b.iter().take_while(|&&c| c != 0).copied().collect()
    }
    /// A string read by the kernel side: None when it could not be read or
    /// there was none.
    fn kstr(b: &[u8], len_at: usize, at: usize) -> Option<Vec<u8>> {
        let len = u32_at(b, len_at) as i32;
        if len <= 0 {
            None
        } else {
            Some(cstr(&b[at..at + STR]))
        }
    }

    fn parse(b: &[u8]) -> Option<Event> {
        if b.len() < EVENT_SIZE {
            return None;
        }
        let mut args = [0u64; 6];
        for (i, a) in args.iter_mut().enumerate() {
            *a = u64_at(b, 48 + 8 * i);
        }
        let mut sa = [0u8; 28];
        sa.copy_from_slice(&b[632..660]);
        Some(Event {
            seq: u64_at(b, 0),
            ts: u64_at(b, 8),
            tgid: u32_at(b, 16),
            tid: u32_at(b, 20),
            uid: u32_at(b, 24),
            kind: u32_at(b, 28),
            nr: u64_at(b, 32) as i64,
            ret: u64_at(b, 40) as i64,
            args,
            comm: cstr(&b[96..112]),
            s1: kstr(b, 112, 120),
            s2: kstr(b, 116, 376),
            sa,
        })
    }

    /// Bytes from the guest, made safe for one line: printable ASCII except
    /// space and backslash as is, everything else as \xNN.
    fn esc(b: &[u8]) -> String {
        let mut s = String::with_capacity(b.len());
        for &c in b {
            if c.is_ascii_graphic() && c != b'\\' {
                s.push(c as char);
            } else {
                let _ = write!(s, "\\x{c:02x}");
            }
        }
        if s.is_empty() { "\\x00".into() } else { s }
    }
    fn path(p: &Option<Vec<u8>>) -> String {
        match p {
            Some(v) => esc(v),
            None => "?".into(),
        }
    }

    fn sockaddr(sa: &[u8; 28]) -> String {
        match u16::from_le_bytes([sa[0], sa[1]]) {
            2 => format!(
                "inet {}.{}.{}.{}:{}",
                sa[4],
                sa[5],
                sa[6],
                sa[7],
                u16::from_be_bytes([sa[2], sa[3]])
            ),
            10 => {
                let mut ip = String::new();
                for i in 0..8 {
                    let w = u16::from_be_bytes([sa[8 + 2 * i], sa[9 + 2 * i]]);
                    let _ = write!(ip, "{}{w:x}", if i > 0 { ":" } else { "" });
                }
                format!("inet6 [{ip}]:{}", u16::from_be_bytes([sa[2], sa[3]]))
            }
            1 => format!("unix {}", esc(&cstr(&sa[2..]))),
            f => format!("family {f}"),
        }
    }

    fn name(nr: i64) -> &'static str {
        CALLS
            .iter()
            .find(|(n, _)| *n as i64 == nr)
            .map(|(_, s)| *s)
            .unwrap_or("unknown")
    }

    /// EVENT DETAILS for a system call (enter arguments, strings from enter
    /// or, when unreadable there, from exit); None when it is not reported
    /// (e.g. chmod without set-id bits).
    fn describe(e: &Event, ret: Option<i64>) -> Option<String> {
        let a = &e.args;
        let s1 = path(&e.s1);
        let s2 = path(&e.s2);
        Some(match e.nr {
            2 => format!("open 0x{:x} {s1}", a[1]),
            85 => format!("open 0x241 {s1}"),
            257 => format!("open 0x{:x} {s1}", a[2]),
            437 => format!("open 0x{:x} {s1}", a[3]),
            87 | 263 => format!("unlink {s1}"),
            59 | 322 => {
                // a successful exec is reported by the exec tracepoint
                if ret.is_none_or(|r| r >= 0) {
                    return None;
                }
                format!("exec-failed {s1}")
            }
            76 => format!("truncate {s1}"),
            46 | 307 => {
                if e.sa == [0u8; 28] {
                    return None;
                }
                format!("sendmsg {}", sockaddr(&e.sa))
            }
            56 => format!("call clone-newns-0x{:x}", a[0]),
            435 => format!("call clone-newns-0x{:x}", a[2]),
            329 => format!("mprotect-exec 0x{:x} {}", a[0], a[1]),
            30 => "call shmat-exec".into(),
            101 | 157 | 321 | 250 | 135 => format!("call {}-{}", name(e.nr), a[0]),
            90 | 268 | 91 | 452 => {
                let mode = if e.nr == 90 || e.nr == 91 { a[1] } else { a[2] };
                if mode & 0o6000 == 0 {
                    return None;
                }
                format!("setid-mode 0{mode:o} {s1}")
            }
            88 | 266 => format!("symlink {s1} -> {s2}"),
            86 | 265 => format!("hardlink {s1} -> {s2}"),
            82 | 264 | 316 => format!("rename {s1} -> {s2}"),
            41 => format!("socket {} {}", a[0], a[1]),
            42 => format!("connect {}", sockaddr(&e.sa)),
            44 => {
                if a[4] == 0 {
                    return None;
                }
                format!("sendto {}", sockaddr(&e.sa))
            }
            49 => format!("bind {}", sockaddr(&e.sa)),
            50 => "listen".into(),
            10 => format!("mprotect-exec 0x{:x} {}", a[0], a[1]),
            9 => format!("mmap-anon-exec {}", a[1]),
            62 => format!("kill {} {}", a[0] as i64, a[1]),
            234 => format!("kill {} {}", a[1] as i64, a[2]),
            165 => format!("call mount {s1} <- {s2}"),
            n if !(0..512).contains(&n) => format!("call unknown-{n}"),
            n => format!("call {}", name(n)),
        })
    }

    /// The output. A write that fails is counted, never the end of the
    /// sensor (review A7): the count goes into the heartbeat and the end line.
    struct Out {
        w: BufWriter<Box<dyn Write>>,
        line: u64,
        errors: u64,
    }
    impl Out {
        fn put(&mut self, text: &str) {
            if self.w.write_all(text.as_bytes()).is_err() {
                self.errors += 1;
            }
        }
        fn event(&mut self, e: &Event, details: &str, ret: &str) {
            self.line += 1;
            let text = format!(
                "{} {} {} {} {} {details}{ret}\n",
                self.line,
                e.ts,
                e.tgid,
                e.uid,
                esc(&e.comm)
            );
            self.put(&text);
        }
        fn flush(&mut self) {
            if self.w.flush().is_err() {
                self.errors += 1;
            }
        }
    }

    /// The offset of FIELD in tracepoint EVENT ("sched/sched_process_fork"),
    /// from its format file (layouts moved between kernels).
    fn field_offset(event: &str, field: &str) -> Option<u32> {
        let f =
            std::fs::read_to_string(format!("/sys/kernel/tracing/events/{event}/format")).ok()?;
        f.lines()
            .find(|l| l.contains(&format!(" {field};")))
            .and_then(|l| l.split("offset:").nth(1))
            .and_then(|r| r.split(';').next())
            .and_then(|n| n.trim().parse().ok())
    }

    struct Counts {
        received: u64,
        max_seq: u64,
    }

    fn status(c: &Counts, counters: &Array<MapData, u64>, errors: u64) -> String {
        let get = |i: u32| counters.get(&i, 0).unwrap_or(0);
        let kernel = get(0);
        let missing = c.max_seq.saturating_sub(c.received);
        format!(
            "received={} kernel={kernel} missing={missing} lost={} unreadable={} untracked={} write_errors={errors} repeats={}",
            c.received,
            get(1),
            get(2),
            get(3),
            get(4)
        )
    }

    pub fn run() -> Res<()> {
        let mut obj = String::from("/opt/filia/sensor.bpf.o");
        let mut uid: u32 = 1000;
        let mut out_path: Option<String> = None;
        let mut ready_path: Option<String> = None;
        let mut it = std::env::args().skip(1);
        while let Some(a) = it.next() {
            match a.as_str() {
                "--obj" => obj = it.next().ok_or("--obj needs a path")?,
                "--uid" => uid = it.next().ok_or("--uid needs a number")?.parse()?,
                "--out" => out_path = Some(it.next().ok_or("--out needs a path")?),
                "--ready" => ready_path = Some(it.next().ok_or("--ready needs a path")?),
                _ => return Err(format!("unknown argument {a}").into()),
            }
        }

        let mut bpf = Ebpf::load_file(&obj)?;
        let off = |field| field_offset("sched/sched_process_fork", field);
        let (po, co) = match (off("parent_pid"), off("child_pid")) {
            (Some(p), Some(c)) => (p, c),
            _ => {
                return Err(
                    "sched_process_fork: parent_pid/child_pid not in the format file".into(),
                );
            }
        };
        let go = field_offset("sched/sched_process_exit", "group_dead").unwrap_or(0);
        {
            let mut cfg: Array<_, u32> = Array::try_from(bpf.map_mut("cfg").ok_or("no map cfg")?)?;
            cfg.set(0, &uid, 0)?;
            cfg.set(1, &po, 0)?;
            cfg.set(2, &co, 0)?;
            cfg.set(3, &go, 0)?;
        }
        {
            let mut want: Array<_, u8> =
                Array::try_from(bpf.map_mut("interesting").ok_or("no map interesting")?)?;
            for (nr, _) in CALLS {
                want.set(*nr, &1, 0)?;
            }
        }
        for (prog, cat, tp) in [
            ("process_exec", "sched", "sched_process_exec"),
            ("process_fork", "sched", "sched_process_fork"),
            ("process_exit", "sched", "sched_process_exit"),
            ("signal_deliver", "signal", "signal_deliver"),
            ("sys_enter", "raw_syscalls", "sys_enter"),
            ("sys_exit", "raw_syscalls", "sys_exit"),
        ] {
            let p: &mut TracePoint = bpf.program_mut(prog).ok_or("no program")?.try_into()?;
            p.load()?;
            p.attach(cat, tp)?;
        }
        let mut ring = RingBuf::try_from(bpf.take_map("events").ok_or("no map events")?)?;
        let counters: Array<MapData, u64> =
            Array::try_from(bpf.take_map("counters").ok_or("no map counters")?)?;

        let stop = Arc::new(AtomicBool::new(false));
        {
            let stop = stop.clone();
            ctrlc::set_handler(move || stop.store(true, Ordering::SeqCst))?;
        }

        // straight to the console (review A7: no file in between that can fill up)
        let sink: Box<dyn Write> = match &out_path {
            Some(p) => Box::new(std::fs::OpenOptions::new().append(true).open(p)?),
            None => Box::new(std::io::stdout()),
        };
        let mut out = Out {
            w: BufWriter::new(sink),
            line: 0,
            errors: 0,
        };
        out.put("FILIA-SENSOR ready\n");
        out.flush();
        if let Some(r) = &ready_path {
            std::fs::write(r, b"ready\n")?;
        }

        let mut pending: HashMap<u32, Event> = HashMap::new();
        let mut c = Counts {
            received: 0,
            max_seq: 0,
        };
        let mut beat = Instant::now();
        loop {
            let stopping = stop.load(Ordering::SeqCst);
            let mut any = false;
            // At most BATCH events per pass: under a constant stream (a browser
            // makes thousands of calls a second) the ring buffer never runs
            // empty, and the heartbeat and the stop signal must still come.
            // On stop, drain what is left, but for at most two seconds.
            let deadline = Instant::now() + Duration::from_secs(2);
            let mut taken = 0usize;
            while stopping || taken < BATCH {
                if stopping && Instant::now() > deadline {
                    break;
                }
                let Some(item) = ring.next() else { break };
                taken += 1;
                any = true;
                let Some(e) = parse(&item) else { continue };
                c.received += 1;
                c.max_seq = c.max_seq.max(e.seq);
                match e.kind {
                    K_ENTER => {
                        pending.insert(e.tid, e);
                    }
                    K_EXIT => {
                        let mut ev = pending.remove(&e.tid).unwrap_or_else(|| e.clone());
                        if ev.s1.is_none() {
                            ev.s1 = e.s1.clone();
                        }
                        if ev.s2.is_none() {
                            ev.s2 = e.s2.clone();
                        }
                        if ev.sa == [0u8; 28] {
                            ev.sa = e.sa;
                        }
                        if let Some(d) = describe(&ev, Some(e.ret)) {
                            out.event(&ev, &d, &format!(" ret={}", e.ret));
                        }
                    }
                    K_EXEC => out.event(&e, &format!("exec {}", path(&e.s1)), " ret=0"),
                    K_FORK => out.event(&e, &format!("fork {}", e.nr), ""),
                    K_PEXIT => out.event(&e, "exit", ""),
                    K_SIGNAL => {
                        // the program's own handler: not a crash (browsers do it on purpose)
                        let how = if e.ret > 1 { " handled" } else { "" };
                        out.event(&e, &format!("signal {}{how}", e.nr), "");
                    }
                    _ => {}
                }
            }
            if beat.elapsed() >= Duration::from_secs(1) {
                let line = format!(
                    "FILIA-HB {} {}\n",
                    out.line,
                    status(&c, &counters, out.errors)
                );
                out.put(&line);
                beat = Instant::now();
            }
            out.flush();
            if stopping {
                // calls that never returned (the process was killed in them)
                let mut rest: Vec<Event> = pending.drain().map(|(_, e)| e).collect();
                rest.sort_by_key(|e| e.seq);
                for ev in rest {
                    if let Some(d) = describe(&ev, None) {
                        out.event(&ev, &d, " ret=?");
                    }
                }
                let line = format!("FILIA-SENSOR end {}\n", status(&c, &counters, out.errors));
                out.put(&line);
                out.flush();
                return Ok(());
            }
            if !any {
                std::thread::sleep(Duration::from_millis(5));
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn escapes_everything_but_plain_ascii() {
            assert_eq!(
                esc(b"/tmp/a b\\c\n\x1b[31m"),
                "/tmp/a\\x20b\\x5cc\\x0a\\x1b[31m"
            );
            assert_eq!(esc(b""), "\\x00");
        }

        #[test]
        fn sockaddr_inet_and_unix() {
            let mut sa = [0u8; 28];
            sa[0] = 2;
            sa[2..4].copy_from_slice(&443u16.to_be_bytes());
            sa[4..8].copy_from_slice(&[8, 8, 8, 8]);
            assert_eq!(sockaddr(&sa), "inet 8.8.8.8:443");
            let mut un = [0u8; 28];
            un[0] = 1;
            un[2..7].copy_from_slice(b"/x\ny\0");
            assert_eq!(sockaddr(&un), "unix /x\\x0ay");
        }

        #[test]
        fn parses_an_event_and_describes_it() {
            let mut b = vec![0u8; EVENT_SIZE];
            b[0..8].copy_from_slice(&7u64.to_le_bytes());
            b[16..20].copy_from_slice(&42u32.to_le_bytes());
            b[24..28].copy_from_slice(&1000u32.to_le_bytes());
            b[28..32].copy_from_slice(&K_ENTER.to_le_bytes());
            b[32..40].copy_from_slice(&257i64.to_le_bytes());
            b[64..72].copy_from_slice(&0x241u64.to_le_bytes()); // args[2]: flags
            b[96..99].copy_from_slice(b"sh\0");
            b[112..116].copy_from_slice(&14i32.to_le_bytes());
            b[120..133].copy_from_slice(b"/etc/cron.d/x");
            let e = parse(&b).unwrap();
            assert_eq!(e.seq, 7);
            assert_eq!(e.tgid, 42);
            assert_eq!(describe(&e, Some(3)).unwrap(), "open 0x241 /etc/cron.d/x");
            // an unreadable string (length < 0) is "?"
            b[112..116].copy_from_slice(&(-14i32).to_le_bytes());
            assert_eq!(
                describe(&parse(&b).unwrap(), Some(3)).unwrap(),
                "open 0x241 ?"
            );
        }

        #[test]
        fn exec_only_when_it_failed_and_unknown_numbers() {
            let mut b = vec![0u8; EVENT_SIZE];
            b[32..40].copy_from_slice(&59i64.to_le_bytes());
            b[112..116].copy_from_slice(&8i32.to_le_bytes());
            b[120..127].copy_from_slice(b"/tmp/x\0");
            let e = parse(&b).unwrap();
            assert!(describe(&e, Some(0)).is_none());
            assert_eq!(describe(&e, Some(-13)).unwrap(), "exec-failed /tmp/x");
            b[32..40].copy_from_slice(&(0x4000_0000i64 + 2).to_le_bytes());
            assert!(
                describe(&parse(&b).unwrap(), None)
                    .unwrap()
                    .starts_with("call unknown-")
            );
        }

        #[test]
        fn chmod_without_setid_bits_is_not_reported() {
            let mut b = vec![0u8; EVENT_SIZE];
            b[32..40].copy_from_slice(&90i64.to_le_bytes());
            b[56..64].copy_from_slice(&0o644u64.to_le_bytes());
            assert!(describe(&parse(&b).unwrap(), Some(0)).is_none());
            b[56..64].copy_from_slice(&0o4755u64.to_le_bytes());
            assert!(
                describe(&parse(&b).unwrap(), Some(0))
                    .unwrap()
                    .starts_with("setid-mode 04755")
            );
        }
    }
}
