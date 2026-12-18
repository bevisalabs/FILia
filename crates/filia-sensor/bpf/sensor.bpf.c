// SPDX-License-Identifier: MIT OR GPL-2.0-only
/*
 * FILia's eBPF sensor, kernel side. Loaded by filia-sensor (Rust, aya) as
 * root inside a sandbox VM; the program under test runs as an unprivileged
 * user and can neither see nor stop it.
 *
 * Which processes: those that exec as the configured uid (cfg[0]) and every
 * process forked from them, also after a change of uid (map "tracked").
 *
 * What: for the system calls marked in "interesting" (set by the loader),
 * one event at entry (arguments, strings read from the caller's memory)
 * and one at exit (the return value; the strings read again if they could
 * not be read at entry, when the page was not yet in memory). Plus exec
 * (the new program's path), fork, exit and the fatal signals.
 *
 * Integrity: every event takes a number from counters[0] before it is
 * written; an event that does not fit in the ring buffer counts in
 * counters[1], so the user side sees both the gap and the count. A string
 * that could not be read counts in counters[2].
 *
 * Kernel interface: the generic raw_syscalls tracepoints (stable layout:
 * id at 8, args at 16, ret at 16), sched_process_exec/fork/exit and
 * signal_deliver. Offsets that changed between kernels (fork) come from the
 * loader (cfg[1], cfg[2]), which reads them from the tracepoint's format
 * file. No vmlinux.h, no CO-RE needed.
 *
 * The licence string must be GPL-compatible: reading user memory
 * (bpf_probe_read_user_str) is a GPL-only helper. FILia's own code, dual
 * licensed MIT or GPL-2.0 for that reason.
 */
#include <linux/bpf.h>
#include <linux/types.h>
#include <bpf/bpf_helpers.h>

char LICENSE[] SEC("license") = "Dual MIT/GPL";

#define STR 256
#define NR_MAX 512

enum kind { K_ENTER = 1, K_EXIT = 2, K_EXEC = 3, K_FORK = 4, K_PEXIT = 5, K_SIGNAL = 6 };

struct event {
	__u64 seq;
	__u64 ts;
	__u32 tgid;
	__u32 tid;
	__u32 uid;
	__u32 kind;
	__s64 nr;          /* system call number; exec: 0; fork: child tgid; signal: signal */
	__s64 ret;         /* exit: return value */
	__u64 args[6];
	char comm[16];
	__s32 s1len;       /* bytes read (with the NUL), or < 0: could not be read; 0: none */
	__s32 s2len;
	char s1[STR];
	char s2[STR];
	__u8 sa[28];       /* sockaddr (connect, bind, sendto): enough for IPv6 */
	__u8 pad[4];
};

struct pending {
	__u64 args[6];
	__s64 nr;
	__u32 strfail;     /* strings could not be read at entry: try again at exit */
	__u32 pad;
};

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 32 << 20);
} events SEC(".maps");

/* read-only opens already reported, per process and path (LRU): a program
 * that opens the same file thousands of times (Chromium and a missing
 * /etc/localtime) must not flood the buffer; repeats count in counters[4] */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 16384);
	__type(key, __u64);
	__type(value, __u8);
} seen_open SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 65536);
	__type(key, __u32);
	__type(value, __u8);
} tracked SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 65536);
	__type(key, __u32);
	__type(value, struct pending);
} pend SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, NR_MAX);
	__type(key, __u32);
	__type(value, __u8);
} interesting SEC(".maps");

/* cfg[0] uid to follow; cfg[1] fork: offset of parent_pid; cfg[2] fork:
 * offset of child_pid; cfg[3] exit: offset of group_dead */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 4);
	__type(key, __u32);
	__type(value, __u32);
} cfg SEC(".maps");

/* counters[0] sequence; [1] events lost (ring buffer full); [2] strings not
 * readable; [3] processes that could not be tracked (map full); [4] repeated
 * read-only opens not reported again */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 8);
	__type(key, __u32);
	__type(value, __u64);
} counters SEC(".maps");

static __always_inline __u32 cfgv(__u32 i)
{
	__u32 *v = bpf_map_lookup_elem(&cfg, &i);
	return v ? *v : 0;
}

static __always_inline void count(__u32 i)
{
	__u64 *v = bpf_map_lookup_elem(&counters, &i);
	if (v)
		__sync_fetch_and_add(v, 1);
}

/* reserve an event with its number; a full ring buffer counts as lost */
static __always_inline struct event *new_event(__u32 kind)
{
	__u32 i = 0;
	__u64 *s = bpf_map_lookup_elem(&counters, &i);
	if (!s)
		return 0;
	__u64 seq = __sync_fetch_and_add(s, 1) + 1;
	struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e) {
		count(1);
		return 0;
	}
	__u64 pt = bpf_get_current_pid_tgid();
	e->seq = seq;
	e->ts = bpf_ktime_get_ns();
	e->tgid = pt >> 32;
	e->tid = (__u32)pt;
	e->uid = (__u32)bpf_get_current_uid_gid();
	e->kind = kind;
	e->nr = 0;
	e->ret = 0;
	e->s1len = 0;
	e->s2len = 0;
	e->s1[0] = 0;
	e->s2[0] = 0;
	__builtin_memset(e->sa, 0, sizeof(e->sa));
	bpf_get_current_comm(e->comm, sizeof(e->comm));
	return e;
}

static __always_inline int is_tracked(void)
{
	__u32 tgid = bpf_get_current_pid_tgid() >> 32;
	return bpf_map_lookup_elem(&tracked, &tgid) != 0;
}

/* which arguments are strings or a sockaddr, per x86_64 system call */
static __always_inline void strings_of(__s64 nr, __u64 *a, __u64 *p1, __u64 *p2, __u64 *sa, __u32 *salen)
{
	*p1 = 0; *p2 = 0; *sa = 0; *salen = 0;
	switch (nr) {
	case 59:  /* execve: the path even when it fails */ case 76: /* truncate */ case 161: /* chroot */
	case 430: /* fsopen: the file system type */
		*p1 = a[0]; break;
	case 322: /* execveat */ case 452: /* fchmodat2 */ case 428: /* open_tree */
		*p1 = a[1]; break;
	case 429: /* move_mount: from, to */
		*p1 = a[3]; *p2 = a[1]; break;
	case 2:   /* open */   case 85: /* creat */  case 87: /* unlink */ case 90: /* chmod */
	case 319: /* memfd_create */
		*p1 = a[0]; break;
	case 257: /* openat */ case 437: /* openat2 */ case 263: /* unlinkat */ case 268: /* fchmodat */
		*p1 = a[1]; break;
	case 88:  /* symlink: target, linkpath */
		*p1 = a[1]; *p2 = a[0]; break;
	case 266: /* symlinkat: target, newdirfd, linkpath */
		*p1 = a[2]; *p2 = a[0]; break;
	case 86:  /* link: old, new */
		*p1 = a[1]; *p2 = a[0]; break;
	case 265: /* linkat: olddirfd, old, newdirfd, new */
		*p1 = a[3]; *p2 = a[1]; break;
	case 82:  /* rename: old, new */
		*p1 = a[0]; *p2 = a[1]; break;
	case 264: /* renameat */ case 316: /* renameat2 */
		*p1 = a[1]; *p2 = a[3]; break;
	case 165: /* mount: source, target */
		*p1 = a[1]; *p2 = a[0]; break;
	case 42:  /* connect */ case 49: /* bind */
		*sa = a[1]; *salen = a[2]; break;
	case 44:  /* sendto: ..., dest_addr, addrlen */
		*sa = a[4]; *salen = a[5]; break;
	case 46:  /* sendmsg, sendmmsg: msg_name and msg_namelen at the start of the msghdr */
	case 307: {
		__u64 hdr[2] = {};
		if (a[1] && bpf_probe_read_user(hdr, sizeof(hdr), (void *)a[1]) == 0) {
			*sa = hdr[0]; *salen = (__u32)hdr[1];
		}
		break;
	}
	}
}

static __always_inline __u32 read_strings(struct event *e, __u64 *a, __s64 nr)
{
	__u64 p1, p2, sa;
	__u32 salen, fail = 0;
	strings_of(nr, a, &p1, &p2, &sa, &salen);
	if (p1) {
		e->s1len = bpf_probe_read_user_str(e->s1, STR, (void *)p1);
		if (e->s1len < 0) { fail = 1; e->s1[0] = 0; }
	}
	if (p2) {
		e->s2len = bpf_probe_read_user_str(e->s2, STR, (void *)p2);
		if (e->s2len < 0) { fail = 1; e->s2[0] = 0; }
	}
	/* only as many bytes as the caller gave: a short sockaddr at the end of
	 * a page must not make the read fail */
	if (sa && salen) {
		if (salen > sizeof(e->sa))
			salen = sizeof(e->sa);
		salen &= 31;
		if (salen && bpf_probe_read_user(e->sa, salen, (void *)sa) < 0)
			fail = 1;
	}
	return fail;
}

SEC("tracepoint/raw_syscalls/sys_enter")
int sys_enter(void *ctx)
{
	if (!is_tracked())
		return 0;
	__s64 nr = 0;
	bpf_probe_read_kernel(&nr, sizeof(nr), ctx + 8);
	struct pending p = {};
	bpf_probe_read_kernel(p.args, sizeof(p.args), ctx + 16);
	p.nr = nr;
	/* a number outside the x86_64 table (x32, an unknown call) is reported,
	 * never dropped: the guest runs with ia32_emulation=0 */
	if (nr < 0 || nr >= NR_MAX)
		goto emit;
	__u32 k = nr;
	__u8 *want = bpf_map_lookup_elem(&interesting, &k);
	if (!want || !*want)
		return 0;
	/* opens: read-only ones only where they matter (review A7: library
	 * loads must not flood the buffer); writes always */
	if (nr == 2 || nr == 257 || nr == 437) {
		__u64 fl = nr == 2 ? p.args[1] : p.args[2];
		const char *path = (const char *)(nr == 2 ? p.args[0] : p.args[1]);
		if (nr == 437) {           /* openat2: flags in struct open_how */
			fl = 0;
			bpf_probe_read_user(&fl, sizeof(fl), (void *)p.args[2]);
			p.args[3] = fl;        /* the user side prints it from here */
		}
		if (!(fl & 3) && !(fl & 0x40) && !(fl & 0x200)) {
			char b[48] = {};
			int n = bpf_probe_read_user_str(b, sizeof(b), path);
			/* the same read-only open by the same process: once */
			if (n > 1) {
				__u64 h = 1469598103934665603ULL;
				for (int i = 0; i < 48; i++) {
					if (!b[i])
						break;
					h = (h ^ (__u8)b[i]) * 1099511628211ULL;
				}
				__u64 key = h ^ ((__u64)(bpf_get_current_pid_tgid() >> 32) << 20);
				if (bpf_map_lookup_elem(&seen_open, &key)) {
					count(4);
					return 0;
				}
				__u8 one = 1;
				bpf_map_update_elem(&seen_open, &key, &one, BPF_ANY);
			}
			if (n > 1 && b[0] == '/' &&
			    !(b[1] == 'e' && b[2] == 't' && b[3] == 'c' && b[4] == '/') &&
			    !(b[1] == 'p' && b[2] == 'r' && b[3] == 'o' && b[4] == 'c') &&
			    !(b[1] == 'r' && b[2] == 'o' && b[3] == 'o' && b[4] == 't') &&
			    !(b[1] == 'h' && b[2] == 'o' && b[3] == 'm' && b[4] == 'e') &&
			    !(b[1] == 's' && b[2] == 'y' && b[3] == 's') &&
			    !(b[1] == 'd' && b[2] == 'e' && b[3] == 'v') &&
			    !(b[1] == 'r' && b[2] == 'u' && b[3] == 'n') &&
			    !(b[1] == 'o' && b[2] == 'p' && b[3] == 't' && b[5] == 'f') &&
			    !(b[1] == '/' || b[1] == '.'))
				return 0;      /* e.g. /usr/lib/...: not reported */
		}
	}
	/* new namespaces only (glibc uses clone3 for every thread) */
	if (nr == 56 && !(p.args[0] & 0x7E020080ULL))
		return 0;
	if (nr == 435) {
		__u64 fl = 0;
		bpf_probe_read_user(&fl, sizeof(fl), (void *)p.args[0]);
		if (!(fl & 0x7E020080ULL))
			return 0;
		p.args[2] = fl;
	}
	/* pkey_mprotect with PROT_EXEC; shmat with SHM_EXEC */
	if (nr == 329 && !(p.args[2] & 4))
		return 0;
	if (nr == 30 && !(p.args[2] & 0100000))
		return 0;
	/* executable memory only: mprotect with PROT_EXEC, anonymous mmap with PROT_EXEC */
	if (nr == 10 && !(p.args[2] & 4))
		return 0;
	if (nr == 9 && !((p.args[2] & 4) && (p.args[3] & 0x20)))
		return 0;
	/* signals to other processes, not the null signal */
	if (nr == 62 && p.args[1] == 0)
		return 0;
emit:;
	struct event *e = new_event(K_ENTER);
	if (!e)
		return 0;
	e->nr = nr;
	__builtin_memcpy(e->args, p.args, sizeof(p.args));
	p.strfail = read_strings(e, p.args, nr);
	bpf_ringbuf_submit(e, 0);
	__u32 tid = (__u32)bpf_get_current_pid_tgid();
	bpf_map_update_elem(&pend, &tid, &p, BPF_ANY);
	return 0;
}

SEC("tracepoint/raw_syscalls/sys_exit")
int sys_exit(void *ctx)
{
	__u32 tid = (__u32)bpf_get_current_pid_tgid();
	struct pending *p = bpf_map_lookup_elem(&pend, &tid);
	if (!p)
		return 0;
	struct event *e = new_event(K_EXIT);
	if (e) {
		e->nr = p->nr;
		bpf_probe_read_kernel(&e->ret, sizeof(e->ret), ctx + 16);
		__builtin_memcpy(e->args, p->args, sizeof(p->args));
		/* the second chance: after the call the kernel has touched the pages */
		if (p->strfail && read_strings(e, p->args, p->nr))
			count(2);
		bpf_ringbuf_submit(e, 0);
	}
	bpf_map_delete_elem(&pend, &tid);
	return 0;
}

SEC("tracepoint/sched/sched_process_exec")
int process_exec(void *ctx)
{
	__u32 uid = (__u32)bpf_get_current_uid_gid();
	__u32 tgid = bpf_get_current_pid_tgid() >> 32;
	if (uid == cfgv(0)) {
		__u8 one = 1;
		if (bpf_map_update_elem(&tracked, &tgid, &one, BPF_ANY))
			count(3);
	}
	if (!is_tracked())
		return 0;
	struct event *e = new_event(K_EXEC);
	if (!e)
		return 0;
	__u32 loc = 0;
	bpf_probe_read_kernel(&loc, sizeof(loc), ctx + 8);   /* __data_loc filename */
	e->s1len = bpf_probe_read_kernel_str(e->s1, STR, ctx + (loc & 0xffff));
	if (e->s1len < 0) { e->s1[0] = 0; count(2); }
	bpf_ringbuf_submit(e, 0);
	return 0;
}

SEC("tracepoint/sched/sched_process_fork")
int process_fork(void *ctx)
{
	__s32 parent = 0, child = 0;
	__u32 po = cfgv(1), co = cfgv(2);
	if (!po || !co || po > 64 || co > 64)
		return 0;
	bpf_probe_read_kernel(&parent, sizeof(parent), ctx + po);
	bpf_probe_read_kernel(&child, sizeof(child), ctx + co);
	__u32 pk = parent;
	if (!bpf_map_lookup_elem(&tracked, &pk))
		return 0;
	__u32 ck = child;
	__u8 one = 1;
	if (bpf_map_update_elem(&tracked, &ck, &one, BPF_ANY))
		count(3);
	struct event *e = new_event(K_FORK);
	if (e) {
		e->nr = child;
		bpf_ringbuf_submit(e, 0);
	}
	return 0;
}

SEC("tracepoint/sched/sched_process_exit")
int process_exit(void *ctx)
{
	__u64 pt = bpf_get_current_pid_tgid();
	__u32 tgid = pt >> 32, tid = (__u32)pt;
	bpf_map_delete_elem(&pend, &tid);
	/* a thread: its own entry (the fork tracepoint added it) goes */
	if (tid != tgid) {
		bpf_map_delete_elem(&tracked, &tid);
		return 0;
	}
	if (!bpf_map_lookup_elem(&tracked, &tgid))
		return 0;
	/* the leader: only when the whole group is gone (review A8: a leader
	 * that exits while its threads run must not untrack them) */
	__u8 dead = 1;
	__u32 go = cfgv(3);
	if (go && go < 64)
		bpf_probe_read_kernel(&dead, sizeof(dead), ctx + go);
	if (!dead)
		return 0;
	struct event *e = new_event(K_PEXIT);
	if (e)
		bpf_ringbuf_submit(e, 0);
	bpf_map_delete_elem(&tracked, &tgid);
	return 0;
}

SEC("tracepoint/signal/signal_deliver")
int signal_deliver(void *ctx)
{
	if (!is_tracked())
		return 0;
	__s32 sig = 0;
	bpf_probe_read_kernel(&sig, sizeof(sig), ctx + 8);
	/* the fatal ones: SEGV, ABRT, BUS, ILL, FPE, SYS */
	if (sig != 11 && sig != 6 && sig != 7 && sig != 4 && sig != 8 && sig != 31)
		return 0;
	struct event *e = new_event(K_SIGNAL);
	if (e) {
		e->nr = sig;
		/* sa_handler: 0 default (the process dies), 1 ignored, else the
		 * program handles it itself (browsers do, on purpose) */
		bpf_probe_read_kernel(&e->ret, sizeof(e->ret), ctx + 24);
		bpf_ringbuf_submit(e, 0);
	}
	return 0;
}
