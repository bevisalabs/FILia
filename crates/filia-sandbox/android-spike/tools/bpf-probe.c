/* FILia Android spike A.2.7: can a root process load and attach a minimal BPF
 * tracepoint program (raw_syscalls/sys_enter) that counts events in a map?
 * Static binary, no libbpf. Exit 0 and "BPF OK n=<events>" on success. */
#include <linux/bpf.h>
#include <linux/perf_event.h>
#include <sys/syscall.h>
#include <sys/ioctl.h>
#include <unistd.h>
#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
static long sys_bpf(int cmd, union bpf_attr *a) { return syscall(__NR_bpf, cmd, a, sizeof(*a)); }
#define I(c,d,s,o,i) ((struct bpf_insn){c,d,s,o,i})
int main(void) {
  char buf[64] = {0}; const char *tp[] = {"/sys/kernel/tracing/events/raw_syscalls/sys_enter/id",
    "/sys/kernel/debug/tracing/events/raw_syscalls/sys_enter/id", 0};
  int id = -1;
  for (int k = 0; tp[k] && id < 0; k++) { int f = open(tp[k], O_RDONLY); if (f >= 0) { if (read(f, buf, 63) > 0) id = atoi(buf); close(f); } }
  if (id < 0) { printf("BPF FAIL tracepoint id: %s\n", strerror(errno)); return 2; }
  union bpf_attr a; memset(&a, 0, sizeof a);
  a.map_type = BPF_MAP_TYPE_ARRAY; a.key_size = 4; a.value_size = 8; a.max_entries = 1;
  int map = sys_bpf(BPF_MAP_CREATE, &a);
  if (map < 0) { printf("BPF FAIL map_create: %s\n", strerror(errno)); return 3; }
  struct bpf_insn p[] = {
    I(BPF_ST|BPF_MEM|BPF_W, BPF_REG_10, 0, -4, 0),          /* *(u32*)(fp-4) = 0 */
    I(BPF_ALU64|BPF_MOV|BPF_X, BPF_REG_2, BPF_REG_10, 0, 0),
    I(BPF_ALU64|BPF_ADD|BPF_K, BPF_REG_2, 0, 0, -4),
    I(BPF_LD|BPF_DW|BPF_IMM, BPF_REG_1, BPF_PSEUDO_MAP_FD, 0, map), I(0,0,0,0,0),
    I(BPF_JMP|BPF_CALL, 0, 0, 0, BPF_FUNC_map_lookup_elem),
    I(BPF_JMP|BPF_JEQ|BPF_K, BPF_REG_0, 0, 2, 0),
    I(BPF_ALU64|BPF_MOV|BPF_K, BPF_REG_1, 0, 0, 1),
    I(BPF_STX|BPF_ATOMIC|BPF_DW, BPF_REG_0, BPF_REG_1, 0, BPF_ADD),
    I(BPF_ALU64|BPF_MOV|BPF_K, BPF_REG_0, 0, 0, 0),
    I(BPF_JMP|BPF_EXIT, 0, 0, 0, 0) };
  static char log[65536];
  memset(&a, 0, sizeof a);
  a.prog_type = BPF_PROG_TYPE_TRACEPOINT; a.insns = (unsigned long)p; a.insn_cnt = sizeof p / sizeof p[0];
  a.license = (unsigned long)"GPL"; a.log_buf = (unsigned long)log; a.log_size = sizeof log; a.log_level = 1;
  int prog = sys_bpf(BPF_PROG_LOAD, &a);
  if (prog < 0) { printf("BPF FAIL prog_load: %s\n%s\n", strerror(errno), log); return 4; }
  struct perf_event_attr pe; memset(&pe, 0, sizeof pe);
  pe.type = PERF_TYPE_TRACEPOINT; pe.size = sizeof pe; pe.config = id; pe.sample_period = 1; pe.wakeup_events = 1;
  int ev = syscall(__NR_perf_event_open, &pe, -1, 0, -1, 0);
  if (ev < 0) { printf("BPF FAIL perf_event_open: %s\n", strerror(errno)); return 5; }
  if (ioctl(ev, PERF_EVENT_IOC_SET_BPF, prog) < 0) { printf("BPF FAIL set_bpf: %s\n", strerror(errno)); return 6; }
  ioctl(ev, PERF_EVENT_IOC_ENABLE, 0);
  sleep(1);
  unsigned int key = 0; unsigned long long val = 0;
  memset(&a, 0, sizeof a); a.map_fd = map; a.key = (unsigned long)&key; a.value = (unsigned long)&val;
  if (sys_bpf(BPF_MAP_LOOKUP_ELEM, &a) < 0) { printf("BPF FAIL lookup: %s\n", strerror(errno)); return 7; }
  printf("BPF OK n=%llu (raw_syscalls/sys_enter events in 1 s)\n", val);
  return 0;
}
