#!/usr/bin/env python3
"""phases.py DIR...: medians per phase of timing/bench.sh runs (run-one.sh FILIA_PHASES), the guest
steps (init's uptime stamps) and the viewers' times (exec events in the sensor trace).

Not a parser jail: it reads guest-written traces directly. Use it only on runs of harmless
test files (a timing tool, never part of a scan)."""
import sys, glob, statistics as st, re, os
ORDER=["vmlib","checks","disks","sink_ready","vm_start","vm_end","sink_side","analysis_reports",
       "results_listing","trace_report","scratch_report","net_report","end"]
for d in sys.argv[1:]:
    rows={}; guest={}; viewers={}
    for f in sorted(glob.glob(d+"/*.ph")):
        ph={}; g={}
        for line in open(f):
            p=line.split()
            if p[0].startswith("guest_"): g[p[0][6:]]=float(p[1])
            elif p[0]!="tool": ph[p[0]]=float(p[1])
        prev=ph.get("start")
        for k in ORDER:
            if k in ph:
                rows.setdefault(k,[]).append(ph[k]-prev); prev=ph[k]
        if "end" in ph: rows.setdefault("TOTAL",[]).append(ph["end"]-ph["start"])
        if "vm_end" in ph and "done" in g:
            vm=ph["vm_end"]-ph["vm_start"]
            guest.setdefault("qemu+kernel load+poweroff (vm wall - guest done)",[]).append(vm-g["done"])
            guest.setdefault("kernel boot to init",[]).append(g.get("boot",0))
            guest.setdefault("init: overlay, net, sample copy",[]).append(g["ready"]-g["boot"])
            guest.setdefault("sensor start",[]).append(g.get("sensor",g["ready"])-g["ready"])
            guest.setdefault("program(s) + results tar + sync",[]).append(g["done"]-g.get("sensor",g["ready"]))
        tr=f[:-3]+".trace"
        if os.path.exists(tr):
            ev=[]; last=None; pend=None
            for line in open(tr, errors="replace"):
                p=line.split(None,6)
                if len(p)>=7 and p[5]=="exec":
                    path=p[6].split()[0]
                    if path=="/usr/bin/timeout": pend=int(p[1])
                    elif pend is not None:
                        ev.append((pend, os.path.basename(path))); pend=None
                if len(p)>=2 and p[1].isdigit() and len(p[1])<16: last=max(last or 0,int(p[1]))
            ev=[e for e in ev if e[1]!="open-one"] or ev
            for i,(t,n) in enumerate(ev):
                e=ev[i+1][0] if i+1<len(ev) else last
                viewers.setdefault(n,[]).append((e-t)/1e9)
    print(f"== {d}  (n={len(rows.get('TOTAL',[]))})")
    for k in ORDER+["TOTAL"]:
        if k in rows: print(f"  {k:18s} {st.median(rows[k]):7.2f}  [{min(rows[k]):.2f}..{max(rows[k]):.2f}]")
    for k,v in guest.items(): print(f"  guest: {k:48s} {st.median(v):6.2f}")
    for k,v in viewers.items(): print(f"  viewer {k:22s} {st.median(v):6.2f} (n={len(v)})")
