# Security policy

FILia opens hostile files on purpose. A weakness in FILia itself is a security problem, for
example:

* a way out of the VM sandbox or the container sandbox (a guest reaching the host, another VM,
  the caller's files or the network), or a jail layer that does not hold (docs/ANALYSIS-HOST.md
  section 6);
* a scan, `inspect`, `serve` or `export` that writes into a scanned folder, modifies a scanned
  file or makes a network connection (AGENTS.md rules 1 and 7);
* a file, file name or sandbox output that runs commands on the host, escapes the terminal or
  the web page, or reaches a shell;
* the web server answering other hosts, without its token, or writing outside its work folder.

**Report these privately**, not in a public issue: use GitHub's
[private vulnerability reporting](https://github.com/bevisalabs/FILia/security/advisories/new)
(Security → Advisories → "Report a vulnerability"). Include the FILia version (`filia --version`),
the host (distribution, kernel, nested or bare metal), the steps, and a reproduction made of
harmless or synthetic files. Do not attach live malware; if a real sample is needed, give its
SHA-256 and a public source, and we will ask for more privately.

We answer within a week, agree on a fix and a disclosure date with you, and credit you unless
you prefer otherwise. FILia is early, experimental software: only the latest release and `dev`
receive fixes.

A detection that FILia misses, or a false alarm, is not a security problem: open a normal issue
([README, "Tell us what FILia misses"](README.md#tell-us-what-filia-misses)).
