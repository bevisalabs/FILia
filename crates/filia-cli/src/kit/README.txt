FILia kit @VERSION@

Everything for the machine that scans. No internet is needed, unless system packages
(QEMU, bubblewrap, ...) are still missing there.

1. Compare the SHA-256 of the kit file with the one `filia bundle prepare --kit` printed:

     sha256sum filia-kit-@VERSION@.tar

2. Unpack and start, as the user who will scan (not root):

     tar -xf filia-kit-@VERSION@.tar
     cd filia-kit-@VERSION@
     ./run.sh

   The first start checks the files, checks this machine, shows what it would change and asks
   before it uses sudo, then installs. If it asks you to log in again, do so and start it again.

3. Scan, and look at the result:

     ./run.sh /path/to/files
     ./run.sh --view

In this folder:
  run.sh          the steps above (./run.sh --help)
  filia           the program this bundle was made with
  filia.toml      the setup; your folders are given to run.sh, not written here
  @BUNDLE@
                  the installation bundle: sandbox images, models, the phone's sample files
  SHA256SUMS      checked by run.sh before it installs
  results/        made by run.sh: one result per scan

Disk: about three times the kit's size while installing. Afterwards the kit file and the
bundle file can be deleted.

Real malware: only on a dedicated physical machine, not in a VM.
