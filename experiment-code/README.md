# Experiment code

From the repository root run:

~~~sh
python3 -B experiment-code/verify.py
python3 -B chapter7-patches/replay.py
~~~

The first command uses only Python's standard library (3.9+) and checks file hashes, numeric results and decoded wire measurements. It does not generate traffic. The second requires Git and applies patches to temporary copies for both roles, comparing the result byte-for-byte with the included source. No credentials, VM or network access are required for these checks.

## Live measurement: isolated AArch64 Linux lab only

Supply your own clean namespaces/VMs, interfaces and test credentials. The original target was Ubuntu 20.04 AArch64. Software versions are pinned in stack/tls/source-lock.json. /home/benchmark and example network addresses denote lab placeholders. Adapt and verify the paths and library identities in the new lab; do not disable checks to bypass prerequisites. Absolute timings need not match on different hardware.

* **Builds and credentials:** stack/tls/build-stack.sh, stack/tls/generate-test-pki.sh and the provider patch. Use a new build root: the script recreates build directories. The HQC target-level optimization correction is in primitives/.
* **Primitive timings:** speed_kem and speed_sig run on virtual CPU 0 for one second per operation, with 50-byte signature messages. The runner and microbenchmark-only KEM adapters are in primitives/. These additional backends were not installed in TLS or IKE.
* **TLS low load:** see tls/low-load/setup_netns.sh and run_tls_latin.py. Use --help for the three-build runner; provide the stack root, group, signature, fresh output directory and server address. tls/{algorithm-sweep,rtt,bandwidth}/ contain the cell engines and schedules. The C clients in tls/concurrency/ and tls/loss/ have different timing boundaries; do not substitute one for the other.
* **IKE:** stack/ike/build-role.sh builds each role from a separate clean strongSwan checkout at commit f79504994ae210904f5517abe195cccfa44843ba. The upstream release archive is not bundled. The role, byte-limit and fragment-path patches are in chapter7-patches/patches/. Use the pinned liboqs build, test PKI, swanctl/VICI, and two isolated endpoints. ike/ contains the serial, concurrent, RTT, bandwidth and loss measurement routines. Use fragmentation=yes on both peers as specified for the relevant campaign. Verify the initiator start/end probes before collecting data; CLI elapsed time is not the IKE establishment interval.
* **Chapter 7:** ike/placement/ contains case and wire-decoding code; ike/policy/ adapts the case implementation to the corrected library. experimental-data/ike-policy/cases.csv specifies roles, proposals, limits and outcomes. Fresh captures can be decoded in the lab; the public data are field-level exports, not the original packets.

To reproduce the three network plots, run plots/rtt.py, plots/bandwidth.py and plots/loss.py with Python, NumPy and Matplotlib. Set FIGURE_OUTPUT to a separate writable directory; source data are never overwritten. For the additional primitive backends, use run_extension.py for NTRU; run run_candidates.py with CANDIDATES=sntrup761 or CANDIDATES=FrodoKEM-640-AES in the corresponding directory. Use a disposable working copy when measuring.

The distribution does not contain the workstation-specific privileged controller, credential prompts, VM inventories or host traffic. Live collection requires provisioning and configuring the isolated endpoints; it is not unattended deployment software.

## Notices

Attributions to upstream component authors are retained. Third-party licenses remain applicable, including the strongSwan notices in chapter7-patches/patches/licenses/. LICENSE_STATUS.md records the status of original code and data. This packaging step assigns neither a new license nor a public identifier.
