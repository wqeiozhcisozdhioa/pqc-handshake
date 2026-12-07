# IPsec third-party source notices

The IPsec reconstruction starts from the frozen strongSwan source archive at
commit `f79504994ae210904f5517abe195cccfa44843ba` and adds separate
initiator/responder patches plus the bundled OQS plugin source.

| Component | Locked input | License material |
|---|---|---|
| strongSwan | `strongswan-f7950499.tar.gz` | `licenses/strongSwan-LICENSE.txt` and `licenses/strongSwan-COPYING.txt` |
| OQS strongSwan plugin source | `oqs-plugin-source.tar.gz` | File headers state GPL version 2 or later, consistent with the strongSwan distribution terms |
| liboqs runtime dependency | liboqs 0.15.0 artifacts identified by SHA-256 | MIT top-level license copied at `../tls/licenses/liboqs-LICENSE.txt`; a source redistribution must also retain the upstream per-module notices |

The copied strongSwan license files are unmodified files from the frozen
upstream archive. The reconstruction archive preserves the remaining
file-level copyright and special-license notices in the upstream tree.

This notice covers third-party inputs only. A public release must additionally
state the license selected by the authors for newly written runners, parsers,
documentation, and other original release-package material.
