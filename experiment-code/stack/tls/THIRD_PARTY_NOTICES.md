# TLS third-party source notices

The reconstruction script fetches these pinned upstream projects:

| Component | Locked version/commit | Top-level license copy |
|---|---|---|
| OpenSSL | 3.2.1 | `licenses/OpenSSL-3.2.1-LICENSE.txt` (Apache-2.0) |
| liboqs | `f28cef1199553a71264269c86f0d13f90906e51f` | `licenses/liboqs-LICENSE.txt` (MIT; individual bundled modules may carry their own notices) |
| oqs-provider | `5fd81fb47a277d827d9a1a6ee27a12af5c1b1a6e` | `licenses/oqs-provider-LICENSE.txt` (MIT) |

The copied files are the unmodified top-level license texts from the locked
source trees used for measurement.  A public source archive must retain any
additional per-subdirectory notices shipped by liboqs; the build script's full
checkout preserves them.
