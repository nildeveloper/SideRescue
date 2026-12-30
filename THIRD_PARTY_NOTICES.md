# Third-party notices

SideRescue's own source code is licensed under the MIT License (see [LICENSE](LICENSE)).
Third-party components retain their respective licenses.

- [isideload 0.6.0](https://github.com/nab138/isideload): MIT; the vendored
  source, original license and local modifications are in `vendor/isideload/`.
- [idevice 0.1.68](https://github.com/jkcoxson/idevice): MIT.
- [apple-codesign-quick 0.1.0](https://crates.io/crates/apple-codesign-quick/0.1.0):
  LGPL-2.1-or-later, from [Dadoum/apple-crates](https://github.com/Dadoum/apple-crates)
  (crate provenance: commit `91fad87099663252dec23e4b5332a8ca979986f4`).
  SideRescue statically links the library. The source, license and local patch
  are in `vendor/apple-codesign-quick/`. A copy of the LGPL version 2.1 is in
  [licenses/LGPL-2.1.txt](licenses/LGPL-2.1.txt).

The release distribution includes `LICENSES.txt` with dependency license
metadata and available copyright/license notices, and a matching
`siderescue-source.tar.gz` archive containing the application, vendored
dependency sources, lockfile and build scripts. See those materials for the
remaining Rust dependencies. The MIT license does not replace their licenses.

## Rebuild and relink

For official static binary distribution, publish the corresponding source
archive alongside the binary archive and checksums. Extract the source
archive and follow the build prerequisites in README. Run:

```sh
CARGO_NET_OFFLINE=true sh scripts/build.sh
```

To modify the LGPL library, edit `vendor/apple-codesign-quick/` and run
`CARGO_NET_OFFLINE=true sh scripts/build.sh` again. The existing Cargo patch
links the modified library into the executable. Users may modify the linked
library and reverse engineer the application for debugging such modifications
as permitted by the LGPL.

The bundled Apple trust anchors are public certificates. SideRescue is not
affiliated with Apple.
