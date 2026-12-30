# SideRescue patch for apple-codesign-quick

Based on the library sources from crates.io version 0.1.0 of Dadoum/apple-crates at commit `91fad87099663252dec23e4b5332a8ca979986f4`.

`BundleSigningSettings::resource_hashes` supplies digests for read-only IPA resources. Bundle walking, resource rules, nested signatures and Mach-O signing use the upstream implementation. Staged files take precedence over archive data.
