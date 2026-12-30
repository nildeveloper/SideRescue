# SideRescue patch for apple-codesign-quick

Based on the library sources from crates.io version 0.1.0 of Dadoum/apple-crates at commit `91fad87099663252dec23e4b5332a8ca979986f4`.

`BundleSigningSettings::resource_hashes` supplies digests for read-only IPA resources. Bundle walking, resource rules and nested signatures use the upstream implementation. Staged files take precedence over archive data.

`macho::can_add_code_signature` checks unsigned Mach-O headers before provisioning. The preflight and signer both reserve space for the signature command only before the first file-backed section, including when that section starts with zero bytes. Allocation also checks the end of `__LINKEDIT` against the command and slice boundaries.
