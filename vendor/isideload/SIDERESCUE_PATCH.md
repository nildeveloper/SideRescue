# Local compatibility patch

Source: crates.io `isideload 0.6.0`, upstream git `a0742ec2dd9c705123a5bd9a0760a901b7be1b8d`, https://github.com/nab138/isideload (MIT). The released crate has unconditional `idevice` imports despite an optional `install` dependency. The local copy gates these imports, the corresponding error variant, and `util::device` behind `install`. SideRescue uses its own pinned Lockdown transport. Keep the upstream license with this vendored code.

SideRescue adds a `DeveloperSession::session_parts` accessor for the local Xcode-scoped session cache. Keep the returned credentials in private storage and out of logs and frontend responses.

The native Anisette client bounds HTTP requests and WebSocket provisioning, and treats end of stream as an error. The local `SignOptions` lets the caller pass a validated certificate identity and explicitly opt in to embedding its private key for compatible apps. `sign_app` returns the certificate it used so SideRescue can verify each embedded profile. Reapply these patches and run the SideRescue tests when updating the vendored crate. Roll back the signing changes together with the SideRescue callers of the local signing API.

`SignOptions::resource_hashes` forwards digests for read-only IPA resources to the vendored bundle signer.

`SignOptions::extension_requests` carries the original extension entitlements keyed by the final bundle IDs. Both independent and shared provisioning use `entitlements::for_extension`. Dedicated signing rules for LiveContainer and LiveProcess retain their shared keychain groups.
