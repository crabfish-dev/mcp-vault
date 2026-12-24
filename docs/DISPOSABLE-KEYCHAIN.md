# Explicit-target macOS Keychain test (experimental, synthetic-only)

This adapter does not replace the default macOS keyring backend. No real provider key/token can be imported through it. It is an acceptance instrument, not production enrollment authorization. Linux tests exercise the logic with a fake native backend; native ABI, OS lock, ACL and isolation must be independently tested on macOS.

## Preparation
Use a dedicated isolated test identity/process and a fresh private directory. Do not use an existing vault or login/System keychain. Have the authorized local reviewer create a new file-based keychain within that directory named exactly `disposable.keychain-db`, using macOS Keychain Access (or a reviewed native fixture helper). Password entered privately through the OS UI, not in command arguments, environment, logs, or a shared stream. Do not change the global default or search list; if creation would modify any established keychain configuration, abort. Confirm the exact file is a nonsymlink regular file, owner-only 0600, with one hard link. The provider never creates, unlocks, deletes or changes search lists. Explicitly unlock the disposable file using approved local OS controls before initialization.

```sh
python -m vault.cli --directory "$FRESH_PRIVATE_STATE" --key-provider macos-disposable-keychain init
python -m vault.cli --directory "$FRESH_PRIVATE_STATE" --key-provider macos-disposable-keychain serve --host 127.0.0.1 --port 8785
```
Use a free port, synthetic fixture only, private owner token (do not print in shared session). Use the normal synthetic approval/execute flow; the fixed provider uses the same model but an independent provider identity in vault metadata. No migration/fallback.

## Review criteria
- On an isolated Mac, prove the exact new file contains the generated generic-password item, not the default or another keychain. Compare targeted lookups without exporting key bytes. Native `SecKeychainGetPath` must match the requested file.
- Confirm synthetic request execution, separate-process restart, and deny after explicitly locking that disposable file. Both a running broker's next claim and restart must fail closed, with no fallback file or unlock prompt. After explicit owner unlock, repeat approved synthetic request test, then STOP; new claims must remain denied after restart.
- ACL: with a distinct authorized test process/identity, demonstrate inaccessible item/Keychain and failed broker claim, without bypassing OS ACLs or broadening existing ACLs. Use UI evidence only; no key material. If process isolation/ACL cannot be demonstrated, say unproven.
- Retire only the new disposable artifact and test data by approved local cleanup. No actual provider call or production credentials.

The native API uses an explicit non-null keychain reference for both find and create, checks lock state before and after access, and disables automatic interaction for the duration of the in-process operation (serialized in dedicated broker, restored afterward). Legacy file Keychain APIs are not TEE. Lock state can change immediately after a successful read; the claim boundary does not cancel already claimed actions, erase Python memory, or defeat same-user compromise. The default keyring backend and this experimental test backend are different; passing here does not validate default keyring's Keychain selection, lock or ACL. A production-bound explicit-target backend needs separate design review, trusted isolated process identity, actual Mac acceptance and explicit authorization.

Apple API references: [SecKeychainOpen](https://developer.apple.com/documentation/security/seckeychainopen(_:_:)), [SecKeychainGetStatus](https://developer.apple.com/documentation/security/seckeychaingetstatus(_:_:)), [SecKeychainFindGenericPassword](https://developer.apple.com/documentation/security/seckeychainfindgenericpassword(_:_:_:_:_:_:_:_:)), [Keychains](https://developer.apple.com/documentation/security/keychains).
