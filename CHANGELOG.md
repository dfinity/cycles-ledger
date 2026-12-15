<!-- next-header -->

# CHANGELOG

## [Unreleased] - ReleaseDate

* The total supply is now kept in stable memory, so it is no longer recomputed from all balances when the state is initialized after an upgrade. It is recomputed once, on the upgrade from an earlier version, and again only if an earlier version has added blocks since it was last stored (e.g., after a rollback).
* The state is now initialized during `post_upgrade` instead of in the first message after the upgrade.

## [1.1.0] - 2026-11-06

* Add support for canister settings `wasm_memory_limit`, `wasm_memory_threshold`, `log_visibility`, and `environment_variables`.
* Fixed a bug where `InsufficientFunds` errors took precedence over `BadFee` errors in `icrc1_transfer`, `icrc2_approve`, and `icrc2_transfer_from`.
* Fixed a bug where the approval refund of a failed `withdraw_from` or `create_canister_from` was added to the allowance present when the call failed. If the owner changed the allowance while the call was in flight, the refund partially undid that change, and could resurrect an allowance the owner had revoked. The refund is now cancelled by any `icrc2_approve` of the owner for that spender, and only happens if the allowance is otherwise still the one the call left behind. As a consequence, of several delegated calls of the same spender that are in flight at once and fail, at most one is refunded.
* Pruning expired deduplication entries now stops once the message has executed 2B instructions. The remaining entries are pruned by later calls.
* Add support for [ICRC-10](https://github.com/dfinity/ICRC/blob/main/ICRCs/ICRC-10/ICRC-10.md) (`icrc10_supported_standards`).
* `icrc1_supported_standards` now returns the canonical document URLs for ICRC-103 and ICRC-106.
* Update `ic-cdk` to 0.19 and the Rust toolchain to 1.91.1.
* Fixed a bug where a subaccount longer than 32 bytes in a call argument was accepted, and the fields after it were decoded from the wrong offset. Such arguments are now rejected. The fix comes from bumping `candid` to 0.10.40 ([dfinity/candid#783](https://github.com/dfinity/candid/pull/783)).

## [1.0.6] - 2025-09-19
* Add support for `initial_balances` in `InitArgs`. When specifying initial balances it is up to the installer to ensure that the cycles ledger has sufficient cycles available to spend these cycles.
* Allow the anonymous principal to receive, approve, and transfer tokens.
* Added support for [ICRC-106](https://github.com/dfinity/ICRC-1/blob/7f9b4739d9b3ec2cf549bf468e3a1731c31eecbf/standards/ICRC-106/ICRC-106.md)

## [1.0.5] - 2025-06-24
* Add support for [ICRC-103](https://github.com/dfinity/ICRC/blob/main/ICRCs/ICRC-103/ICRC-103.md).

## [1.0.4] - 2025-04-10
* Fixed a bug where refund blocks after an unsuccessful `withdraw` or `create_canister` had the timestamp of the initial burn block instead of the time when the error was processed. Approvals that have expired in the meantime will not be refunded.

## [1.0.3] - 2024-11-18
* Adapted `icrc3_get_tip_certificate` to be compliant with the ICRC-3 specification by changing the encoding of `last_block_index` to `leb128`.

## [1.0.2] - 2024-10-28
* Added `get_icp_xdr_conversion_rate` to mock CMC

No changes to the cycles ledger. Released because a community project relies on the mock CMC and would like to have this feature available.

## [1.0.1] - 2024-08-22
* Update `ic-cdk` dependency to patch a security issue.

## [1.0.0] - 2024-06-18
* Added the logo to the metadata value `icrc1:logo`.
* Fixed a bug where the cycles ledger took control over a newly created canister if `creation_args` is `Some` and `canister_settings` is `None`.

## [0.6.0] - 2024-03-25

## [0.5.0] - 2024-03-21

## [0.4.0] - 2024-03-20

## [0.3.0] - 2024-02-09

## [0.2.8] - 2024-01-19

## [0.2.1] - 2023-09-20

## [0.2.0] - 2023-09-18

## [0.1.0] - 2023-07-12

<!-- next-url -->
[Unreleased]: https://github.com/dfinity/cycles-ledger/compare/cycles-ledger-v1.1.0...HEAD
[1.1.0]: https://github.com/dfinity/cycles-ledger/compare/cycles-ledger-v1.0.6...cycles-ledger-v1.1.0
[1.0.5]: https://github.com/dfinity/cycles-ledger/compare/cycles-ledger-v1.0.5...cycles-ledger-v1.0.6
[1.0.4]: https://github.com/dfinity/cycles-ledger/compare/cycles-ledger-v1.0.4...cycles-ledger-v1.0.5
[1.0.4]: https://github.com/dfinity/cycles-ledger/compare/cycles-ledger-v1.0.3...cycles-ledger-v1.0.4
[1.0.3]: https://github.com/dfinity/cycles-ledger/compare/cycles-ledger-v1.0.2...cycles-ledger-v1.0.3
[1.0.2]: https://github.com/dfinity/cycles-ledger/compare/cycles-ledger-v1.0.1...cycles-ledger-v1.0.2
[1.0.1]: https://github.com/dfinity/cycles-ledger/compare/cycles-ledger-v1.0.0...cycles-ledger-v1.0.1
[1.0.0]: https://github.com/dfinity/cycles-ledger/compare/cycles-ledger-v0.6.0...cycles-ledger-v1.0.0
[0.6.0]: https://github.com/dfinity/cycles-ledger/compare/cycles-ledger-v0.5.0...cycles-ledger-v0.6.0
[0.5.0]: https://github.com/dfinity/cycles-ledger/compare/cycles-ledger-v0.4.0...cycles-ledger-v0.5.0
[0.4.0]: https://github.com/dfinity/cycles-ledger/compare/cycles-ledger-v0.3.0...cycles-ledger-v0.4.0
[0.3.0]: https://github.com/dfinity/cycles-ledger/compare/cycles-ledger-v0.2.8...cycles-ledger-v0.3.0
[0.2.8]: https://github.com/dfinity/cycles-ledger/compare/cycles-ledger-v0.2.1...cycles-ledger-v0.2.8
[0.2.1]: https://github.com/dfinity/cycles-ledger/compare/cycles-ledger-v0.2.0...cycles-ledger-v0.2.1
[0.2.0]: https://github.com/dfinity/cycles-ledger/compare/cycles-ledger-v0.2.0...cycles-ledger-v0.2.0

