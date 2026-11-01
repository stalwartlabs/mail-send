# Change Log

All notable changes to this project will be documented in this file. This project adheres to [Semantic Versioning](https://semver.org/).

## [0.7.0] - 2026-11-01

### Added
- Add `SmtpClientBuilder::new_with_tls_connector` to use a custom TLS connector without a process-level `CryptoProvider` (#37).

### Changed
- `send`, `send_signed`, `send_signed_dkim2`, `data` and `bdat` return the server's final reply, which includes the queue ID (#24, #40).
- `IntoMessage` is implemented for `&mail_parser::Message` instead of `mail_parser::Message`, borrowing the raw message.
- Use `Self` as the return type of the `Credentials` constructors (#19).
- Bump `mail-auth` dependency to 0.14.
- Bump `mail-builder` dependency to 2.0.
- Bump `mail-parser` dependency to 1.0.

### Fixed
- Fix the README examples: add the missing imports and unwrap `SmtpClientBuilder::new` (#20).

## [0.6.2] - 2026-08-18

### Changed
- Bump `mail-builder` dependency to 0.5.
- Bump `mail-auth` dependency to 0.12.

## [0.6.1] - 2026-07-04

### Added
- DKIM2 support.

### Changed
- Bump `mail-auth` dependency to 0.11

## [0.6.0] - 2026-04-13

### Changed
- Use `rustls-platform-verifier` for TLS certificate verification.

## [0.5.2] - 2025-09-14

### Added
- Add an option to choose the sending IP (#41)

## [0.5.1] - 2025-05-11

### Changed
- Bump `mail-parser` dependency to 0.11
- Bump `mail-auth` dependency to 0.7
- Bump `webpki-roots` dependency to 1.0

## [0.5.0] - 2025-01-26

### Changed
- Bump `mail-parser` dependency to 0.10
- Bump `mail-builder` dependency to 0.4
- Bump `mail-auth` dependency to 0.6

## [0.4.9] - 2024-07-03

### Changed
- Bump `rustls` dependency to 0.23
- Bump `tokio-rustls` dependency to 0.26

## [0.4.8] - 2024-05-28

### Changed
- Bump `mail-auth` dependency to 0.4
- Bump `base64` dependency to 0.22

## [0.4.7] - 2024-03-05

### Added
- Added 'parser feature for `Message` conversion.

## [0.4.6] - 2023-12-30

### Changed
- Improved transparency procedure to also escape <CR>.
- Removed `skip-ehlo` feature.

## [0.4.4] - 2023-12-28

### Changed
- Updated transparency procedure to escape <LF>. as well as <CR><LF>. to prevent SMTP smuggling on vulnerable servers.

## [0.4.3] - 2023-12-07

### Changed
- Bump `rustls` dependency to 0.22

## [0.4.2] - 2023-12-01

### Changed
- Bump `webpki-roots` dependency to 0.26

## [0.4.1] - 2023-10-03

### Changed
- Bump `webpki-roots` dependency to 0.25

## [0.4.0] - 2023-06-02

### Changed
- Bump `mail-builder` dependency to 0.3

## [0.3.3] - 2023-04-03

### Changed
- Bump `rustls` dependency to 0.21

## [0.3.2] - 2023-02-17

### Added
- Add an impl std::error::Error for mail_send::Error (#11)

### Fixed
- Fix: Extend buffer from bytes read while reading EHLO (#12).

## [0.3.1] - 2023-02-01

### Fixed
- Fix: plain text connect issues (#10).

## [0.3.0] - 2023-01-27

### Changed
- Use of generics on TCP streams instead of static dispatch with enums.
- Switch to `mail-auth` for DKIM authentication.

## [0.2.3] - 2022-09-21

### Fixed
- Fix: Send gets stuck when the message has a binary attachment (#7)

## [0.2.2] - 2022-08-31

### Changed
- Bump up to mail-builder v0.2.2

## [0.2.1] - 2022-08-10

### Fixed
- Fixes to support mail-builder v0.2.1

## [0.2.0] - 2022-05-31

### Changed
- Removed HTTP support.
- API cleanup.

## [0.1.0] - 2022-05-30

### Added
- Initial release.
