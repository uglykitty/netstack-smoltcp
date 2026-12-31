# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## 0.3.0

- Reassemble IPv4 and IPv6 fragments before dispatch with bounded per-stack state.
- Fragment locally generated UDP replies and expose fragment counters.
- Reject UDP configurations with MTU below 56 bytes.

## 0.2.6 — first ws2tcp-netstack release

- Forked from netstack-smoltcp 0.2.5 under the original MIT OR Apache-2.0 terms.
- Keep UDP reception alive after invalid frames and skip IPv4 fragments before interpreting UDP headers.
- Cover select-loop progress, valid datagrams after fragments, and channel closure with regression tests.

## [0.2.5](https://github.com/cavivie/netstack-smoltcp/compare/v0.2.4...v0.2.5) - 2026-11-05

### Other

- Update smoltcp to 0.14 ([#21](https://github.com/cavivie/netstack-smoltcp/pull/21))
