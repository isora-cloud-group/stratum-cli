# Changelog — Stratum-CLI

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [2.0.0] - 2026-10-24

### Added
- Multi-engine database provisioner supporting PostgreSQL, MongoDB, and Redis.
- Automated continuous spherical physical entropy harvester (`stratum secret`) mixing OS CSPRNG, CPU jitter, and atmospheric entropy.
- Route management command controller (`stratum route add`, `list`, `remove`, `reload`).
- Comprehensive diagnostic engine (`stratum doctor`) and real-time status reporting (`stratum status`).
- Bilingual internationalization engine supporting English (`en`) and Spanish (`es`).
- Automated unittest suite with 100% pass rate.
- FSL-1.1-Apache-2.0 licensing.

### Security
- Replaced subshell invocations with discretized argument lists to prevent shell injection.
- Enforced strict alphanumeric identifier validation on tenant and database names.
