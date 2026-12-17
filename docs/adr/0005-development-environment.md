# ADR 0005: Build in containers, with a Python task script

Status: accepted, 17 December 2026.

Windows Smart App Control on the development machine blocks unsigned programs, including `go.exe`, `task.exe` and anything compiled locally. It stays on: it is a useful protection, and the platform targets Linux containers anyway.

- Go builds, tests and scanners run in pinned containers.
- `scripts/dev.py` replaces Task. The same script runs locally and in CI.
- Compose projects are named `aegis-*` and use host ports 18000–18999 to avoid common port clashes.
