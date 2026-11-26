# 0001 Build and runtime isolation

Accepted 2026-11-26.

Use a Go 1.27.4 standard-library service on Linux/amd64. The approved brief requires a small non-root API, health check, limits and local Compose. Docker supplies the execution platform and reusable configuration primitives. This project demonstrates a concrete workload and measurements using those primitives. [Docker build practices](https://docs.docker.com/build/building/best-practices/) · [Multi-stage builds](https://docs.docker.com/build/building/multi-stage/) · [Compose services](https://docs.docker.com/reference/compose-file/services/)

Pin the Go 1.27.4 Bookworm Linux/amd64 manifest to `sha256:8c4f7ee39e95f12739404475e5be21f2be462ddeb4470eb0f88f5edbd330a375`. Compile a static binary with `CGO_ENABLED=0`, clean build metadata and no external modules. Use scratch because the workload lacks TLS, shell and file-system dependency requirements. A baseline stage uses the same build result and retains the toolchain. Compare like-for-like behavior with an isolated network namespace and equivalent runtime restrictions. Report Docker image bytes and layer inventory.

Use the built-in health subcommand and a separately invoked Linux inspection command. Retain Docker's default seccomp and host kernel mediation. UID 65532 applies within the container. Rootless daemon operation and namespace remapping are different deployment choices. The daemon, host and image inputs remain trusted.

Use digest-checked Trivy 0.76.2 from the upstream GitHub release and store its JSON report and database timestamp. It can read Go version metadata embedded in the scratch image's executable. Scan the hardened candidate, including unfixed findings, and fail on HIGH or CRITICAL. Scanner coverage is bounded by its database and analyzers. [Trivy Go coverage](https://trivy.dev/docs/dev/coverage/language/golang/) · [Trivy release](https://github.com/aquasecurity/trivy/releases/tag/v0.76.2) · [Docker Scout](https://docs.docker.com/scout/)

The Windows workstation can run native Go verification. WSL reports Ubuntu 22.04 with WSL2 and the distro was stopped. Docker Desktop and CLI were absent on Windows. Performing Linux container checks on the Ubuntu 24.04 CI runner avoids privileged host installations and keeps tests isolated. This establishes Linux runtime evidence and Windows native application evidence when both pass.
