# Build

Use Go 1.27.4 for native compilation. The Docker build uses the official Go Bookworm image pinned to the Linux/amd64 manifest digest recorded in the Dockerfile and [build decision](adr/0001-stack-boundary.md). The service has no third-party Go modules. Build context files are limited to what is needed for compilation.

```bash
go test ./...
mkdir -p bin
go build -o bin/stack ./cmd/stack
```

The same `CGO_ENABLED=0` build feeds two targets. The build step tests and compiles with networking disabled and module downloads disabled. Compilation strips local source paths from the result, omits automatic VCS information, and drops the linker build ID and debug information. The minimal runtime copies the resulting executable and an empty filesystem probe marker into scratch. The separately named baseline retains the builder and copies the same artifacts. The binary has no dynamic C library dependency. Its HTTP endpoints and local checks can run without a shell or a certificate store.

```bash
docker buildx build --load --platform linux/amd64 --target runtime \
  --build-arg SOURCE_DATE_EPOCH=0 --provenance=false --sbom=false \
  -t hardened-container-stack:local .
```

The explicit platform, fixed timestamp, and disabled generated attestations make the comparison in the [reproducibility guide](REPRODUCIBILITY.md) easier to interpret. These commands produce a local Docker image. Retain the precise builder and source information from the verifier when publishing evidence. Review current trusted upstream versions before changing the pins. This project requires no build-time secrets. If a different workload uses them, supported BuildKit secret mounts keep credentials out of arguments and stages. [Docker build best practices](https://docs.docker.com/build/building/best-practices/), [Docker multi-stage builds](https://docs.docker.com/build/building/multi-stage/), [Build secrets](https://docs.docker.com/build/building/secrets/)

## Host differences

Run `pwsh -File scripts/verify.ps1` for the native checks and local executable on Windows or Linux with PowerShell installed. Container verification requires Linux containers on a working Docker daemon, Compose v2, Buildx and cgroup v2. Windows developers using Docker Desktop need its Linux-container backend. Native Windows Go processes use a different operating system boundary from the Linux paths, signals, cgroups and UID/GID checks used by the runtime harness. A Windows installation without Docker Desktop or a reachable Linux daemon can perform native checks only. The [release evidence guide](RELEASE_EVIDENCE.md) explains how to identify the tested platforms and completed checks.
