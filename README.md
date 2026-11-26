# Hardened Container Stack

Hardened Container Stack is a reproducible example of packaging a small Go HTTP service and running it with explicit Linux container restrictions. The same executable supports the service, an HTTP health probe, and a local command that inspects effective kernel settings. An isolated verification suite checks the controls, observes recovery, compares build outputs, and scans the candidate image.

This is a learning and verification fixture for local or CI use. It has no customer data, persistence, authentication, or TLS. The service publishes to IPv4 loopback by default. The [threat model](docs/THREAT_MODEL.md) describes the remaining trust assumptions.

## Quickstart

Use Go 1.27.4 for native tests. The container commands require a Linux Docker Engine with Buildx, Docker Compose v2, and cgroup v2. Docker Desktop on Windows must use its Linux-container backend. The full verifier requires a clean Git checkout, a local Docker socket, the Docker Buildx driver, Python 3.11 or later and a [verified Trivy binary](docs/VULNERABILITY_SCAN.md). These shell examples use Bash.

1. Build and test the native application.

   ```bash
   go test ./...
   mkdir -p bin
   go build -o bin/stack ./cmd/stack
   ```

2. Build the hardened Linux/amd64 image.

   ```bash
   docker buildx build --load --platform linux/amd64 --target runtime \
     --build-arg SOURCE_DATE_EPOCH=0 --provenance=false --sbom=false \
     -t hardened-container-stack:local .
   ```

3. Check the resolved Compose configuration and start this named project.

   ```bash
   docker compose -p hardenedstack-demo config --quiet
   docker compose -p hardenedstack-demo up -d --no-build
   docker compose -p hardenedstack-demo ps
   ```

4. Check HTTP health and inspect the actual runtime controls.

   ```bash
   curl --fail --retry 5 --retry-connrefused http://127.0.0.1:18080/healthz
   docker compose -p hardenedstack-demo exec -T app /stack inspect
   ```

5. Run isolated security verification and produce the standalone scan report. Replace the Trivy path with the location of your verified executable. The suite creates its own Compose project and image references.

   ```bash
   python3 -B scripts/verify_runtime.py --output bin/verify/runtime \
     --revision "$(git rev-parse HEAD)" --trivy /path/to/verified/trivy
   python3 -B scripts/scan_image.py --image hardened-container-stack:local \
     --trivy /path/to/verified/trivy --output bin/verify/scan
   ```

6. Build the comparison image and inspect both image sizes. The baseline carries the build toolchain. It is used only as a comparison fixture.

   ```bash
   docker buildx build --load --platform linux/amd64 --target baseline \
     --build-arg SOURCE_DATE_EPOCH=0 --provenance=false --sbom=false \
     -t hardened-container-stack:baseline .
   docker image inspect --format '{{join .RepoTags ","}} {{.Size}} bytes' \
     hardened-container-stack:local hardened-container-stack:baseline
   ```

7. Stop and remove this Compose project's containers and network.

   ```bash
   docker compose -p hardenedstack-demo down
   ```

If port 18080 is already in use, select another loopback host port using `STACK_PORT` and use it for the health request. The native build, image build, Compose and standalone scan also work from an extracted source package with the relevant tools. The full verifier uses Git to check the evidence revision. See [Compose operation](docs/COMPOSE.md) for dynamic ports, the restart policy, and scoped cleanup.

## How it works

- [Application contract](docs/SPEC.md) describes routes, port configuration, and inspection semantics.
- [Build guide](docs/BUILD.md) explains the pinned compiler, baseline, and scratch runtime.
- [Runtime hardening](docs/HARDENING.md) and [security verification](docs/SECURITY_TESTS.md) pair each control with an observable check.
- [Image scanning](docs/VULNERABILITY_SCAN.md), [build reproducibility](docs/REPRODUCIBILITY.md), and [image size comparison](docs/IMAGE_SIZE.md) explain the measurements and their scope.
- The [release evidence guide](docs/RELEASE_EVIDENCE.md) identifies the artifacts that record the tested source, test environment, and results. [Documentation index](docs/README.md)

This project uses the [MIT License](LICENSE). See [third-party notices](THIRD_PARTY_NOTICES.md) for separately licensed inputs.
