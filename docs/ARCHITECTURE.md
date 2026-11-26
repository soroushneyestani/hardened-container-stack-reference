# Architecture

Hardened Container Stack demonstrates how to package a small stateless service and prove what the container runtime enforces. The workload uses only the Go standard library and does no database, filesystem, or external network work to respond to requests. The verification suite runs separately from the service.

```mermaid
flowchart LR
    S[Go source and tests] --> B[Pinned Go builder]
    B --> R[Scratch runtime]
    B --> A[Builder-based comparison image]
    R --> C[Compose: one non-root service]
    C --> H[Loopback HTTP and healthcheck]
    C --> I[Local Linux inspection]
    R --> V[Trivy image scan]
    A --> M[Image size comparison]
    R --> M
```

The rendered diagram describes architecture. Local inspection and Trivy run through separate tool paths and add no HTTP routes.

| Component | Responsibility |
| --- | --- |
| `cmd/stack/main.go` | Serve `GET /` and `GET /healthz`, or run the selected diagnostic subcommand. The service validates requests, applies timeouts, sends structured lifecycle logs to stdout, and handles graceful termination. |
| `/stack healthcheck` | Query the configured port over loopback and require the expected readiness response. |
| `cmd/stack/inspect_linux.go` | Emit selected Linux process, filesystem, and cgroup settings over stdout when `/stack inspect` is explicitly invoked. Other platforms use a stub that reports unsupported inspection. |
| Dockerfile | Compile one static executable, copy it and a probe marker to the scratch target, and retain the builder in the comparison target. |
| `compose.yaml` | Enforce identity, filesystem, capability, and resource policies around a single Linux service. |
| `scripts/verify.ps1` | Verify formatting, dependencies, static analysis, tests and a native build. |
| `scripts/verify_runtime.py` | Run safe synthetic checks on isolated Linux Docker resources, compare images, and invoke the scanner. |
| `scripts/scan_image.py` | Collect Trivy output, verify the scanned image and Go standard library inventory, and enforce the severity gate. |

## Runtime and build boundaries

The application defaults to port 8080 and accepts unprivileged ports from 1024 to 65535 through `PORT`. Compose maps container port 8080 to IPv4 loopback on the host. A local client can call the two HTTP endpoints. Only a Docker operator with exec access can invoke the in-container inspection command. That command reads kernel and filesystem metadata. It performs a write-open check on a dedicated marker and closes the descriptor without changing the file.

A pinned builder creates the same binary for both image targets. The scratch target has no userspace distribution or shell. The baseline retains builder layers for an explicit comparison and uses the same executable and comparable hardening settings in the isolated test. The application is stateless and requires no host volumes or temporary writable filesystem.

The registry image selected by digest, BuildKit, the Docker daemon, the Docker runtime and the host kernel are part of the trust boundary. Review the [threat model](THREAT_MODEL.md) and [architecture decision](adr/0001-stack-boundary.md).
