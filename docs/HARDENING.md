# Runtime hardening

The Compose configuration and image defaults reduce the privileges of the service. The verifier inspects the running container and compares its settings with observations from the kernel. The [release evidence guide](RELEASE_EVIDENCE.md) shows where to find the observed values and tested source revision.

| Control | Configuration | Evidence |
| --- | --- | --- |
| Non-root execution | Image and Compose set UID and GID 65532. | Effective PID 1 identity from `/proc`. |
| Filesystem | Read-only root with no host mounts or Docker socket and no application write directory. | Docker configuration, socket inspection, and the dedicated marker's write-open result. |
| Capabilities | Drop `ALL`. | Effective, permitted and bounding capability masks from PID 1. |
| Privilege elevation | Enable `no-new-privileges`. | `NoNewPrivs` from PID 1. |
| System-call filter | Retain Docker's default Linux seccomp policy. | `Seccomp` from PID 1 and review of the engine configuration. Filter mode itself identifies filtering and does not enumerate the rules. |
| Resource limits | 64 MiB RAM, 0.5 CPU and 64 PIDs. | Engine settings and effective memory, CPU and PID limits from cgroup v2. |
| Access | Publish only on `127.0.0.1`. | Resolved Compose configuration, container configuration, and host health request. |
| Health and stop | Use a built-in HTTP healthcheck, five-second stop grace period, and bounded on-failure restart policy. | Running health state, controlled unhealthy-to-healthy recovery, and clean stop and start. |

The probe marker is owned by the application user so a write-open failure under the normal configuration says something about filesystem policy. The negative control verifies that a separately scoped synthetic container with a writable root exposes a different observed result. It still runs as non-root with capabilities dropped, resource limits and no network. The harness does not persist a write to the marker.

Docker's default seccomp filter and the no-new-privileges flag operate through the host kernel. Docker daemon access grants substantial host control. Review daemon permissions, update the host and BuildKit, and treat this repository as a demonstration of selected runtime properties. [Docker seccomp profiles](https://docs.docker.com/engine/security/seccomp/), [Docker runtime constraints](https://docs.docker.com/engine/containers/resource_constraints/)
