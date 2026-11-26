# Threat model

The scope is a single synthetic, stateless HTTP container on a trusted Linux Docker host. The local host and build operator control the Docker daemon, source, builder and scanning environment. The demo exposes a health endpoint and a status endpoint to host loopback clients. It stores no secrets or application data. Every verification experiment uses the project's isolated containers.

| Risk | Mitigation and verification | Remaining exposure |
| --- | --- | --- |
| Root execution in the container | UID and GID 65532 are set explicitly. The inspection command reads the effective identity of PID 1. | Container user identity is distinct from Docker daemon and host administrator privileges. |
| Privilege escalation | Drop all Linux capabilities, set no-new-privileges, and retain Docker's default seccomp profile. Inspect the effective kernel settings. | Kernel or runtime defects, daemon misconfiguration, and privileged host administrators remain in scope for the host operator. |
| Writes to the application filesystem | Set a read-only root and verify the application-owned marker with a write-open probe. | The process still uses memory and kernel-managed interfaces. This policy is specific to its configured mounts and runtime. |
| Access to the Docker daemon or host files | No Docker socket or host bind mounts are configured. Verify the configuration and usual in-container socket path. | An operator can change mounts and daemon exposure outside this configuration. Host loopback clients retain access to the demo entry point. |
| Accidental external exposure | Publish only on IPv4 loopback and avoid application-level credentials or traffic forwarding. | Loopback access and local bridge access have different boundaries. The service has no TLS or authentication and adds no general container egress controls. |
| Workload resource consumption | Read cgroup v2 limits for 64 MiB memory, half a CPU and 64 PIDs. Bound HTTP server timeouts and inputs. | These controls limit selected resources. Host availability and other containers still depend on host configuration and scheduling. |
| Hidden service failure | Run a real HTTP health probe, observe a controlled stall and recovery, and bound application shutdown. | Docker health status indicates service readiness. Restart policy responds to process exit. |
| Vulnerable dependencies and toolchain | Pin the Go build image, minimize runtime files, scan the completed image, retain the database timestamp, and gate on HIGH and CRITICAL findings. | A digest ensures selected bytes. Trust in upstream distributions, advisories and scanners remains necessary. |
| Sensitive material in build inputs | Copy only required source files into the build, avoid secret build arguments and credentials, and review the release archive. | A build performed from modified or unreviewed source may introduce additional inputs. Check source and image identity before using evidence. |

The fixture is intended for one local operator and a synthetic workload. Host compromise, multi-tenant isolation, outbound network policy, authentication and production operations require separate controls.
