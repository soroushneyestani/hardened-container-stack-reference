# Changelog

## v0.1.0

- Add a stateless Go HTTP service with a readiness route, bounded requests, structured logs and graceful shutdown.
- Add an HTTP healthcheck subcommand and Linux runtime inspection for process, filesystem and resource settings.
- Build a static Linux/amd64 executable with a pinned Go builder, a scratch runtime and a builder-based comparison target.
- Run the service with explicit non-root identity, a read-only root, capability removal, privilege restrictions, resource limits and loopback-only Compose publishing.
- Verify functional health, runtime policy, controlled recovery, build reproducibility, image sizes and Trivy scan results using isolated fixtures.
- Document the threat model, build and verification workflow, licensing and release limitations.

See the [release notes](docs/releases/v0.1.0.md) and [release evidence guide](docs/RELEASE_EVIDENCE.md) for the scope and where to find source, environment and verification records.
