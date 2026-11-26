Hardened Container Stack

I packaged one small Go HTTP service two ways. The comparison image retains the build environment. The scratch runtime carries just the executable and a marker used to check filesystem policy.

The Compose service runs as a non-root user with a read-only root, dropped capabilities and resource limits. A local inspection command reads the effective settings from Linux. An isolated health test checks whether the service becomes unhealthy during a controlled stall and recovers when it resumes.

The project includes instructions to reproduce those checks, compare image sizes and scan the runtime with Trivy. It's a hands-on way to see where container protections take effect and what they depend on.

#Docker #Golang #ContainerSecurity #DevSecOps #SoftwareEngineering
