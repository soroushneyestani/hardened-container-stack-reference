# Third-party notices

The project source and documentation use the root [MIT License](LICENSE).

The executable incorporates parts of the Go 1.27.4 runtime and standard library. Those components retain the Go authors' copyright, BSD-style [license](THIRD_PARTY_LICENSES/GO.txt), and any additional notices applicable to the packages in a distributed binary. The source archive distributes project source and the Go notice. It does not bundle the Go compiler or a binary. [Go source and license](https://go.googlesource.com/go/+/refs/tags/go1.27.4/LICENSE)

The Docker builder and the separate comparison stage use the Docker Official Go Bookworm image. Its toolchain and Debian packages remain under their upstream licenses. The comparison image is built locally for verification and is outside the source package. Preserve applicable Go notices with any later distribution of the hardened binary or image. [Official Go image](https://github.com/docker-library/golang) · [Debian copyright information](https://www.debian.org/legal/licenses/)

Trivy (Apache-2.0), Gitleaks (MIT), the GitHub Actions dependencies and the Docker verification tools are obtained separately for building and testing. No copies of those tools, scanner databases, Docker image layers, or base-image packages are redistributed in the source archive. [Trivy license](https://github.com/aquasecurity/trivy/blob/v0.76.2/LICENSE) · [Gitleaks license](https://github.com/gitleaks/gitleaks/blob/v8.30.1/LICENSE)
