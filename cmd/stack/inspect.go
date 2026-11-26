package main

type runtimeInspection struct {
	UID          int    `json:"uid"`
	GID          int    `json:"gid"`
	CapEff       string `json:"cap_eff"`
	CapPrm       string `json:"cap_prm"`
	CapBnd       string `json:"cap_bnd"`
	NoNewPrivs   int    `json:"no_new_privs"`
	Seccomp      int    `json:"seccomp"`
	MemoryMax    string `json:"memory_max"`
	CPUMax       string `json:"cpu_max"`
	PIDsMax      string `json:"pids_max"`
	DockerSocket bool   `json:"docker_socket"`
	WriteProbe   string `json:"write_probe"`
}
