// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

package hostiso

import "rail/core"

// SubstrateAvailability declares whether an adapter can operate on a target.
type SubstrateAvailability struct {
	Name      string `json:"name"`
	Available bool   `json:"available"`
	Detail    string `json:"detail"`
}

// Target describes the SPEC-006 §3.5 cross-OS matrix entry for one
// GOOS/GOARCH pair.
type Target struct {
	GOOS             string                  `json:"goos"`
	GOARCH           string                  `json:"goarch"`
	MemoryHardening  string                  `json:"memory_hardening"`
	ProcessHardening string                  `json:"process_hardening"`
	Substrates       []SubstrateAvailability `json:"substrates"`
	I1Default        string                  `json:"i1_default"`
	I2I5             string                  `json:"i2_i5"`
	Declaration      core.Declaration        `json:"declaration"`
}

var supportedTargets = [][2]string{
	{"linux", "amd64"},
	{"linux", "arm64"},
	{"darwin", "amd64"},
	{"darwin", "arm64"},
	{"windows", "amd64"},
	{"windows", "arm64"},
}

func osHardening(goos string) (memory, process string) {
	switch goos {
	case "linux":
		return "mmap+mlock+MADV_DONTDUMP", "prctl(PR_SET_DUMPABLE, 0)"
	case "darwin":
		return "mmap+mlock", "setrlimit(RLIMIT_CORE, 0)"
	default:
		return "VirtualAlloc+VirtualLock", "substrate policy (no stdlib call)"
	}
}

func substrateAvailability(goos string) []SubstrateAvailability {
	linux := goos == "linux"
	return []SubstrateAvailability{
		{Name: "unix-socket-custodian", Available: true, Detail: "local socket IPC with host memory locking"},
		{Name: "virtio-vsock-custodian", Available: linux, Detail: linuxDetail(linux, "requires linux /dev/vsock")},
		{Name: "linux-namespace-workload", Available: linux, Detail: linuxDetail(linux, "requires linux user/net/mount namespaces")},
		{Name: "linux-ebpf-egress", Available: linux, Detail: linuxDetail(linux, "requires linux bpf filesystem")},
	}
}

func linuxDetail(linux bool, missing string) string {
	if linux {
		return "probed at runtime; refuses start if unavailable"
	}
	return missing
}

// Targets returns the six supported targets in stable order.
func Targets() []Target {
	out := make([]Target, 0, len(supportedTargets))
	for _, t := range supportedTargets {
		goos, goarch := t[0], t[1]
		mem, proc := osHardening(goos)
		name := goos + "/" + goarch
		decl := core.Declaration{
			Name:        name,
			Enforced:    []core.Capability{core.CapDeterministicHotPath, core.CapMonotonicFencing, core.CapDurableReceiptLog, core.CapOfflineVerification},
			Inherited:   []core.InheritedCapability{},
			Unavailable: []core.Capability{core.CapI1Isolation, core.CapWasmPortable, core.CapNativeJS, core.CapNativeRust},
		}
		out = append(out, Target{
			GOOS:             goos,
			GOARCH:           goarch,
			MemoryHardening:  mem,
			ProcessHardening: proc,
			Substrates:       substrateAvailability(goos),
			I1Default:        "unavailable_without_external_isolation",
			I2I5:             "enforced",
			Declaration:      decl,
		})
	}
	return out
}
