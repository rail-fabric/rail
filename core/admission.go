// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

package core

import "sync"

// AdmissionController bounds in-flight mutations per B4.
type AdmissionConfig struct {
	MaxEntries   int
	MaxBytes     int
	MaxPerTenant int
}

type AdmissionStats struct {
	InFlightEntries int
	InFlightBytes   int
	MaxEntries      int
	MaxBytes        int
	MaxPerTenant    int
	PeakEntries     int
	PeakBytes       int
	DeniedFull      uint64
	Acquired        uint64
	Released        uint64
}

type tenantUsage struct {
	entries int
	bytes   int
}

type AdmissionController struct {
	mu       sync.Mutex
	maxEnt   int
	maxBytes int
	maxPer   int
	entries  int
	bytes    int
	tenants  map[[16]byte]*tenantUsage
	stats    AdmissionStats
}

func NewAdmissionController(cfg AdmissionConfig) (*AdmissionController, *Error) {
	if cfg.MaxEntries == 0 {
		cfg.MaxEntries = 4096
	}
	if cfg.MaxBytes == 0 {
		cfg.MaxBytes = 1 << 20
	}
	if cfg.MaxPerTenant == 0 {
		cfg.MaxPerTenant = 1024
	}
	if cfg.MaxEntries < 1 || cfg.MaxBytes < 1 || cfg.MaxPerTenant < 1 || cfg.MaxPerTenant > cfg.MaxEntries {
		return nil, errCode(ErrInvalidArgument, "admission bounds")
	}
	return &AdmissionController{
		maxEnt:   cfg.MaxEntries,
		maxBytes: cfg.MaxBytes,
		maxPer:   cfg.MaxPerTenant,
		tenants:  make(map[[16]byte]*tenantUsage),
		stats: AdmissionStats{
			MaxEntries:   cfg.MaxEntries,
			MaxBytes:     cfg.MaxBytes,
			MaxPerTenant: cfg.MaxPerTenant,
		},
	}, nil
}

// TryAcquire reserves one in-flight slot and bytes for tenant.
func (a *AdmissionController) TryAcquire(tenant [16]byte, bytes int) *Error {
	if bytes < 0 {
		return errCode(ErrInvalidArgument, "admission bytes negative")
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	tu := a.tenants[tenant]
	if a.entries+1 > a.maxEnt || a.bytes+bytes > a.maxBytes || (tu != nil && tu.entries+1 > a.maxPer) {
		a.stats.DeniedFull++
		return errCode(ErrResourceExhausted, "admission queue full")
	}
	if tu == nil {
		tu = &tenantUsage{}
		a.tenants[tenant] = tu
	}
	tu.entries++
	tu.bytes += bytes
	a.entries++
	a.bytes += bytes
	a.stats.Acquired++
	a.stats.InFlightEntries = a.entries
	a.stats.InFlightBytes = a.bytes
	if a.entries > a.stats.PeakEntries {
		a.stats.PeakEntries = a.entries
	}
	if a.bytes > a.stats.PeakBytes {
		a.stats.PeakBytes = a.bytes
	}
	return nil
}

// Release returns one in-flight slot and bytes for tenant.
func (a *AdmissionController) Release(tenant [16]byte, bytes int) {
	a.mu.Lock()
	defer a.mu.Unlock()
	tu := a.tenants[tenant]
	if tu == nil || tu.entries <= 0 {
		return
	}
	tu.entries--
	if bytes > tu.bytes {
		tu.bytes = 0
	} else {
		tu.bytes -= bytes
	}
	a.entries--
	if bytes > a.bytes {
		a.bytes = 0
	} else {
		a.bytes -= bytes
	}
	if tu.entries == 0 {
		delete(a.tenants, tenant)
	}
	a.stats.Released++
	a.stats.InFlightEntries = a.entries
	a.stats.InFlightBytes = a.bytes
}

func (a *AdmissionController) Stats() AdmissionStats {
	a.mu.Lock()
	defer a.mu.Unlock()
	s := a.stats
	s.InFlightEntries = a.entries
	s.InFlightBytes = a.bytes
	return s
}
