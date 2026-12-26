// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: AGPL-3.0-only

package core

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"runtime"
	"strings"
	"sync"
)

const (
	SecretLeaseMagic      = "RAILCUL1"
	SecretLeaseVersion    = 1
	SecretLeaseSize       = 192
	SecretLeaseDomain     = "RAIL-CUSTODIAN-LEASE-V1"
	DefaultSecretLeaseTTL = 900000 // 900 s
	MaxSecretLeaseTTL     = 900000
	MaxSecretRotationAge  = 86400000 // 24 h
	MaxSecretBytes        = 4096
	MaxSecrets            = 64
	MaxSecretLeases       = 4096
	MaxSecretHosts        = 16
	MaxSecretPrefixBytes  = 32
)

type secretBuffer struct {
	data     []byte
	full     []byte // dedicated page-locked allocation when non-nil
	locked   bool
	zeroized bool
}

func newSecretBuffer(material []byte) (*secretBuffer, *Error) {
	if len(material) == 0 || len(material) > MaxSecretBytes {
		return nil, errCode(ErrCustodianDenied, "secret material length")
	}
	full, err := allocLockedMemory(len(material))
	if err != nil {
		return nil, asCoreError(err, ErrCustodianDenied, "secret memory lock failed")
	}
	buf := full[:len(material)]
	copy(buf, material)
	return &secretBuffer{data: buf, full: full, locked: true}, nil
}

func zeroizeBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
	runtime.KeepAlive(b)
}

func (s *secretBuffer) zeroize() *Error {
	if s == nil {
		return nil
	}
	zeroizeBytes(s.data)
	s.zeroized = true
	if s.locked {
		s.locked = false
		if s.full != nil {
			full := s.full
			s.full = nil
			if err := freeLockedMemory(full); err != nil {
				return asCoreError(err, ErrCustodianDenied, "memory unlock failed")
			}
			return nil
		}
		if err := unlockMemory(s.data); err != nil {
			return asCoreError(err, ErrCustodianDenied, "memory unlock failed")
		}
	}
	return nil
}

// SecretClass separates development credentials from production credentials
// (SPEC-007 §3.2). Production classes require a hardware-rooted attestation
// provider, an external isolation boundary, and a boot-time clock.
type SecretClass uint8

const (
	SecretClassDevelopment SecretClass = 0
	SecretClassProduction  SecretClass = 1
)

// SecretCapability binds a secret lease to destination constraints
// (SPEC-007 §3.11). Zero values impose no restriction.
type SecretCapability struct {
	Methods      []uint8
	PathPrefix   string
	MaxBodyBytes int
	// BodySchema pins the request body to a compiled JSON-schema subset
	// (SPEC-007 §3.11). Nil disables structured body pinning.
	BodySchema *CapabilitySchema
}

func (c SecretCapability) validate() *Error {
	if len(c.Methods) > 5 {
		return errCode(ErrInvalidArgument, "capability methods")
	}
	for _, m := range c.Methods {
		if m < EgressMethodGET || m > EgressMethodDELETE {
			return errCode(ErrInvalidArgument, "capability method")
		}
	}
	if len(c.PathPrefix) > EgressMaxPathLen || (c.PathPrefix != "" && c.PathPrefix[0] != '/') {
		return errCode(ErrInvalidArgument, "capability path prefix")
	}
	for i := 0; i < len(c.PathPrefix); i++ {
		if c.PathPrefix[i] < 0x21 || c.PathPrefix[i] > 0x7e || c.PathPrefix[i] == '#' || c.PathPrefix[i] == '\\' || c.PathPrefix[i] == '%' {
			return errCode(ErrInvalidArgument, "capability path prefix")
		}
	}
	if c.MaxBodyBytes < 0 || c.MaxBodyBytes > MaxStreamBodyBytes {
		return errCode(ErrInvalidArgument, "capability body limit")
	}
	if c.BodySchema != nil && c.BodySchema.root == nil {
		return errCode(ErrInvalidArgument, "capability body schema")
	}
	return nil
}

func (c SecretCapability) allowsStream(req *StreamEgressRequest) bool {
	if len(c.Methods) > 0 {
		ok := false
		for _, m := range c.Methods {
			if m == req.Method {
				ok = true
				break
			}
		}
		if !ok {
			return false
		}
	}
	if c.PathPrefix != "" && !strings.HasPrefix(req.Path, c.PathPrefix) {
		return false
	}
	if c.MaxBodyBytes > 0 && len(req.Body) > c.MaxBodyBytes {
		return false
	}
	if c.BodySchema != nil && c.BodySchema.ValidateBody(req.Body) != nil {
		return false
	}
	return true
}

func (c SecretCapability) allows(req *EgressRequest) bool {
	if len(c.Methods) > 0 {
		ok := false
		for _, m := range c.Methods {
			if m == req.Method {
				ok = true
				break
			}
		}
		if !ok {
			return false
		}
	}
	if c.PathPrefix != "" && !strings.HasPrefix(req.Path, c.PathPrefix) {
		return false
	}
	if c.MaxBodyBytes > 0 && len(req.Body) > c.MaxBodyBytes {
		return false
	}
	if c.BodySchema != nil && c.BodySchema.ValidateBody(req.Body) != nil {
		return false
	}
	return true
}

type secretRecord struct {
	id          [16]byte
	version     uint64
	rotatedTick uint64
	headerName  string
	prefix      string
	hosts       []string
	capability  SecretCapability
	class       SecretClass
	buf         *secretBuffer
}

type CustodianConfig struct {
	LeaseKey       [32]byte // zero means generate a random key
	LeaseTTL       uint64   // default and maximum 900000 ticks
	RotationMaxAge uint64   // default 86400000 ticks
	MaxSecrets     int
	MaxLeases      int
	// RequireHardwareAttestation refuses SoftwareDev attestations; production
	// secret classes require a hardware-rooted provider (SPEC-007 §3.2).
	RequireHardwareAttestation bool
	// ExternalIsolation and BootTimeClock declare the substrate properties
	// required to register production secret classes (SPEC-007 §8).
	ExternalIsolation bool
	BootTimeClock     bool
	// AllowPrivateHosts is an explicit development opt-in that permits
	// loopback and private IP literals or localhost for secret hosts. It is
	// false by default and never enabled by rail exec.
	AllowPrivateHosts bool
}

type LeaseRequest struct {
	WorkloadID     [16]byte
	SecretID       [16]byte
	RequestDigest  [32]byte
	IdempotencyKey [16]byte
	FencingToken   uint64
	PolicyEpoch    uint64
	AuthorityEpoch uint64
}

type SecretLease struct {
	LeaseID        [16]byte
	WorkloadID     [16]byte
	SecretID       [16]byte
	SecretVersion  uint64
	RequestDigest  [32]byte
	IdempotencyKey [16]byte
	FencingToken   uint64
	PolicyEpoch    uint64
	AuthorityEpoch uint64
	IssuedTick     uint64
	ExpiresTick    uint64
}

type leaseRecord struct {
	used  bool
	lease SecretLease
}

type Custodian struct {
	mu                sync.Mutex
	leaseKey          [32]byte
	leaseTTL          uint64
	rotationMaxAge    uint64
	maxSecrets        int
	maxLeases         int
	minPolicyEpoch    uint64
	minAuthority      uint64
	secrets           map[[16]byte]*secretRecord
	leases            map[[16]byte]*leaseRecord
	requireHardware   bool
	externalIsolation bool
	bootTimeClock     bool
	allowPrivateHosts bool
}

func NewCustodian(cfg CustodianConfig) (*Custodian, *Error) {
	if cfg.LeaseTTL == 0 {
		cfg.LeaseTTL = DefaultSecretLeaseTTL
	}
	if cfg.RotationMaxAge == 0 {
		cfg.RotationMaxAge = MaxSecretRotationAge
	}
	if cfg.MaxSecrets == 0 {
		cfg.MaxSecrets = MaxSecrets
	}
	if cfg.MaxLeases == 0 {
		cfg.MaxLeases = MaxSecretLeases
	}
	if cfg.LeaseTTL < 1 || cfg.LeaseTTL > MaxSecretLeaseTTL {
		return nil, errCode(ErrInvalidArgument, "custodian lease ttl")
	}
	if cfg.RotationMaxAge < 1 || cfg.RotationMaxAge > MaxSecretRotationAge {
		return nil, errCode(ErrInvalidArgument, "custodian rotation age")
	}
	if cfg.MaxSecrets < 1 || cfg.MaxSecrets > MaxSecrets || cfg.MaxLeases < 1 || cfg.MaxLeases > MaxSecretLeases {
		return nil, errCode(ErrInvalidArgument, "custodian table bounds")
	}
	if err := hardenProcess(); err != nil {
		return nil, asCoreError(err, ErrCustodianDenied, "process hardening failed")
	}
	c := &Custodian{
		leaseTTL:          cfg.LeaseTTL,
		rotationMaxAge:    cfg.RotationMaxAge,
		maxSecrets:        cfg.MaxSecrets,
		maxLeases:         cfg.MaxLeases,
		secrets:           make(map[[16]byte]*secretRecord),
		leases:            make(map[[16]byte]*leaseRecord),
		requireHardware:   cfg.RequireHardwareAttestation,
		externalIsolation: cfg.ExternalIsolation,
		bootTimeClock:     cfg.BootTimeClock,
		allowPrivateHosts: cfg.AllowPrivateHosts,
	}
	if cfg.LeaseKey != ([32]byte{}) {
		c.leaseKey = cfg.LeaseKey
	} else {
		for i := 0; i < 8; i++ {
			var k [32]byte
			if _, err := rand.Read(k[:]); err != nil {
				return nil, errCode(ErrCustodianDenied, "lease key randomness")
			}
			if k != ([32]byte{}) {
				c.leaseKey = k
				break
			}
		}
		if c.leaseKey == ([32]byte{}) {
			return nil, errCode(ErrCustodianDenied, "lease key generation")
		}
	}
	return c, nil
}

func isTokenChar(c byte) bool {
	if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') {
		return true
	}
	switch c {
	case '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~':
		return true
	}
	return false
}

// validSecretHeaderName accepts any RFC token of length 1..64 that is not a
// forbidden hop-by-hop or credential header (SPEC-007 §3.11).
func validSecretHeaderName(name string) bool {
	if len(name) < 1 || len(name) > EgressMaxHeaderNameLen {
		return false
	}
	for i := 0; i < len(name); i++ {
		if !isTokenChar(name[i]) {
			return false
		}
	}
	switch strings.ToLower(name) {
	case "host", "content-length", "transfer-encoding", "connection", "keep-alive",
		"te", "trailer", "upgrade", "proxy-connection", "proxy-authorization",
		"cookie", "set-cookie":
		return false
	}
	return true
}

func validSecretPrefix(prefix string) bool {
	if len(prefix) > MaxSecretPrefixBytes {
		return false
	}
	for i := 0; i < len(prefix); i++ {
		if prefix[i] < 0x20 || prefix[i] > 0x7e {
			return false
		}
	}
	return true
}

// RegisterSecret stores a credential copy in locked memory inside the
// custodian trust domain.
func (c *Custodian) RegisterSecret(id [16]byte, material []byte, headerName, prefix string, hosts []string, nowTick uint64) *Error {
	return c.RegisterSecretWithCapability(id, material, headerName, prefix, hosts, SecretCapability{}, nowTick)
}

// RegisterSecretWithCapability stores a credential with destination
// constraints enforced on every lease (SPEC-007 §3.11).
func (c *Custodian) RegisterSecretWithCapability(id [16]byte, material []byte, headerName, prefix string, hosts []string, cap SecretCapability, nowTick uint64) *Error {
	return c.registerSecretWithClass(id, material, headerName, prefix, hosts, cap, SecretClassDevelopment, nowTick)
}

// RegisterProductionSecretWithCapability registers a production secret. It
// refuses with ATTESTATION_REQUIRED unless hardware attestation is required,
// and with UNSUPPORTED_SUBSTRATE unless the custodian declares external
// isolation and a boot-time clock (SPEC-007 §3.2, §8).
func (c *Custodian) RegisterProductionSecretWithCapability(id [16]byte, material []byte, headerName, prefix string, hosts []string, cap SecretCapability, nowTick uint64) *Error {
	return c.registerSecretWithClass(id, material, headerName, prefix, hosts, cap, SecretClassProduction, nowTick)
}

func (c *Custodian) registerSecretWithClass(id [16]byte, material []byte, headerName, prefix string, hosts []string, cap SecretCapability, class SecretClass, nowTick uint64) *Error {
	if class != SecretClassDevelopment && class != SecretClassProduction {
		return errCode(ErrInvalidArgument, "secret class")
	}
	if class == SecretClassProduction {
		if !c.requireHardware {
			return errCode(ErrAttestationRequired, "production secret requires hardware attestation")
		}
		if !c.externalIsolation || !c.bootTimeClock {
			return errCode(ErrUnsupportedSubstrate, "production secret requires external isolation and boot-time clock")
		}
	}
	if err := cap.validate(); err != nil {
		return err
	}
	if isZero16(id) || !validSecretHeaderName(headerName) || !validSecretPrefix(prefix) {
		return errCode(ErrCustodianDenied, "secret registration arguments")
	}
	if len(hosts) == 0 || len(hosts) > MaxSecretHosts {
		return errCode(ErrCustodianDenied, "secret hosts")
	}
	hostCopy := make([]string, 0, len(hosts))
	seen := make(map[string]struct{}, len(hosts))
	for _, h := range hosts {
		if err := validateEgressHostWithMode(h, c.allowPrivateHosts); err != nil {
			return errCode(ErrCustodianDenied, "secret host invalid")
		}
		if _, dup := seen[h]; dup {
			return errCode(ErrCustodianDenied, "secret host duplicate")
		}
		seen[h] = struct{}{}
		hostCopy = append(hostCopy, h)
	}
	buf, err := newSecretBuffer(material)
	if err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, exists := c.secrets[id]; exists {
		_ = buf.zeroize()
		return errCode(ErrCustodianDenied, "secret already registered")
	}
	if len(c.secrets) >= c.maxSecrets {
		_ = buf.zeroize()
		return errCode(ErrResourceExhausted, "secret table full")
	}
	c.secrets[id] = &secretRecord{
		id:          id,
		version:     1,
		rotatedTick: nowTick,
		headerName:  headerName,
		prefix:      prefix,
		hosts:       hostCopy,
		capability:  cap,
		class:       class,
		buf:         buf,
	}
	return nil
}

// RotateSecret replaces secret material, zeroizes the old buffer, increments
// the secret version, and invalidates prior leases.
func (c *Custodian) RotateSecret(id [16]byte, material []byte, nowTick uint64) *Error {
	return c.rotateSecret(id, material, "", "", nil, false, nowTick)
}

// RotateSecretWithMetadata replaces secret material and its header, prefix,
// and host allowlist atomically, zeroizes the old buffer, increments the
// secret version, and invalidates prior leases.
func (c *Custodian) RotateSecretWithMetadata(id [16]byte, material []byte, headerName, prefix string, hosts []string, nowTick uint64) *Error {
	return c.rotateSecret(id, material, headerName, prefix, hosts, true, nowTick)
}

func (c *Custodian) rotateSecret(id [16]byte, material []byte, headerName, prefix string, hosts []string, updateMeta bool, nowTick uint64) *Error {
	var hostCopy []string
	if updateMeta {
		if isZero16(id) || !validSecretHeaderName(headerName) || !validSecretPrefix(prefix) || len(hosts) == 0 || len(hosts) > MaxSecretHosts {
			return errCode(ErrCustodianDenied, "rotate secret metadata")
		}
		hostCopy = make([]string, 0, len(hosts))
		seen := make(map[string]struct{}, len(hosts))
		for _, h := range hosts {
			if err := validateEgressHostWithMode(h, c.allowPrivateHosts); err != nil {
				return errCode(ErrCustodianDenied, "rotate secret host invalid")
			}
			if _, dup := seen[h]; dup {
				return errCode(ErrCustodianDenied, "rotate secret host duplicate")
			}
			seen[h] = struct{}{}
			hostCopy = append(hostCopy, h)
		}
	}
	buf, err := newSecretBuffer(material)
	if err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	rec, ok := c.secrets[id]
	if !ok {
		_ = buf.zeroize()
		return errCode(ErrSecretNotFound, "rotate secret")
	}
	old := rec.buf
	rec.buf = buf
	rec.version++
	rec.rotatedTick = nowTick
	if updateMeta {
		rec.headerName = headerName
		rec.prefix = prefix
		rec.hosts = hostCopy
	}
	for lid, lr := range c.leases {
		if lr.lease.SecretID == id {
			delete(c.leases, lid)
		}
	}
	if old != nil {
		if zerr := old.zeroize(); zerr != nil {
			return zerr
		}
	}
	return nil
}

// AdvanceEpochs raises the minimum accepted policy/authority epochs and
// invalidates leases bound to older epochs.
func (c *Custodian) AdvanceEpochs(policyEpoch, authorityEpoch uint64) *Error {
	if policyEpoch == 0 || authorityEpoch == 0 {
		return errCode(ErrInvalidArgument, "custodian epochs")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if policyEpoch < c.minPolicyEpoch || authorityEpoch < c.minAuthority {
		return errCode(ErrStaleEpoch, "custodian epoch regression")
	}
	c.minPolicyEpoch = policyEpoch
	c.minAuthority = authorityEpoch
	for lid, lr := range c.leases {
		if lr.lease.PolicyEpoch < c.minPolicyEpoch || lr.lease.AuthorityEpoch < c.minAuthority {
			delete(c.leases, lid)
		}
	}
	return nil
}

func (c *Custodian) rotationOverdue(rec *secretRecord, nowTick uint64) bool {
	if nowTick < rec.rotatedTick {
		return true
	}
	return nowTick-rec.rotatedTick > c.rotationMaxAge
}

func macSecretLease(key [32]byte, body []byte) [32]byte {
	m := hmac.New(sha256.New, key[:])
	m.Write([]byte(SecretLeaseDomain))
	m.Write(body)
	var out [32]byte
	copy(out[:], m.Sum(nil))
	return out
}

func encodeSecretLease(key [32]byte, l *SecretLease) ([]byte, *Error) {
	if l == nil || isZero16(l.LeaseID) || isZero16(l.WorkloadID) || isZero16(l.SecretID) ||
		isZero32(l.RequestDigest) || isZero16(l.IdempotencyKey) || l.FencingToken == 0 ||
		l.PolicyEpoch == 0 || l.AuthorityEpoch == 0 {
		return nil, errCode(ErrSecretLeaseInvalid, "lease fields")
	}
	if l.ExpiresTick <= l.IssuedTick || l.ExpiresTick-l.IssuedTick > MaxSecretLeaseTTL {
		return nil, errCode(ErrSecretLeaseInvalid, "lease ttl")
	}
	buf := make([]byte, SecretLeaseSize)
	copy(buf[0:8], SecretLeaseMagic)
	buf[8] = SecretLeaseVersion
	buf[9] = 1
	binary.LittleEndian.PutUint16(buf[10:12], 0)
	binary.LittleEndian.PutUint32(buf[12:16], SecretLeaseSize)
	copy(buf[16:32], l.LeaseID[:])
	copy(buf[32:48], l.WorkloadID[:])
	copy(buf[48:64], l.SecretID[:])
	binary.LittleEndian.PutUint64(buf[64:72], l.SecretVersion)
	copy(buf[72:104], l.RequestDigest[:])
	copy(buf[104:120], l.IdempotencyKey[:])
	binary.LittleEndian.PutUint64(buf[120:128], l.FencingToken)
	binary.LittleEndian.PutUint64(buf[128:136], l.PolicyEpoch)
	binary.LittleEndian.PutUint64(buf[136:144], l.AuthorityEpoch)
	binary.LittleEndian.PutUint64(buf[144:152], l.IssuedTick)
	binary.LittleEndian.PutUint64(buf[152:160], l.ExpiresTick)
	mac := macSecretLease(key, buf[0:160])
	copy(buf[160:192], mac[:])
	return buf, nil
}

func parseSecretLease(token []byte, key [32]byte) (*SecretLease, *Error) {
	if len(token) != SecretLeaseSize {
		return nil, errCode(ErrSecretLeaseInvalid, "lease length")
	}
	if string(token[0:8]) != SecretLeaseMagic || token[8] != SecretLeaseVersion || token[9] != 1 {
		return nil, errCode(ErrSecretLeaseInvalid, "lease magic or version")
	}
	if binary.LittleEndian.Uint16(token[10:12]) != 0 || binary.LittleEndian.Uint32(token[12:16]) != SecretLeaseSize {
		return nil, errCode(ErrSecretLeaseInvalid, "lease flags or length")
	}
	mac := macSecretLease(key, token[0:160])
	if hmac.Equal(mac[:], token[160:192]) == false {
		return nil, errCode(ErrSecretLeaseInvalid, "lease mac")
	}
	l := &SecretLease{}
	copy(l.LeaseID[:], token[16:32])
	copy(l.WorkloadID[:], token[32:48])
	copy(l.SecretID[:], token[48:64])
	l.SecretVersion = binary.LittleEndian.Uint64(token[64:72])
	copy(l.RequestDigest[:], token[72:104])
	copy(l.IdempotencyKey[:], token[104:120])
	l.FencingToken = binary.LittleEndian.Uint64(token[120:128])
	l.PolicyEpoch = binary.LittleEndian.Uint64(token[128:136])
	l.AuthorityEpoch = binary.LittleEndian.Uint64(token[136:144])
	l.IssuedTick = binary.LittleEndian.Uint64(token[144:152])
	l.ExpiresTick = binary.LittleEndian.Uint64(token[152:160])
	if isZero16(l.LeaseID) || isZero16(l.WorkloadID) || isZero16(l.SecretID) || isZero32(l.RequestDigest) ||
		isZero16(l.IdempotencyKey) || l.FencingToken == 0 || l.PolicyEpoch == 0 || l.AuthorityEpoch == 0 {
		return nil, errCode(ErrSecretLeaseInvalid, "lease zero fields")
	}
	if l.ExpiresTick <= l.IssuedTick || l.ExpiresTick-l.IssuedTick > MaxSecretLeaseTTL {
		return nil, errCode(ErrSecretLeaseInvalid, "lease ttl bounds")
	}
	return l, nil
}

// ParseLease validates token structure and MAC using the custodian key.
func (c *Custodian) ParseLease(token []byte) (*SecretLease, *Error) {
	c.mu.Lock()
	key := c.leaseKey
	c.mu.Unlock()
	return parseSecretLease(token, key)
}

// IssueLease verifies attestation freshness and issues a single-use opaque
// lease token. No secret bytes are returned.
func (c *Custodian) IssueLease(result *AttestationResult, req LeaseRequest, nowTick uint64) ([]byte, *Error) {
	if err := ValidateAttestationResult(result, nowTick); err != nil {
		return nil, err
	}
	if c.requireHardware && result.Level < AttestationLevelHardware {
		return nil, errCode(ErrAttestationRequired, "hardware attestation required")
	}
	if isZero16(req.WorkloadID) || isZero16(req.SecretID) || isZero32(req.RequestDigest) || isZero16(req.IdempotencyKey) ||
		req.FencingToken == 0 || req.PolicyEpoch == 0 || req.AuthorityEpoch == 0 {
		return nil, errCode(ErrSecretLeaseInvalid, "lease request fields")
	}
	if result.WorkloadID != req.WorkloadID {
		return nil, errCode(ErrAttestationInvalid, "lease workload mismatch")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if req.PolicyEpoch < c.minPolicyEpoch || req.AuthorityEpoch < c.minAuthority {
		return nil, errCode(ErrStaleEpoch, "lease epoch stale")
	}
	rec, ok := c.secrets[req.SecretID]
	if !ok {
		return nil, errCode(ErrSecretNotFound, "issue lease")
	}
	if rec.class == SecretClassProduction && (!c.requireHardware || result.Level < AttestationLevelHardware) {
		return nil, errCode(ErrAttestationRequired, "production lease requires hardware attestation")
	}
	if c.rotationOverdue(rec, nowTick) {
		return nil, errCode(ErrSecretRotationOverdue, "issue lease")
	}
	if len(c.leases) >= c.maxLeases {
		for lid, lr := range c.leases {
			if lr.used || nowTick >= lr.lease.ExpiresTick {
				delete(c.leases, lid)
			}
		}
		if len(c.leases) >= c.maxLeases {
			return nil, errCode(ErrResourceExhausted, "lease table full")
		}
	}
	expires := nowTick + c.leaseTTL
	if expires < nowTick {
		return nil, errCode(ErrSecretLeaseInvalid, "lease tick overflow")
	}
	var leaseID [16]byte
	for i := 0; i < 8; i++ {
		var raw [16]byte
		if _, rerr := rand.Read(raw[:]); rerr != nil {
			return nil, errCode(ErrCustodianDenied, "lease randomness")
		}
		if isZero16(raw) {
			continue
		}
		if _, dup := c.leases[raw]; dup {
			continue
		}
		leaseID = raw
		break
	}
	if isZero16(leaseID) {
		return nil, errCode(ErrCustodianDenied, "lease id generation")
	}
	lease := SecretLease{
		LeaseID:        leaseID,
		WorkloadID:     req.WorkloadID,
		SecretID:       req.SecretID,
		SecretVersion:  rec.version,
		RequestDigest:  req.RequestDigest,
		IdempotencyKey: req.IdempotencyKey,
		FencingToken:   req.FencingToken,
		PolicyEpoch:    req.PolicyEpoch,
		AuthorityEpoch: req.AuthorityEpoch,
		IssuedTick:     nowTick,
		ExpiresTick:    expires,
	}
	token, err := encodeSecretLease(c.leaseKey, &lease)
	if err != nil {
		return nil, err
	}
	c.leases[leaseID] = &leaseRecord{lease: lease}
	return token, nil
}

// UseLease verifies a single-use lease, marks it used, and performs JIT egress
// injection through the custodian-side sender. The lease is consumed even if
// the upstream call fails.
func (c *Custodian) UseLease(token []byte, req *EgressRequest, sender EgressSender, nowTick uint64) (EgressResult, *Error) {
	var out EgressResult
	if req == nil || sender == nil {
		return out, errCode(ErrCustodianDenied, "jit call arguments")
	}
	c.mu.Lock()
	lease, err := parseSecretLease(token, c.leaseKey)
	if err != nil {
		c.mu.Unlock()
		return out, err
	}
	lr, ok := c.leases[lease.LeaseID]
	if !ok {
		c.mu.Unlock()
		return out, errCode(ErrSecretLeaseInvalid, "lease unknown")
	}
	if lr.used {
		c.mu.Unlock()
		return out, errCode(ErrSecretLeaseReplayed, "lease replayed")
	}
	if nowTick >= lease.ExpiresTick {
		c.mu.Unlock()
		return out, errCode(ErrSecretLeaseExpired, "lease expired")
	}
	if lease.ExpiresTick <= lease.IssuedTick || lease.ExpiresTick-lease.IssuedTick > c.leaseTTL {
		c.mu.Unlock()
		return out, errCode(ErrSecretLeaseInvalid, "lease ttl")
	}
	if lease.PolicyEpoch < c.minPolicyEpoch || lease.AuthorityEpoch < c.minAuthority {
		c.mu.Unlock()
		return out, errCode(ErrStaleEpoch, "lease epoch stale")
	}
	if lease.WorkloadID != req.WorkloadID || lease.SecretID != req.SecretID ||
		lease.IdempotencyKey != req.IdempotencyKey || lease.RequestDigest != req.RequestDigest {
		c.mu.Unlock()
		return out, errCode(ErrSecretLeaseInvalid, "lease binding mismatch")
	}
	rec, ok := c.secrets[lease.SecretID]
	if !ok {
		c.mu.Unlock()
		return out, errCode(ErrSecretNotFound, "use lease")
	}
	if rec.version != lease.SecretVersion {
		c.mu.Unlock()
		return out, errCode(ErrSecretLeaseInvalid, "lease secret version")
	}
	if c.rotationOverdue(rec, nowTick) {
		c.mu.Unlock()
		return out, errCode(ErrSecretRotationOverdue, "use lease")
	}
	if !hostAllowed(rec.hosts, req.Host) {
		c.mu.Unlock()
		return out, errCode(ErrEgressHostDenied, "secret host policy")
	}
	if !rec.capability.allows(req) {
		c.mu.Unlock()
		return out, errCode(ErrCapabilityDenied, "secret capability")
	}
	scratch, lerr := AllocLockedBuffer(len(rec.buf.data))
	if lerr != nil {
		c.mu.Unlock()
		return out, lerr
	}
	copy(scratch.Bytes(), rec.buf.data)
	headerName := rec.headerName
	prefix := rec.prefix
	allowPrivate := c.allowPrivateHosts
	lr.used = true
	c.mu.Unlock()
	defer scratch.Zeroize()
	out, err = jitInjectWithMode(headerName, prefix, scratch.Bytes(), req, sender, allowPrivate)
	return out, err
}

// UseLeaseStream verifies a single-use lease for a content-addressed streaming
// request (SPEC-007 §3.6). It enforces capability body bounds and streams the
// body through the custodian-side sender without copying secret bytes to heap.
func (c *Custodian) UseLeaseStream(token []byte, req *StreamEgressRequest, sender StreamingSender, nowTick uint64) (EgressResult, *Error) {
	var out EgressResult
	if req == nil || sender == nil {
		return out, errCode(ErrCustodianDenied, "jit stream arguments")
	}
	if err := validateStreamRequestWithMode(req, c.allowPrivateHosts); err != nil {
		return out, err
	}
	c.mu.Lock()
	lease, err := parseSecretLease(token, c.leaseKey)
	if err != nil {
		c.mu.Unlock()
		return out, err
	}
	lr, ok := c.leases[lease.LeaseID]
	if !ok {
		c.mu.Unlock()
		return out, errCode(ErrSecretLeaseInvalid, "lease unknown")
	}
	if lr.used {
		c.mu.Unlock()
		return out, errCode(ErrSecretLeaseReplayed, "lease replayed")
	}
	if nowTick >= lease.ExpiresTick {
		c.mu.Unlock()
		return out, errCode(ErrSecretLeaseExpired, "lease expired")
	}
	if lease.ExpiresTick <= lease.IssuedTick || lease.ExpiresTick-lease.IssuedTick > c.leaseTTL {
		c.mu.Unlock()
		return out, errCode(ErrSecretLeaseInvalid, "lease ttl")
	}
	if lease.PolicyEpoch < c.minPolicyEpoch || lease.AuthorityEpoch < c.minAuthority {
		c.mu.Unlock()
		return out, errCode(ErrStaleEpoch, "lease epoch stale")
	}
	if lease.WorkloadID != req.WorkloadID || lease.SecretID != req.SecretID ||
		lease.IdempotencyKey != req.IdempotencyKey || lease.RequestDigest != req.RequestDigest {
		c.mu.Unlock()
		return out, errCode(ErrSecretLeaseInvalid, "lease binding mismatch")
	}
	rec, ok := c.secrets[lease.SecretID]
	if !ok {
		c.mu.Unlock()
		return out, errCode(ErrSecretNotFound, "use lease")
	}
	if rec.version != lease.SecretVersion {
		c.mu.Unlock()
		return out, errCode(ErrSecretLeaseInvalid, "lease secret version")
	}
	if c.rotationOverdue(rec, nowTick) {
		c.mu.Unlock()
		return out, errCode(ErrSecretRotationOverdue, "use lease")
	}
	if !hostAllowed(rec.hosts, req.Host) {
		c.mu.Unlock()
		return out, errCode(ErrEgressHostDenied, "secret host policy")
	}
	if !rec.capability.allowsStream(req) {
		c.mu.Unlock()
		return out, errCode(ErrCapabilityDenied, "secret capability")
	}
	scratch, lerr := AllocLockedBuffer(len(rec.buf.data))
	if lerr != nil {
		c.mu.Unlock()
		return out, lerr
	}
	copy(scratch.Bytes(), rec.buf.data)
	headerName := rec.headerName
	prefix := rec.prefix
	lr.used = true
	c.mu.Unlock()
	defer scratch.Zeroize()
	credBuf, cerr := AllocLockedBuffer(len(prefix) + len(scratch.Bytes()))
	if cerr != nil {
		return out, errCode(ErrCustodianDenied, "jit stream scratch lock")
	}
	defer credBuf.Zeroize()
	cred := credBuf.Bytes()
	copy(cred, prefix)
	copy(cred[len(prefix):], scratch.Bytes())
	headers := make([]UpstreamHeader, 0, len(req.Headers)+len(req.Clearing)+1)
	for _, h := range req.Headers {
		headers = append(headers, UpstreamHeader{Name: h.Name, Value: []byte(h.Value)})
	}
	if len(req.Clearing) > 0 {
		if cerr := ValidateClearingHeaders(req.Clearing); cerr != nil {
			return out, cerr
		}
		if len(headers)+len(req.Clearing)+1 > EgressMaxHeaders+MaxClearingHeaders {
			return out, errCode(ErrEgressRequestInvalid, "clearing header count")
		}
		for _, h := range req.Clearing {
			headers = append(headers, UpstreamHeader{Name: h.Name, Value: []byte(h.Value)})
		}
	}
	headers = append(headers, UpstreamHeader{Name: headerName, Value: cred, Sensitive: true})
	up := UpstreamRequest{
		Method:         req.Method,
		Host:           req.Host,
		Port:           req.Port,
		Path:           req.Path,
		Headers:        headers,
		IdempotencyKey: req.IdempotencyKey,
	}
	resp, serr := sender.SendStream(up, bytes.NewReader(req.Body), int64(len(req.Body)))
	if serr != nil {
		switch serr.Code {
		case ErrEgressRedirectBlocked:
			return out, errCode(ErrEgressRedirectBlocked, "upstream redirect blocked")
		case ErrEgressHostDenied:
			return out, errCode(ErrEgressHostDenied, "upstream host denied")
		case ErrEgressRequestInvalid:
			return out, errCode(ErrEgressRequestInvalid, "upstream request invalid")
		default:
			return out, errCode(ErrEgressFailed, "sender failed")
		}
	}
	return finalizeEgressResponse(resp, cred, scratch.Bytes())
}

// Close zeroizes and unlocks every secret buffer and clears lease state.
func (c *Custodian) Close() *Error {
	c.mu.Lock()
	defer c.mu.Unlock()
	var first *Error
	for id, rec := range c.secrets {
		if rec.buf != nil {
			if zerr := rec.buf.zeroize(); zerr != nil && first == nil {
				first = zerr
			}
		}
		delete(c.secrets, id)
	}
	for id := range c.leases {
		delete(c.leases, id)
	}
	return first
}

func (c *Custodian) MemoryLockedCount() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := 0
	for _, rec := range c.secrets {
		if rec.buf != nil && rec.buf.locked {
			n++
		}
	}
	return n
}

func (c *Custodian) SecretCount() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.secrets)
}

func (c *Custodian) LeaseCount() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.leases)
}

// ContainsSecretBytes reports whether needle occurs in haystack using
// constant-time window comparison.
func ContainsSecretBytes(haystack, needle []byte) bool {
	if len(needle) == 0 || len(haystack) < len(needle) {
		return false
	}
	for i := 0; i+len(needle) <= len(haystack); i++ {
		if subtle.ConstantTimeCompare(haystack[i:i+len(needle)], needle) == 1 {
			return true
		}
	}
	return false
}

// LeakScan returns the number of supplied workload-visible buffers that
// contain any registered secret material. It scans in place under the
// custodian lock so no additional secret copies are created.
func (c *Custodian) LeakScan(buffers [][]byte) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	leaks := 0
	for _, b := range buffers {
		for _, rec := range c.secrets {
			if rec.buf != nil && ContainsSecretBytes(b, rec.buf.data) {
				leaks++
				break
			}
		}
	}
	return leaks
}

// InternalZeroized reports whether every stored secret buffer is zeroed and
// no secret records remain. Used by self-test and same-package tests.
func (c *Custodian) InternalZeroized() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.secrets) != 0 {
		return false
	}
	return true
}

func hostAllowed(hosts []string, host string) bool {
	for _, h := range hosts {
		if h == host {
			return true
		}
	}
	return false
}

func trimASCIILower(s string) string { return strings.ToLower(s) }
