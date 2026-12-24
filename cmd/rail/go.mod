module rail/cmd/rail

go 1.26.0

toolchain go1.26.3

require (
	github.com/cloudflare/circl v1.6.1
	rail/core v0.0.0
)

require golang.org/x/sys v0.18.0 // indirect

replace rail/core => ../../core
