// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"testing"
)

// TestMain lets the compiled test binary act as the rail CLI helper for
// isolation/self-test probes (which re-exec os.Executable()). Without this,
// Linux sandbox/native probe children would start the test runner recursively
// instead of executing the helper entrypoint.
func TestMain(m *testing.M) {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "__sandbox-init", "--__sandbox-init":
			os.Exit(runSandboxInit(os.Args[2:]))
		case "__native-isolate-init", "--__native-isolate-init":
			os.Exit(runNativeIsolateInit(os.Args[2:]))
		case "__isolation-probe", "--__isolation-probe":
			os.Exit(runIsolationProbe(os.Args[2:]))
		}
	}
	os.Exit(m.Run())
}
