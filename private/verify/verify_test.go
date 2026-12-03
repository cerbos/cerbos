// Copyright 2021-2026 Zenauth Ltd.
// SPDX-License-Identifier: Apache-2.0

package verify_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	policyv1 "github.com/cerbos/cerbos/api/genpb/cerbos/policy/v1"
	"github.com/cerbos/cerbos/internal/test"
	"github.com/cerbos/cerbos/private/engine"
	"github.com/cerbos/cerbos/private/verify"
)

func TestFiles(t *testing.T) {
	results, err := verify.Files(t.Context(), os.DirFS(test.PathToDir(t, "store")), nil, true)
	require.NoError(t, err)

	require.Equal(t, results.Summary.OverallResult, policyv1.TestResults_RESULT_PASSED)
}

func TestBundleStream(t *testing.T) {
	params := engine.BundleParams{
		BundlePath: filepath.Join(test.PathToDir(t, "bundle"), "bundle_unencrypted.crrt"),
		TempDir:    t.TempDir(),
	}

	ctx, cancelFn := context.WithCancel(t.Context())
	t.Cleanup(cancelFn)

	noOfSuites, suites, err := verify.Bundle(ctx, params, test.PathToDir(t, "store"), true)
	require.NoError(t, err)
	require.Equal(t, 3, noOfSuites)

	receivedSuites := 0
	for suite := range suites {
		receivedSuites++
		require.Equal(t, policyv1.TestResults_RESULT_PASSED, suite.Summary.OverallResult)
	}

	require.Equal(t, 3, receivedSuites)
}
