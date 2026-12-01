// Copyright 2021-2026 Zenauth Ltd.
// SPDX-License-Identifier: Apache-2.0

package hub_test

import (
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"

	"github.com/cerbos/cerbos/internal/namer"
	"github.com/cerbos/cerbos/internal/policy"
	"github.com/cerbos/cerbos/internal/storage"
	"github.com/cerbos/cerbos/internal/storage/hub"
	"github.com/cerbos/cerbos/internal/test"
	bundlev2 "github.com/cerbos/cloud-api/genpb/cerbos/cloud/bundle/v2"
	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/testing/protocmp"
)

func TestLocalSource(t *testing.T) {
	tctx := mkTestCtx(t)
	ls := mkLocalSource(t, tctx)

	mb, err := os.ReadFile(filepath.Join(tctx.rootDir, "manifest.json"))
	require.NoError(t, err)

	manifest := &bundlev2.Manifest{}
	require.NoError(t, protojson.Unmarshal(mb, manifest))

	t.Run("original", runLocalSourceTests(ls, manifest.PolicyIndex, manifest.Schemas))
	require.NoError(t, ls.Reload(t.Context()), "Failed to reload local source")
	t.Run("reloaded", runLocalSourceTests(ls, manifest.PolicyIndex, manifest.Schemas))

	t.Run("repoStats", runRepoStatsTest(ls, storage.RepoStats{
		PolicyCount: map[policy.Kind]int{
			policy.PrincipalKind:  11,
			policy.ResourceKind:   30,
			policy.RolePolicyKind: 8,
		},
		ConditionCount: map[policy.Kind]int{
			policy.PrincipalKind:  4,
			policy.ResourceKind:   36,
			policy.RolePolicyKind: 2,
		},
		RuleCount: map[policy.Kind]int{
			policy.PrincipalKind:  20,
			policy.ResourceKind:   79,
			policy.RolePolicyKind: 11,
		},
		MaxConditionCount: map[policy.Kind]int{
			policy.PrincipalKind:  2,
			policy.ResourceKind:   6,
			policy.RolePolicyKind: 1,
		},
		MaxRuleCount: map[policy.Kind]int{
			policy.PrincipalKind:  6,
			policy.ResourceKind:   12,
			policy.RolePolicyKind: 2,
		},
		AvgConditionCount: map[policy.Kind]float64{
			policy.PrincipalKind:  0.36363636363636365,
			policy.ResourceKind:   1.2000000000000002,
			policy.RolePolicyKind: 0.25,
		},
		AvgRuleCount: map[policy.Kind]float64{
			policy.PrincipalKind:  1.8181818181818181,
			policy.ResourceKind:   2.6333333333333333,
			policy.RolePolicyKind: 1.375,
		},
		DistinctActionCount:   46,
		DistinctResourceCount: 18,
		SchemaCount:           3,
		HasOutput:             true,
		HasScopedPolicies:     true,
	}))
}

func runLocalSourceTests(have *hub.LocalSource, policyIndex map[string]string, schemas []string) func(*testing.T) {
	return func(t *testing.T) {
		t.Run("listPolicyIDs", func(t *testing.T) {
			havePolicies, err := have.ListPolicyIDs(t.Context(), storage.ListPolicyIDsParams{IncludeDisabled: true})
			require.NoError(t, err)
			require.Len(t, havePolicies, len(policyIndex))

			for _, p := range havePolicies {
				require.Contains(t, policyIndex, namer.FQNFromPolicyKey(p), "Policy %q is not expected", p)
			}
		})

		t.Run("listSchemaIDs", func(t *testing.T) {
			haveSchemas, err := have.ListSchemaIDs(t.Context())
			require.NoError(t, err)
			require.Len(t, haveSchemas, len(schemas))

			for _, s := range haveSchemas {
				require.Contains(t, schemas, s)
			}
		})

		t.Run("loadSchema", func(t *testing.T) {
			t.Run("existing", func(t *testing.T) {
				for _, path := range schemas {
					haveSchema, err := have.LoadSchema(t.Context(), path)
					require.NoError(t, err, "Failed to get schema %q", path)
					t.Cleanup(func() { _ = haveSchema.Close() })

					require.NotNil(t, haveSchema, "Schema %q is nil", path)
				}
			})

			t.Run("nonExisting", func(t *testing.T) {
				_, err := have.LoadSchema(t.Context(), "blah")
				require.Error(t, err)
			})
		})
	}
}

func runRepoStatsTest(ls *hub.LocalSource, wantStats storage.RepoStats) func(*testing.T) {
	return func(t *testing.T) {
		t.Helper()

		haveStats := ls.RepoStats(t.Context())

		require.Empty(t,
			cmp.Diff(
				wantStats,
				haveStats,
				protocmp.Transform(),
				cmpopts.EquateApprox(0.0001, 0),
			),
		)
	}
}

type testCtx struct {
	rootDir    string
	scratchDir string
	bundlePath string
}

func mkTestCtx(t *testing.T) testCtx {
	t.Helper()

	tempDir := t.TempDir()
	scratchDir := filepath.Join(tempDir, "scratch")
	require.NoError(t, os.MkdirAll(scratchDir, 0o774))

	rootDir := test.PathToDir(t, "bundle")
	bundlePath := filepath.Join(rootDir, "bundle.crrts")

	return testCtx{
		rootDir:    rootDir,
		bundlePath: bundlePath,
		scratchDir: scratchDir,
	}
}

func mkLocalSource(t *testing.T, tctx testCtx) *hub.LocalSource {
	t.Helper()

	params := hub.LocalParams{
		BundlePath:    tctx.bundlePath,
		TempDir:       tctx.scratchDir,
		EncryptionKey: loadEncryptionKey(t, tctx),
	}

	ls, err := hub.NewLocalSource(t.Context(), params)
	require.NoError(t, err, "Failed to create local source")
	t.Cleanup(func() {
		require.NoError(t, ls.Close(), "Failed to close local source")
	})

	return ls
}

func loadEncryptionKey(t *testing.T, tCtx testCtx) []byte {
	t.Helper()

	keyBytes, err := os.ReadFile(filepath.Join(tCtx.rootDir, "encryption_key.txt"))
	require.NoError(t, err, "Failed to read encryption key")

	encryptionKey, err := hex.DecodeString(string(keyBytes))
	require.NoError(t, err, "Failed to decode encryption key")

	return encryptionKey
}
