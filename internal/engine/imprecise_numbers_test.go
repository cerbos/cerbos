// Copyright 2021-2026 Zenauth Ltd.
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"context"
	"math"
	"testing"

	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/structpb"

	enginev1 "github.com/cerbos/cerbos/api/genpb/cerbos/engine/v1"
	"github.com/cerbos/cerbos/internal/observability/logging"
)

func mkAttrs(tb testing.TB, m map[string]any) map[string]*structpb.Value {
	tb.Helper()

	s, err := structpb.NewStruct(m)
	require.NoError(tb, err)
	return s.GetFields()
}

func mkCheckInput(principal *enginev1.Principal, resource *enginev1.Resource) *enginev1.CheckInput {
	return &enginev1.CheckInput{Principal: principal, Resource: resource}
}

func TestImpreciseNumbersScan(t *testing.T) {
	const limit = float64(1 << 53)

	testCases := []struct {
		name       string
		attrs      map[string]any
		wantFields []string
	}{
		{name: "empty"},
		{name: "largest safe integer", attrs: map[string]any{"id": limit - 1, "neg": -(limit - 1)}},
		{name: "threshold", attrs: map[string]any{"id": limit}, wantFields: []string{"principal.attr.id"}},
		{name: "negative threshold", attrs: map[string]any{"id": -limit}, wantFields: []string{"principal.attr.id"}},
		{name: "large float", attrs: map[string]any{"x": 1e300}, wantFields: []string{"principal.attr.x"}},
		{name: "non finite", attrs: map[string]any{"nan": math.NaN(), "inf": math.Inf(1), "ninf": math.Inf(-1)}},
		{name: "other kinds", attrs: map[string]any{"s": "9007199254740993", "b": true, "n": nil, "f": 1.5}},
		{
			name:       "nested",
			attrs:      map[string]any{"org": map[string]any{"ids": []any{1, "x", limit + 2}}},
			wantFields: []string{"principal.attr..ids"},
		},
		{
			name:       "list of structs",
			attrs:      map[string]any{"teams": []any{map[string]any{"id": 1}, map[string]any{"id": limit}}},
			wantFields: []string{"principal.attr..id"},
		},
		{
			name:       "deeply nested",
			attrs:      map[string]any{"a": map[string]any{"b": []any{map[string]any{"c": limit}}, "c": limit}, "c": limit},
			wantFields: []string{"principal.attr...c", "principal.attr..c", "principal.attr.c"},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			var in impreciseNumbers
			in.scan("principal.attr.", mkAttrs(t, tc.attrs))
			require.ElementsMatch(t, tc.wantFields, in.fields)
		})
	}

	t.Run("field is reported once", func(t *testing.T) {
		var in impreciseNumbers
		attrs := mkAttrs(t, map[string]any{"ids": []any{limit, limit, limit}})
		in.scan("resource.attr.", attrs)
		in.scan("resource.attr.", attrs)
		require.Equal(t, []string{"resource.attr.ids"}, in.fields)
		require.Equal(t, 6, in.total)
	})
}
