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

func TestWarnImpreciseNumbers(t *testing.T) {
	const limit = float64(1 << 53)

	observe := func() (context.Context, *observer.ObservedLogs) {
		core, logs := observer.New(zapcore.WarnLevel)
		return logging.ToContext(t.Context(), zap.New(core)), logs
	}

	bigPrincipal := &enginev1.Principal{Id: "alice", Roles: []string{"user"}, Attr: mkAttrs(t, map[string]any{"tenant_id": limit})}
	smallPrincipal := &enginev1.Principal{Id: "bob", Roles: []string{"user"}, Attr: mkAttrs(t, map[string]any{"tenant_id": 42})}
	resource := func(id string, tenantID float64) *enginev1.Resource {
		return &enginev1.Resource{Kind: "doc", Id: id, Attr: mkAttrs(t, map[string]any{"tenant_id": tenantID})}
	}

	t.Run("check without large numbers", func(t *testing.T) {
		ctx, logs := observe()
		warnImpreciseCheckInputs(ctx, []*enginev1.CheckInput{mkCheckInput(smallPrincipal, resource("r1", 42))})
		require.Zero(t, logs.Len())
	})

	t.Run("check with up to three fields", func(t *testing.T) {
		ctx, logs := observe()
		warnImpreciseCheckInputs(ctx, []*enginev1.CheckInput{
			mkCheckInput(bigPrincipal, resource("r1", limit+2)),
			mkCheckInput(bigPrincipal, resource("r2", 42)),
		})

		require.Equal(t, 1, logs.Len())
		fields := logs.All()[0].ContextMap()
		require.Equal(t, "alice", fields["principal_id"])
		require.Equal(t, []any{"doc"}, fields["resource_kinds"])
		require.Equal(t, []any{"principal.attr.tenant_id", "resource.attr.tenant_id"}, fields["fields"])
		require.NotContains(t, fields, "total")
	})

	t.Run("check with several resource kinds", func(t *testing.T) {
		ctx, logs := observe()
		res := func(kind string, tenantID float64) *enginev1.Resource {
			return &enginev1.Resource{Kind: kind, Id: "r", Attr: mkAttrs(t, map[string]any{"tenant_id": tenantID})}
		}
		p := smallPrincipal
		warnImpreciseCheckInputs(ctx, []*enginev1.CheckInput{
			mkCheckInput(p, res("doc", limit)),
			mkCheckInput(p, res("clean", 42)),
			mkCheckInput(p, res("album", limit)),
			mkCheckInput(p, res("doc", limit)),
			mkCheckInput(p, res("photo", limit)),
			mkCheckInput(p, res("video", limit)),
		})

		require.Equal(t, 1, logs.Len())
		fields := logs.All()[0].ContextMap()
		require.Equal(t, []any{"album", "doc", "photo", "video"}, fields["resource_kinds"])
		require.Equal(t, []any{"resource.attr.tenant_id"}, fields["fields"])
		require.EqualValues(t, 5, fields["total"])
	})

	t.Run("different principals are counted separately", func(t *testing.T) {
		ctx, logs := observe()
		carol := &enginev1.Principal{Id: "carol", Roles: []string{"user"}, Attr: mkAttrs(t, map[string]any{"tenant_id": limit})}
		warnImpreciseCheckInputs(ctx, []*enginev1.CheckInput{
			mkCheckInput(bigPrincipal, resource("r1", 42)),
			mkCheckInput(carol, resource("r2", 42)),
		})

		require.Equal(t, 1, logs.Len())
		fields := logs.All()[0].ContextMap()
		require.Equal(t, []any{"principal.attr.tenant_id"}, fields["fields"])
		require.EqualValues(t, 2, fields["total"])
	})

	t.Run("total is the same for shared and separate principals", func(t *testing.T) {
		total := func(principals ...*enginev1.Principal) any {
			ctx, logs := observe()
			inputs := make([]*enginev1.CheckInput, len(principals))
			for i, p := range principals {
				inputs[i] = mkCheckInput(p, resource("r1", limit))
			}
			warnImpreciseCheckInputs(ctx, inputs)

			require.Equal(t, 1, logs.Len())
			return logs.All()[0].ContextMap()["total"]
		}

		clone := func() *enginev1.Principal { return proto.Clone(bigPrincipal).(*enginev1.Principal) }
		require.EqualValues(t, 4, total(bigPrincipal, bigPrincipal, bigPrincipal))
		require.Equal(t, total(bigPrincipal, bigPrincipal, bigPrincipal), total(clone(), clone(), clone()))
	})

	t.Run("check with more than three fields", func(t *testing.T) {
		ctx, logs := observe()
		res := &enginev1.Resource{Kind: "doc", Id: "r1", Attr: mkAttrs(t, map[string]any{"a": limit, "b": limit, "c": limit, "d": 1})}
		// The principal number is counted once, plus three resource numbers for each input.
		warnImpreciseCheckInputs(ctx, []*enginev1.CheckInput{mkCheckInput(bigPrincipal, res), mkCheckInput(bigPrincipal, res)})

		require.Equal(t, 1, logs.Len())
		fields := logs.All()[0].ContextMap()
		require.Len(t, fields["fields"], maxImpreciseNumberFields)
		require.EqualValues(t, 7, fields["total"])
	})

	t.Run("plan", func(t *testing.T) {
		ctx, logs := observe()
		warnImprecisePlanInput(ctx, &enginev1.PlanResourcesInput{
			Principal: bigPrincipal,
			Resource:  &enginev1.PlanResourcesInput_Resource{Kind: "doc", Attr: mkAttrs(t, map[string]any{"tenant_id": 42})},
		})

		require.Equal(t, 1, logs.Len())
		fields := logs.All()[0].ContextMap()
		require.Equal(t, "alice", fields["principal_id"])
		// Only the principal is flagged, so no resource kind is reported.
		require.NotContains(t, fields, "resource_kinds")
		require.Equal(t, []any{"principal.attr.tenant_id"}, fields["fields"])
	})
}

func BenchmarkImpreciseNumbersScan(b *testing.B) {
	attrs := mkAttrs(b, map[string]any{
		"tenant_id":  12345,
		"department": "engineering",
		"active":     true,
		"teams":      []any{"a", "b", "c", 1, 2, 3},
		"profile":    map[string]any{"age": 30, "geo": map[string]any{"lat": 37.78, "lon": -122.42}, "tags": []any{"x", "y"}},
	})

	b.ReportAllocs()
	for b.Loop() {
		var in impreciseNumbers
		in.scan("principal.attr.", attrs)
		if in.total != 0 {
			b.Fatal("unexpected imprecise numbers")
		}
	}
}

func BenchmarkWarnImpreciseCheckInputs(b *testing.B) {
	attrs := map[string]any{
		"tenant_id":  12345,
		"department": "engineering",
		"teams":      []any{"a", "b", "c", 1, 2, 3},
		"profile":    map[string]any{"age": 30, "geo": map[string]any{"lat": 37.78, "lon": -122.42}},
	}
	principal := &enginev1.Principal{Id: "alice", Roles: []string{"user"}, Attr: mkAttrs(b, attrs)}
	inputs := make([]*enginev1.CheckInput, 10)
	for i := range inputs {
		inputs[i] = mkCheckInput(principal, &enginev1.Resource{Kind: "doc", Id: "r", Attr: mkAttrs(b, attrs)})
	}
	ctx := b.Context()

	b.ReportAllocs()
	for b.Loop() {
		warnImpreciseCheckInputs(ctx, inputs)
	}
}
