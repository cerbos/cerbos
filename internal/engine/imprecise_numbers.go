// Copyright 2021-2026 Zenauth Ltd.
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"context"
	"maps"
	"math"
	"slices"
	"strings"

	"go.uber.org/zap"
	"google.golang.org/protobuf/types/known/structpb"

	enginev1 "github.com/cerbos/cerbos/api/genpb/cerbos/engine/v1"
	"github.com/cerbos/cerbos/internal/observability/logging"
)

const (
	// Attribute numbers are IEEE 754 doubles, which cannot represent every integer from 2^53 onwards.
	// An integer of that magnitude may have been rounded before it reached the engine.
	impreciseNumberThreshold = float64(1 << 53)
	maxImpreciseNumberFields = 3
)

// impreciseNumbers collects the names of the attribute fields holding numbers that may have lost precision.
// A field is reported as the prefix followed by its own name, with an extra dot for each level of nesting:
// principal.attr.org.ids becomes "principal.attr..ids".
//
// Only the first few distinct fields are kept, while total counts every flagged number.
type impreciseNumbers struct {
	kinds  map[string]struct{}
	fields []string
	total  int
}

func (in *impreciseNumbers) scan(prefix string, attrs map[string]*structpb.Value) {
	for name, v := range attrs {
		in.visit(prefix, name, 0, v)
	}
}

func (in *impreciseNumbers) visit(prefix, name string, depth int, v *structpb.Value) {
	switch k := v.GetKind().(type) {
	case *structpb.Value_NumberValue:
		if isImpreciseNumber(k.NumberValue) {
			in.add(prefix, name, depth)
		}
	case *structpb.Value_ListValue:
		for _, elem := range k.ListValue.GetValues() {
			in.visit(prefix, name, depth, elem)
		}
	case *structpb.Value_StructValue:
		for key, field := range k.StructValue.GetFields() {
			in.visit(prefix, key, depth+1, field)
		}
	}
}

// add counts the flagged number and keeps the name of its field, unless that name is already kept or the limit is reached.
func (in *impreciseNumbers) add(prefix, name string, depth int) {
	in.total++
	if len(in.fields) >= maxImpreciseNumberFields {
		return
	}

	// Lists and batch requests repeat the same field many times, so check before building the string again.
	for _, f := range in.fields {
		if len(f) == len(prefix)+depth+len(name) &&
			strings.HasPrefix(f, prefix) &&
			strings.HasSuffix(f, name) &&
			strings.Count(f[len(prefix):len(prefix)+depth], ".") == depth {
			return
		}
	}

	in.fields = append(in.fields, prefix+strings.Repeat(".", depth)+name)
}

func isImpreciseNumber(n float64) bool {
	// NaN fails the comparison. Infinities are not rounded integers.
	n = math.Abs(n)
	return n >= impreciseNumberThreshold && !math.IsInf(n, 1)
}

// scanResource scans resource attributes and keeps the resource kind if any of them were flagged.
func (in *impreciseNumbers) scanResource(kind string, attrs map[string]*structpb.Value) {
	before := in.total
	in.scan("resource.attr.", attrs)

	if in.total > before {
		if in.kinds == nil {
			in.kinds = make(map[string]struct{})
		}
		in.kinds[kind] = struct{}{}
	}
}

func (in *impreciseNumbers) warn(ctx context.Context, principalID string) {
	if in.total == 0 {
		return
	}

	fields := []zap.Field{
		zap.String("principal_id", principalID),
		zap.Strings("fields", in.fields),
	}
	if len(in.kinds) > 0 {
		fields = append(fields, zap.Strings("resource_kinds", slices.Sorted(maps.Keys(in.kinds))))
	}
	if in.total > len(in.fields) {
		fields = append(fields, zap.Int("total", in.total))
	}

	logging.FromContext(ctx).Warn("Request attributes contain numbers of magnitude 2^53 or more, which may have lost precision: send large integers such as IDs as strings", fields...)
}

func warnImpreciseCheckInputs(ctx context.Context, inputs []*enginev1.CheckInput) {
	var (
		in            impreciseNumbers
		lastPrincipal *enginev1.Principal
		principalID   string
	)

	for _, input := range inputs {
		before := in.total

		// A principal that appears in several inputs is scanned and counted once, because the caller sent it once.
		// The Cerbos API shares one object across the batch. AuthZEN builds an object for each input, so compare the IDs too.
		if p := input.GetPrincipal(); p != lastPrincipal && (lastPrincipal == nil || p.GetId() != lastPrincipal.GetId()) {
			lastPrincipal = p
			in.scan("principal.attr.", p.GetAttr())
		}
		in.scanResource(input.GetResource().GetKind(), input.GetResource().GetAttr())

		if before == 0 && in.total > 0 {
			principalID = input.GetPrincipal().GetId()
		}
	}

	in.warn(ctx, principalID)
}

func warnImprecisePlanInput(ctx context.Context, input *enginev1.PlanResourcesInput) {
	var in impreciseNumbers
	in.scan("principal.attr.", input.GetPrincipal().GetAttr())
	in.scanResource(input.GetResource().GetKind(), input.GetResource().GetAttr())
	in.warn(ctx, input.GetPrincipal().GetId())
}
