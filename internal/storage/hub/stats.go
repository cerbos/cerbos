// Copyright 2021-2026 Zenauth Ltd.
// SPDX-License-Identifier: Apache-2.0

//go:build !js && !wasm

package hub

import (
	policyv1 "github.com/cerbos/cerbos/api/genpb/cerbos/policy/v1"
	"github.com/cerbos/cerbos/internal/namer"
	"github.com/cerbos/cerbos/internal/policy"
	"github.com/cerbos/cerbos/internal/ruletable/index"
	"github.com/cerbos/cerbos/internal/storage"
	"github.com/cerbos/cerbos/internal/util"
)

const numPolicyKinds = 4

type statsCollector struct {
	policies          map[uint64]*stats
	uniqueRules       map[index.EvaluationKeyTuple]struct{}
	uniqueResources   map[uint64]struct{}
	uniqueActions     map[uint64]struct{}
	schemaRefs        map[uint64]struct{}
	hasOutput         bool
	hasScopedPolicies bool
}

type stats struct {
	kind           policy.Kind
	ruleCount      uint32
	conditionCount uint32
}

func newStatsCollector() *statsCollector {
	return &statsCollector{
		policies:        make(map[uint64]*stats),
		uniqueRules:     make(map[index.EvaluationKeyTuple]struct{}),
		uniqueResources: make(map[uint64]struct{}),
		uniqueActions:   make(map[uint64]struct{}),
		schemaRefs:      make(map[uint64]struct{}),
	}
}

func (s *statsCollector) collate() storage.RepoStats {
	is := storage.RepoStats{
		PolicyCount:           make(map[policy.Kind]int, numPolicyKinds),
		ConditionCount:        make(map[policy.Kind]int, numPolicyKinds),
		RuleCount:             make(map[policy.Kind]int, numPolicyKinds),
		MaxConditionCount:     make(map[policy.Kind]int, numPolicyKinds),
		MaxRuleCount:          make(map[policy.Kind]int, numPolicyKinds),
		AvgConditionCount:     make(map[policy.Kind]float64, numPolicyKinds),
		AvgRuleCount:          make(map[policy.Kind]float64, numPolicyKinds),
		DistinctActionCount:   len(s.uniqueActions),
		DistinctResourceCount: len(s.uniqueResources),
		SchemaCount:           len(s.schemaRefs),
		HasOutput:             s.hasOutput,
		HasScopedPolicies:     s.hasScopedPolicies,
	}

	rc := make(map[policy.Kind]int, numPolicyKinds)
	cc := make(map[policy.Kind]int, numPolicyKinds)
	for _, s := range s.policies {
		is.PolicyCount[s.kind]++

		is.ConditionCount[s.kind] += int(s.conditionCount)
		count := cc[s.kind] + 1
		avgConditionCount := is.AvgConditionCount[s.kind]
		is.AvgConditionCount[s.kind] = avgConditionCount + (float64(s.conditionCount)-avgConditionCount)/float64(count)
		cc[s.kind] = count

		if existingMaxCondCount, ok := is.MaxConditionCount[s.kind]; !ok || s.conditionCount > uint32(existingMaxCondCount) {
			is.MaxConditionCount[s.kind] = int(s.conditionCount)
		}

		is.RuleCount[s.kind] += int(s.ruleCount)
		count = rc[s.kind] + 1
		avgRuleCountForKind := is.AvgRuleCount[s.kind]
		is.AvgRuleCount[s.kind] = avgRuleCountForKind + (float64(s.ruleCount)-avgRuleCountForKind)/float64(count)
		rc[s.kind] = count

		if existingMaxRuleCount, ok := is.MaxRuleCount[s.kind]; !ok || s.ruleCount > uint32(existingMaxRuleCount) {
			is.MaxRuleCount[s.kind] = int(s.ruleCount)
		}
	}

	return is
}

func (s *statsCollector) addRow(row *index.BindingHandle, evalKey index.EvaluationKeyTuple) {
	fqn := index.HandleStr(row.OriginFqn)
	kind := policy.KindFromFQN(fqn)
	mID := namer.GenModuleIDFromFQN(fqn).RawValue()

	if _, ok := s.policies[mID]; !ok {
		s.policies[mID] = &stats{
			kind: kind,
		}
	}

	if kind == policy.ResourceKind {
		s.uniqueResources[util.HashStr(index.HandleStr(row.Resource))] = struct{}{}
	}

	if row.Action != index.EmptyHandle && kind == policy.ResourceKind {
		s.uniqueActions[util.HashStr(row.Action.Value())] = struct{}{}
	}

	if row.Core.EmitOutput != nil {
		s.hasOutput = true
	}

	if row.Scope != index.EmptyHandle {
		s.hasScopedPolicies = true
	}

	if evalKey.IsZero() {
		return
	}

	if _, ok := s.uniqueRules[evalKey]; !ok {
		s.uniqueRules[evalKey] = struct{}{}
		s.policies[mID].ruleCount++
	}

	if row.Core.Condition != nil {
		s.policies[mID].conditionCount++
	}
}

func (s *statsCollector) addSchemas(schemas *policyv1.Schemas) {
	if resourceSchema := schemas.GetResourceSchema(); resourceSchema != nil {
		s.schemaRefs[util.HashStr(resourceSchema.Ref)] = struct{}{}
	}

	if principalSchema := schemas.GetPrincipalSchema(); principalSchema != nil {
		s.schemaRefs[util.HashStr(principalSchema.Ref)] = struct{}{}
	}
}
