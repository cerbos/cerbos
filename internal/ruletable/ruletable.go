// Copyright 2021-2026 Zenauth Ltd.
// SPDX-License-Identifier: Apache-2.0

package ruletable

import (
	"context"
	"fmt"
	"io"
	"iter"
	"os"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"sync"

	"cel.dev/cel-go/cel"
	"google.golang.org/protobuf/types/known/structpb"

	effectv1 "github.com/cerbos/cerbos/api/genpb/cerbos/effect/v1"
	policyv1 "github.com/cerbos/cerbos/api/genpb/cerbos/policy/v1"
	runtimev1 "github.com/cerbos/cerbos/api/genpb/cerbos/runtime/v1"
	"github.com/cerbos/cerbos/internal/conditions"
	"github.com/cerbos/cerbos/internal/engine/policyloader"
	"github.com/cerbos/cerbos/internal/evaluator"
	"github.com/cerbos/cerbos/internal/namer"
	"github.com/cerbos/cerbos/internal/observability/logging"
	"github.com/cerbos/cerbos/internal/policy/scopeperms"
	"github.com/cerbos/cerbos/internal/ruletable/index"
	"github.com/cerbos/cerbos/internal/ruletable/planner"
	"github.com/cerbos/cerbos/internal/schema"
	"github.com/cerbos/cerbos/internal/util"
)

type compilerVersionMigration func(*runtimev1.RuleTable) error

var (
	compilerVersionMigrations = []compilerVersionMigration{
		migrateFromCompilerVersion0To1,
		migrateFromCompilerVersion1To2,
		migrateFromCompilerVersion2To3,
	}

	compilerVersion = uint32(len(compilerVersionMigrations))
)

const (
	conditionNotSatisfied   = "Condition not satisfied"
	noMatchScopePermissions = "NO_MATCH_FOR_SCOPE_PERMISSIONS"
	noPolicyMatch           = "NO_MATCH"
)

func NewProtoRuletable() *runtimev1.RuleTable {
	return &runtimev1.RuleTable{
		Rules:                   []*runtimev1.RuleTable_RuleRow{},
		Schemas:                 make(map[uint64]*policyv1.Schemas),
		Meta:                    make(map[uint64]*runtimev1.RuleTableMetadata),
		ScopeParentRoles:        make(map[string]*runtimev1.RuleTable_RoleParentRoles), //nolint:staticcheck
		VersionScopeParentRoles: make(map[string]*runtimev1.RuleTable_ScopeParentRoles),
		PolicyDerivedRoles:      make(map[uint64]*runtimev1.RuleTable_PolicyDerivedRoles),
		JsonSchemas:             make(map[string]*runtimev1.RuleTable_JSONSchema),
		CompilerVersion:         compilerVersion,
	}
}

func LoadPolicies(ctx context.Context, rt *runtimev1.RuleTable, pl policyloader.PolicyLoader) error {
	rps, err := pl.GetAll(ctx)
	if err != nil {
		return fmt.Errorf("failed to get all policies: %w", err)
	}

	m := make([][]*runtimev1.RuleTable_RuleRow, 0, len(rps))
	total := 0
	for _, p := range rps {
		rules := AddPolicy(rt, p)
		m = append(m, rules)
		total += len(rules)
	}

	rt.Rules = make([]*runtimev1.RuleTable_RuleRow, 0, total)
	for _, rules := range m {
		rt.Rules = append(rt.Rules, rules...)
	}

	return nil
}

// LoadPoliciesIter is the streaming equivalent of LoadPolicies: it consumes compiled
// policy sets one at a time.
func LoadPoliciesIter(rt *runtimev1.RuleTable, policySets iter.Seq2[*runtimev1.RunnablePolicySet, error]) error {
	return LoadPoliciesIterFunc(rt, policySets, func(row *runtimev1.RuleTable_RuleRow) error {
		rt.Rules = append(rt.Rules, row)
		return nil
	})
}

// LoadPoliciesIterFunc is like LoadPoliciesIter, but each rule row is passed to onRow
// instead of being appended to rt.Rules.
func LoadPoliciesIterFunc(rt *runtimev1.RuleTable, policySets iter.Seq2[*runtimev1.RunnablePolicySet, error], onRow func(*runtimev1.RuleTable_RuleRow) error) error {
	for rps, err := range policySets {
		if err != nil {
			return fmt.Errorf("failed to get compiled policy set: %w", err)
		}

		if rps == nil {
			continue
		}

		for _, row := range AddPolicy(rt, rps) {
			if err := onRow(row); err != nil {
				return err
			}
		}
	}

	return nil
}

func LoadSchemas(ctx context.Context, rt *runtimev1.RuleTable, sl schema.Loader) error {
	if err := buildRawSchemas(ctx, rt, schema.StaticResolver(sl)); err != nil {
		return err
	}

	return nil
}

func AddPolicy(rt *runtimev1.RuleTable, rps *runtimev1.RunnablePolicySet) []*runtimev1.RuleTable_RuleRow {
	switch rps.PolicySet.(type) {
	case *runtimev1.RunnablePolicySet_ResourcePolicy:
		return addResourcePolicy(rt, rps.GetResourcePolicy())
	case *runtimev1.RunnablePolicySet_RolePolicy:
		return addRolePolicy(rt, rps.GetRolePolicy())
	case *runtimev1.RunnablePolicySet_PrincipalPolicy:
		return addPrincipalPolicy(rt, rps.GetPrincipalPolicy())
	}

	return nil
}

func addPrincipalPolicy(rt *runtimev1.RuleTable, rpps *runtimev1.RunnablePrincipalPolicySet) (res []*runtimev1.RuleTable_RuleRow) {
	principalID := rpps.Meta.Principal

	policies := rpps.GetPolicies()
	if len(policies) == 0 {
		return res
	}

	// We only process the first of principal policy sets as it's assumed parent scopes are handled in separate calls
	p := policies[0]

	moduleID := namer.GenModuleIDFromFQN(rpps.Meta.Fqn)
	rt.Meta[moduleID.RawValue()] = &runtimev1.RuleTableMetadata{
		Fqn:              rpps.Meta.Fqn,
		Name:             &runtimev1.RuleTableMetadata_Principal{Principal: principalID},
		Version:          rpps.Meta.Version,
		SourceAttributes: rpps.Meta.SourceAttributes,
		Annotations:      rpps.Meta.Annotations,
	}

	scopePermissions := p.ScopePermissions
	if scopePermissions == policyv1.ScopePermissions_SCOPE_PERMISSIONS_UNSPECIFIED {
		scopePermissions = policyv1.ScopePermissions_SCOPE_PERMISSIONS_OVERRIDE_PARENT
	}

	if len(p.ResourceRules) == 0 {
		// Cover the edge case where a policy is created with no rules (useful in the multitenant case
		// where a tenant might want to "inherit" the permissions of the parent by immediately falling
		// through). We do this by creating a noop row in the rule table which means we bypass the
		// "policy does not exist in the scope" during evaluation.
		res = append(res, &runtimev1.RuleTable_RuleRow{
			OriginFqn:         rpps.Meta.Fqn,
			Scope:             p.Scope,
			ScopePermissions:  scopePermissions,
			Version:           rpps.Meta.Version,
			Principal:         principalID,
			PolicyKind:        policyv1.Kind_KIND_PRINCIPAL,
			Params:            &runtimev1.RuleTable_RuleRow_Params{},
			DerivedRoleParams: &runtimev1.RuleTable_RuleRow_Params{},
		})
	}

	for resource, resourceRules := range p.ResourceRules {
		for ruleIdx, rule := range resourceRules.ActionRules {
			emitOutput := rule.EmitOutput
			if emitOutput == nil && rule.Output != nil { //nolint:staticcheck
				emitOutput = &runtimev1.Output{
					When: &runtimev1.Output_When{
						RuleActivated: rule.Output, //nolint:staticcheck
					},
				}
			}

			// Rule names only have to be unique within a resource, so the resource is part of the key.
			ruleFqn := namer.RuleFQN(rt.Meta[moduleID.RawValue()], p.Scope, rule.Name)
			evaluationKey := fmt.Sprintf("%s#%s#%s", namer.PrincipalPolicyFQN(principalID, rpps.Meta.Version, p.Scope), ruleFqn, resource)

			row := &runtimev1.RuleTable_RuleRow{
				OriginFqn: rpps.Meta.Fqn,
				Resource:  namer.SanitizedResource(resource),
				// Since principal policies don't have explicit roles, we use "*" to match any role
				Role: "*",
				ActionSet: &runtimev1.RuleTable_RuleRow_Action{
					Action: rule.Action,
				},
				Condition:        rule.Condition,
				Effect:           rule.Effect,
				Scope:            p.Scope,
				ScopePermissions: scopePermissions,
				Version:          rpps.Meta.Version,
				EmitOutput:       emitOutput,
				Name:             rule.Name,
				Principal:        principalID,
				Params: &runtimev1.RuleTable_RuleRow_Params{
					OrderedVariables: p.OrderedVariables,
					Constants:        p.Constants,
				},
				EvaluationKey: evaluationKey,
				EvaluationKeyTuple: &runtimev1.EvaluationKeyTuple{
					Prefix:    namer.PrincipalPoliciesPrefix,
					Resource:  resource,
					Principal: principalID,
					Version:   rpps.Meta.Version,
					Scope:     p.Scope,
					RuleName:  rule.Name,
					RuleId:    uint32(ruleIdx), //nolint:gosec
				},
				PolicyKind: policyv1.Kind_KIND_PRINCIPAL,
			}

			if p.ScopePermissions == policyv1.ScopePermissions_SCOPE_PERMISSIONS_REQUIRE_PARENTAL_CONSENT_FOR_ALLOWS &&
				row.Effect == effectv1.Effect_EFFECT_ALLOW &&
				row.Condition != nil {
				row.Condition = &runtimev1.Condition{
					Op: &runtimev1.Condition_None{
						None: &runtimev1.Condition_ExprList{
							Expr: []*runtimev1.Condition{row.Condition},
						},
					},
				}
				row.Effect = effectv1.Effect_EFFECT_DENY
			}

			res = append(res, row)
		}
	}

	return res
}

func addResourcePolicy(rt *runtimev1.RuleTable, rrps *runtimev1.RunnableResourcePolicySet) (res []*runtimev1.RuleTable_RuleRow) {
	sanitizedResource := namer.SanitizedResource(rrps.Meta.Resource)

	policies := rrps.GetPolicies()
	if len(policies) == 0 {
		return res
	}

	// we only process the first of resource policy sets as it's assumed parent scopes are handled in separate calls
	p := rrps.GetPolicies()[0]

	moduleID := namer.GenModuleIDFromFQN(rrps.Meta.Fqn)
	if rrps.Schemas != nil {
		rt.Schemas[moduleID.RawValue()] = rrps.Schemas
	}
	rt.Meta[moduleID.RawValue()] = &runtimev1.RuleTableMetadata{
		Fqn:              rrps.Meta.Fqn,
		Name:             &runtimev1.RuleTableMetadata_Resource{Resource: sanitizedResource},
		Version:          rrps.Meta.Version,
		SourceAttributes: rrps.Meta.SourceAttributes,
		Annotations:      rrps.Meta.Annotations,
	}

	if len(p.DerivedRoles) > 0 {
		rt.PolicyDerivedRoles[moduleID.RawValue()] = &runtimev1.RuleTable_PolicyDerivedRoles{DerivedRoles: p.DerivedRoles}
	}

	scopePermissions := p.ScopePermissions
	if scopePermissions == policyv1.ScopePermissions_SCOPE_PERMISSIONS_UNSPECIFIED {
		scopePermissions = policyv1.ScopePermissions_SCOPE_PERMISSIONS_OVERRIDE_PARENT
	}

	if len(p.Rules) == 0 {
		// Cover the edge case where a policy is created with no rules (useful in the multitenant case
		// where a tenant might want to "inherit" the permissions of the parent by immediately falling
		// through). We do this by creating a noop row in the rule table which means we bypass the
		// "policy does not exist in the scope" during evaluation.
		res = append(res, &runtimev1.RuleTable_RuleRow{
			OriginFqn:         rrps.Meta.Fqn,
			Resource:          sanitizedResource,
			Scope:             p.Scope,
			ScopePermissions:  scopePermissions,
			Version:           rrps.Meta.Version,
			PolicyKind:        policyv1.Kind_KIND_RESOURCE,
			Params:            &runtimev1.RuleTable_RuleRow_Params{},
			DerivedRoleParams: &runtimev1.RuleTable_RuleRow_Params{},
		})
	}

	for ruleIdx, rule := range p.Rules {
		emitOutput := rule.EmitOutput
		if emitOutput == nil && rule.Output != nil { //nolint:staticcheck
			emitOutput = &runtimev1.Output{
				When: &runtimev1.Output_When{
					RuleActivated: rule.Output, //nolint:staticcheck
				},
			}
		}

		ruleFqn := namer.RuleFQN(rt.Meta[moduleID.RawValue()], p.Scope, rule.Name)
		evaluationKey := fmt.Sprintf("%s#%s", namer.ResourcePolicyFQN(sanitizedResource, rrps.Meta.Version, p.Scope), ruleFqn)

		for a := range rule.Actions {
			for r := range rule.Roles {
				row := &runtimev1.RuleTable_RuleRow{
					OriginFqn: rrps.Meta.Fqn,
					Resource:  sanitizedResource,
					Role:      r,
					ActionSet: &runtimev1.RuleTable_RuleRow_Action{
						Action: a,
					},
					Condition:        rule.Condition,
					Effect:           rule.Effect,
					Scope:            p.Scope,
					ScopePermissions: scopePermissions,
					Version:          rrps.Meta.Version,
					EmitOutput:       emitOutput,
					Name:             rule.Name,
					Params: &runtimev1.RuleTable_RuleRow_Params{
						OrderedVariables: p.OrderedVariables,
						Constants:        p.Constants,
					},
					EvaluationKey: evaluationKey,
					EvaluationKeyTuple: &runtimev1.EvaluationKeyTuple{
						Prefix:   namer.ResourcePoliciesPrefix,
						Resource: sanitizedResource,
						Version:  rrps.Meta.Version,
						Scope:    p.Scope,
						RuleName: rule.Name,
						RuleId:   uint32(ruleIdx), //nolint:gosec
					},
					PolicyKind: policyv1.Kind_KIND_RESOURCE,
				}

				if p.ScopePermissions == policyv1.ScopePermissions_SCOPE_PERMISSIONS_REQUIRE_PARENTAL_CONSENT_FOR_ALLOWS &&
					row.Effect == effectv1.Effect_EFFECT_ALLOW &&
					row.Condition != nil {
					row.Condition = &runtimev1.Condition{
						Op: &runtimev1.Condition_None{
							None: &runtimev1.Condition_ExprList{
								Expr: []*runtimev1.Condition{row.Condition},
							},
						},
					}
					row.Effect = effectv1.Effect_EFFECT_DENY
				}

				res = append(res, row)
			}

			// merge derived roles as roles with added conditions
			for dr := range rule.DerivedRoles {
				if rdr, ok := p.DerivedRoles[dr]; ok {
					evaluationKey := fmt.Sprintf("%s#%s", namer.DerivedRolesFQN(dr), ruleFqn)
					for pr := range rdr.ParentRoles {
						row := &runtimev1.RuleTable_RuleRow{
							OriginFqn: rrps.Meta.Fqn,
							Resource:  sanitizedResource,
							Role:      pr,
							ActionSet: &runtimev1.RuleTable_RuleRow_Action{
								Action: a,
							},
							Condition:            rule.Condition,
							DerivedRoleCondition: rdr.Condition,
							Effect:               rule.Effect,
							Scope:                p.Scope,
							ScopePermissions:     scopePermissions,
							Version:              rrps.Meta.Version,
							OriginDerivedRole:    dr,
							EmitOutput:           emitOutput,
							Name:                 rule.Name,
							Params: &runtimev1.RuleTable_RuleRow_Params{
								OrderedVariables: p.OrderedVariables,
								Constants:        p.Constants,
							},
							DerivedRoleParams: &runtimev1.RuleTable_RuleRow_Params{
								OrderedVariables: rdr.OrderedVariables,
								Constants:        rdr.Constants,
							},
							EvaluationKey: evaluationKey,
							EvaluationKeyTuple: &runtimev1.EvaluationKeyTuple{
								Prefix:      namer.DerivedRolesPrefix,
								Resource:    sanitizedResource,
								DerivedRole: dr,
								Version:     rrps.Meta.Version,
								Scope:       p.Scope,
								RuleName:    rule.Name,
								RuleId:      uint32(ruleIdx), //nolint:gosec
							},
							PolicyKind: policyv1.Kind_KIND_RESOURCE,
						}

						if p.ScopePermissions == policyv1.ScopePermissions_SCOPE_PERMISSIONS_REQUIRE_PARENTAL_CONSENT_FOR_ALLOWS &&
							row.Effect == effectv1.Effect_EFFECT_ALLOW &&
							row.Condition != nil {
							row.Condition = &runtimev1.Condition{
								Op: &runtimev1.Condition_None{
									None: &runtimev1.Condition_ExprList{
										Expr: []*runtimev1.Condition{row.Condition},
									},
								},
							}
							row.Effect = effectv1.Effect_EFFECT_DENY
						}

						res = append(res, row)
					}
				}
			}
		}
	}

	return res
}

func addRolePolicy(rt *runtimev1.RuleTable, p *runtimev1.RunnableRolePolicySet) (res []*runtimev1.RuleTable_RuleRow) {
	moduleID := namer.GenModuleIDFromFQN(p.Meta.Fqn)
	rt.Meta[moduleID.RawValue()] = &runtimev1.RuleTableMetadata{
		Fqn:              p.Meta.Fqn,
		Name:             &runtimev1.RuleTableMetadata_Role{Role: p.Role},
		Version:          p.Meta.Version,
		SourceAttributes: p.Meta.SourceAttributes,
		Annotations:      p.Meta.Annotations,
	}

	n := len(res)
	for resource, rl := range p.Resources {
		for idx, rule := range rl.Rules {
			res = append(res, &runtimev1.RuleTable_RuleRow{
				OriginFqn: p.Meta.Fqn,
				Role:      p.Role,
				Resource:  resource,
				ActionSet: &runtimev1.RuleTable_RuleRow_AllowActions_{
					AllowActions: &runtimev1.RuleTable_RuleRow_AllowActions{
						Actions: rule.AllowActions,
					},
				},
				Condition:  rule.Condition,
				EmitOutput: rule.EmitOutput,
				Name:       rule.Name,
				Scope:      p.Scope,
				Version:    p.Meta.Version,
				Params: &runtimev1.RuleTable_RuleRow_Params{
					OrderedVariables: p.OrderedVariables,
					Constants:        p.Constants,
				},
				EvaluationKey: fmt.Sprintf("%s#%s_%s_rule-%03d", namer.PolicyKeyFromFQN(namer.RolePolicyFQN(p.Role, p.Meta.Version, p.Scope)), p.Role, resource, idx),
				EvaluationKeyTuple: &runtimev1.EvaluationKeyTuple{
					Prefix:   namer.RolePoliciesPrefix,
					Resource: resource,
					Role:     p.Role,
					Version:  p.Meta.Version,
					Scope:    p.Scope,
					RuleId:   uint32(idx), //nolint:gosec
				},
				PolicyKind:     policyv1.Kind_KIND_RESOURCE,
				FromRolePolicy: true,
			})
		}
	}

	// Check if the policy was empty and no rules were added
	if len(res) == n {
		// A role policy without rules allows nothing, so every action on every resource must be denied
		// for the role. The implicit DENYs are derived from the role policy rows in the index, so add a
		// row that matches no resource and allows no action to make the role policy known to it.
		res = append(res, &runtimev1.RuleTable_RuleRow{
			OriginFqn: p.Meta.Fqn,
			Role:      p.Role,
			ActionSet: &runtimev1.RuleTable_RuleRow_AllowActions_{
				AllowActions: &runtimev1.RuleTable_RuleRow_AllowActions{},
			},
			Scope:          p.Scope,
			Version:        p.Meta.Version,
			Params:         &runtimev1.RuleTable_RuleRow_Params{},
			PolicyKind:     policyv1.Kind_KIND_RESOURCE,
			FromRolePolicy: true,
		})
	}
	setRoleParentRoles(rt, p.Meta.Version, p.Scope, p.Role, p.ParentRoles)

	return res
}

// setRoleParentRoles records the parent roles declared by the role policy identified by version, scope and role.
// ScopeParentRoles is not version aware and is only maintained for readers that haven't moved to
// VersionScopeParentRoles. When several versions of the role policy exist, it holds the parent roles of
// the version that sorts first, so that the result doesn't depend on the order the policies are added in.
func setRoleParentRoles(rt *runtimev1.RuleTable, version, scope, role string, parentRoles []string) {
	pr := &runtimev1.RuleTable_RoleParentRoles_ParentRoles{Roles: parentRoles}

	setVersionRoleParentRoles(rt, version, scope, role, pr)

	for v, scopes := range rt.VersionScopeParentRoles {
		if v < version {
			if _, ok := scopes.GetScopes()[scope].GetRoleParentRoles()[role]; ok {
				return
			}
		}
	}

	if rt.ScopeParentRoles == nil { //nolint:staticcheck
		rt.ScopeParentRoles = make(map[string]*runtimev1.RuleTable_RoleParentRoles) //nolint:staticcheck
	}
	setScopeRoleParentRoles(rt.ScopeParentRoles, scope, role, pr) //nolint:staticcheck
}

func setVersionRoleParentRoles(rt *runtimev1.RuleTable, version, scope, role string, pr *runtimev1.RuleTable_RoleParentRoles_ParentRoles) {
	if rt.VersionScopeParentRoles == nil {
		rt.VersionScopeParentRoles = make(map[string]*runtimev1.RuleTable_ScopeParentRoles)
	}
	scopes, ok := rt.VersionScopeParentRoles[version]
	if !ok || scopes == nil {
		scopes = &runtimev1.RuleTable_ScopeParentRoles{}
		rt.VersionScopeParentRoles[version] = scopes
	}
	if scopes.Scopes == nil {
		scopes.Scopes = make(map[string]*runtimev1.RuleTable_RoleParentRoles)
	}
	setScopeRoleParentRoles(scopes.Scopes, scope, role, pr)
}

func setScopeRoleParentRoles(m map[string]*runtimev1.RuleTable_RoleParentRoles, scope, role string, pr *runtimev1.RuleTable_RoleParentRoles_ParentRoles) {
	roles, ok := m[scope]
	if !ok || roles == nil {
		roles = &runtimev1.RuleTable_RoleParentRoles{}
		m[scope] = roles
	}
	if roles.RoleParentRoles == nil {
		roles.RoleParentRoles = make(map[string]*runtimev1.RuleTable_RoleParentRoles_ParentRoles)
	}
	roles.RoleParentRoles[role] = pr
}

// deleteRoleParentRoles removes the parent roles declared by the role policy identified by version, scope and role.
// The ScopeParentRoles entry for the scope and role is repointed to one of the remaining versions of the role
// policy, or removed if there are none.
func deleteRoleParentRoles(rt *runtimev1.RuleTable, version, scope, role string) {
	if scopes := rt.VersionScopeParentRoles[version]; scopes != nil {
		deleteScopeRoleParentRoles(scopes.Scopes, scope, role)
		if len(scopes.Scopes) == 0 {
			delete(rt.VersionScopeParentRoles, version)
		}
	}

	for _, scopes := range rt.VersionScopeParentRoles {
		if pr, ok := scopes.GetScopes()[scope].GetRoleParentRoles()[role]; ok {
			if rt.ScopeParentRoles == nil { //nolint:staticcheck
				rt.ScopeParentRoles = make(map[string]*runtimev1.RuleTable_RoleParentRoles) //nolint:staticcheck
			}
			setScopeRoleParentRoles(rt.ScopeParentRoles, scope, role, pr) //nolint:staticcheck
			return
		}
	}

	deleteScopeRoleParentRoles(rt.ScopeParentRoles, scope, role) //nolint:staticcheck
}

func deleteScopeRoleParentRoles(m map[string]*runtimev1.RuleTable_RoleParentRoles, scope, role string) {
	if roles := m[scope]; roles != nil {
		delete(roles.RoleParentRoles, role)
		if len(roles.RoleParentRoles) == 0 {
			delete(m, scope)
		}
	}
}

func buildRawSchemas(ctx context.Context, rt *runtimev1.RuleTable, resolver schema.Resolver) error {
	for _, s := range rt.Schemas {
		for _, r := range []string{s.GetPrincipalSchema().GetRef(), s.GetResourceSchema().GetRef()} {
			if r != "" {
				rc, err := resolver(ctx, r)
				if err != nil {
					return err
				}

				schBytes, err := io.ReadAll(rc)
				if err != nil {
					return err
				}

				rt.JsonSchemas[r] = &runtimev1.RuleTable_JSONSchema{
					Content: schBytes,
				}
			}
		}
	}
	return nil
}

type RuleTable struct {
	*runtimev1.RuleTable
	idx                   *index.Index
	scopePermsTracker     *scopeperms.Tracker
	scopeScopePermissions map[string]policyv1.ScopePermissions
	policyDerivedRoles    map[namer.ModuleID]map[string]*WrappedRunnableDerivedRole
	programCache          *ProgramCache
	planExprCache         *planner.ExprCache
}

type WrappedRunnableDerivedRole struct {
	*runtimev1.RunnableDerivedRole
	Constants   map[string]any
	VarCacheKey uint64
}

// ProgramCache caches compiled CEL programs keyed by source expression to avoid repeated
// compilation. Programs are compiled from Expr.Original (the CheckedExpr trees are released
// after load) with CacheFriendlyTimeDecorator which looks up NowFunc from activation at eval time.
type ProgramCache struct {
	m  map[string]cel.Program
	mu sync.RWMutex
}

func NewProgramCache() *ProgramCache {
	return &ProgramCache{
		m: make(map[string]cel.Program),
	}
}

func (c *ProgramCache) Clear() {
	if c == nil {
		return
	}
	c.mu.Lock()
	clear(c.m)
	c.mu.Unlock()
}

func (c *ProgramCache) GetOrCreate(expr *runtimev1.Expr) (cel.Program, error) {
	if c == nil {
		return compileFromSource(expr.Original)
	}

	c.mu.RLock()
	if prg, ok := c.m[expr.Original]; ok {
		c.mu.RUnlock()
		return prg, nil
	}
	c.mu.RUnlock()

	prg, err := compileFromSource(expr.Original)
	if err != nil {
		return nil, err
	}

	c.mu.Lock()
	c.m[expr.Original] = prg
	c.mu.Unlock()
	return prg, nil
}

func compileFromSource(src string) (cel.Program, error) {
	ast, iss := conditions.Compile(src)
	if iss != nil && iss.Err() != nil {
		return nil, iss.Err()
	}

	return conditions.StdEnv.Program(
		ast,
		cel.EvalOptions(cel.OptOptimize),
		cel.CustomDecorator(conditions.CacheFriendlyTimeDecorator()),
	)
}

// buildGCPercent paces the GC during the load+build phase: frequent collections
// reduce garbage/survivor interleaving in build-era spans.
const buildGCPercent = 10

var buildGCPacer struct {
	sync.Mutex
	depth int
	prev  int
}

const buildGCPercentEnvVar = "CERBOS_RULE_TABLE_GC_PERCENT"

// targetGCPercent resolves the build GC percent from the environment once.
// If the env var is unset or unparsable, it defaults to buildGCPercent (10).
// Values from 1 to 100 pace the GC at that value. Anything else disables pacing.
var targetGCPercent = sync.OnceValue(func() int {
	s := os.Getenv(buildGCPercentEnvVar)
	if s == "" {
		return buildGCPercent
	}

	log := logging.NewLogger("ruletable")
	p, err := strconv.Atoi(s)
	if err != nil {
		log.Warnw("Ignoring invalid build GC percent override", "var", buildGCPercentEnvVar, "value", s)
		return buildGCPercent
	}
	if pacingOff(p) {
		log.Infow("GC pacing for rule table builds disabled", "var", buildGCPercentEnvVar, "value", s)
	}
	return p
})

func pacingOff(target int) bool {
	return target > 100 || target < 1
}

// paceBuildGC lowers the GC percent for the duration of a rule table build and
// returns a function restoring the original value. It is safe for concurrent or
// nested builds.
func paceBuildGC() (restore func()) {
	target := targetGCPercent()
	if pacingOff(target) {
		return func() {}
	}

	buildGCPacer.Lock()
	if buildGCPacer.depth == 0 {
		buildGCPacer.prev = debug.SetGCPercent(target)
	}
	buildGCPacer.depth++
	buildGCPacer.Unlock()

	return func() {
		buildGCPacer.Lock()
		buildGCPacer.depth--
		if buildGCPacer.depth == 0 {
			debug.SetGCPercent(buildGCPacer.prev)
		}
		buildGCPacer.Unlock()
	}
}

func NewRuleTableFromLoader(ctx context.Context, policyLoader policyloader.PolicyLoader) (*RuleTable, error) {
	defer paceBuildGC()()

	if spl, ok := policyLoader.(policyloader.IterablePolicyLoader); ok {
		return newRuleTableFromIterableLoader(ctx, spl)
	}

	protoRT := NewProtoRuletable()

	if err := LoadPolicies(ctx, protoRT, policyLoader); err != nil {
		return nil, fmt.Errorf("failed to load policies: %w", err)
	}

	return NewRuleTable(protoRT)
}

func newRuleTableFromIterableLoader(ctx context.Context, spl policyloader.IterablePolicyLoader) (*RuleTable, error) {
	rt := &RuleTable{
		RuleTable:     NewProtoRuletable(),
		idx:           index.New(),
		programCache:  NewProgramCache(),
		planExprCache: planner.NewExprCache(),
	}
	rt.initBuildState()

	for rps, err := range spl.Iter(ctx) {
		if err != nil {
			return nil, fmt.Errorf("failed to load policies due to compilation failure: %w", err)
		}

		if err := rt.ingestPolicy(rps); err != nil {
			return nil, fmt.Errorf("failed to load policies: %w", err)
		}
	}

	if err := rt.scopePermsTracker.Err(); err != nil {
		return nil, err
	}

	if err := rt.finalizeBuild(); err != nil {
		return nil, err
	}

	return rt, nil
}

func NewRuleTable(protoRT *runtimev1.RuleTable) (*RuleTable, error) {
	defer paceBuildGC()()

	rt := &RuleTable{
		idx:           index.New(),
		programCache:  NewProgramCache(),
		planExprCache: planner.NewExprCache(),
	}

	if err := rt.init(protoRT); err != nil {
		return nil, err
	}

	return rt, nil
}

func (rt *RuleTable) init(protoRT *runtimev1.RuleTable) error {
	rt.RuleTable = protoRT

	if err := migrate(rt.RuleTable); err != nil {
		return err
	}

	rt.initBuildState()

	if err := rt.indexRules(rt.Rules); err != nil {
		return err
	}

	if err := rt.scopePermsTracker.Err(); err != nil {
		return err
	}

	return rt.finalizeBuild()
}

func (rt *RuleTable) initBuildState() {
	rt.policyDerivedRoles = make(map[namer.ModuleID]map[string]*WrappedRunnableDerivedRole)
	rt.scopePermsTracker = scopeperms.NewTracker()
	rt.scopeScopePermissions = make(map[string]policyv1.ScopePermissions)
}

// finalizeBuild indexes the parent roles and releases transient build state once all rows have been indexed.
func (rt *RuleTable) finalizeBuild() error {
	// rules are now indexed, we can clear up any unnecessary transport state
	clear(rt.Rules)
	rt.Rules = []*runtimev1.RuleTable_RuleRow{} // otherwise the empty slice hangs around

	clear(rt.PolicyDerivedRoles)

	// Release the per-bitmap capacity slack left by exponential growth during indexing.
	// Convert sparse bitmaps to slices of integeers.
	rt.idx.Compact()

	// The CheckedExpr are not needed at runtime. Programs are compiled from source.
	rt.releaseCheckedExprs()
	rt.dedupStrings()

	if err := rt.idx.IndexParentRoles(rt.VersionScopeParentRoles); err != nil {
		return err
	}

	debug.FreeOSMemory()

	return nil
}

// releaseCheckedExprs sets to nil every retained *Expr.Checked.
func (rt *RuleTable) releaseCheckedExprs() {
	nilChecked := func(e *runtimev1.Expr) { e.Checked = nil }
	seen := make(map[*index.FunctionalCore]struct{})
	for _, b := range rt.GetAllRows() {
		c := b.Core
		if c == nil {
			continue
		}
		if _, ok := seen[c]; ok {
			continue
		}
		seen[c] = struct{}{}
		if c.Condition != nil {
			conditions.WalkExprs(c.Condition, nilChecked)
		}
		if c.DerivedRoleCondition != nil {
			conditions.WalkExprs(c.DerivedRoleCondition, nilChecked)
		}
		if c.EmitOutput != nil {
			conditions.WalkExprs(c.EmitOutput, nilChecked)
		}
		if c.Params != nil {
			for _, v := range c.Params.Variables {
				conditions.WalkExprs(v, nilChecked)
			}
		}
		if c.DerivedRoleParams != nil {
			for _, v := range c.DerivedRoleParams.Variables {
				conditions.WalkExprs(v, nilChecked)
			}
		}
	}
	for _, drs := range rt.policyDerivedRoles {
		for _, dr := range drs {
			if dr.RunnableDerivedRole != nil {
				conditions.WalkExprs(dr.RunnableDerivedRole, nilChecked)
			}
		}
	}
}

// ingestPolicy adds a single compiled policy set to the rule table, indexes its rows,
// and releases the CheckedExprs of those rows.
func (rt *RuleTable) ingestPolicy(rps *runtimev1.RunnablePolicySet) error {
	if rps == nil {
		return nil
	}

	rows := AddPolicy(rt.RuleTable, rps)
	if err := rt.indexRules(rows); err != nil {
		return fmt.Errorf("failed to index and purge rules: %w", err)
	}

	nilChecked := func(e *runtimev1.Expr) { e.Checked = nil }
	for _, row := range rows {
		conditions.WalkExprs(row, nilChecked)
	}

	return nil
}

func (rt *RuleTable) indexRules(rules []*runtimev1.RuleTable_RuleRow) error {
	for _, rule := range rules {
		if rule.PolicyKind == policyv1.Kind_KIND_RESOURCE && !rule.FromRolePolicy {
			modID := namer.GenModuleIDFromFQN(rule.OriginFqn)
			if pdr, ok := rt.PolicyDerivedRoles[modID.RawValue()]; ok {
				if _, ok := rt.policyDerivedRoles[modID]; !ok {
					rt.policyDerivedRoles[modID] = make(map[string]*WrappedRunnableDerivedRole)
				}

				for n, dr := range pdr.DerivedRoles {
					rt.policyDerivedRoles[modID][n] = &WrappedRunnableDerivedRole{
						RunnableDerivedRole: dr,
						Constants:           (&structpb.Struct{Fields: dr.Constants}).AsMap(),
						VarCacheKey:         util.HashPB(dr, nil),
					}
				}
			}
		}

		if !rule.FromRolePolicy {
			rt.scopePermsTracker.Add(rule.PolicyKind, namer.PolicyKeyFromFQN(rule.OriginFqn), rule.Scope, rule.ScopePermissions)
			rt.scopeScopePermissions[rule.Scope] = scopeperms.Normalise(rule.ScopePermissions)
		}
	}

	return rt.idx.IndexRules(rules)
}

func (rt *RuleTable) GetAllRows() []*index.BindingHandle {
	return rt.idx.GetAllRows()
}

func (rt *RuleTable) EvalKey(id uint32) index.EvaluationKeyTuple {
	return rt.idx.EvalKey(id)
}

func (rt *RuleTable) GetDerivedRoles(fqn string) map[string]*WrappedRunnableDerivedRole {
	return rt.policyDerivedRoles[namer.GenModuleIDFromFQN(fqn)]
}

// ScopeLookup is the result of resolving the scopes to evaluate for a policy.
type ScopeLookup struct {
	// PolicyFQN is the name of the policy in the first of Scopes. It is the name to report in traces, audit logs
	// and outputs. If that scope is included only for its role policies, no policy with this name exists.
	PolicyFQN string
	// ExistingPolicyFQN is the name of the first policy in Scopes that exists. Empty if there is none.
	ExistingPolicyFQN string
	// Scopes to evaluate, starting from the most specific.
	Scopes []string
}

// GetAllScopes returns the scopes to evaluate for the given policy, starting from the requested scope and walking
// up to the root. A scope is only included if the policy with the given name and version exists in it. For resource
// policies, a scope holding role policies is included as well because role policies apply to all resource kinds.
// Unless lenient is set, nothing is returned if the requested scope is not included.
func (rt *RuleTable) GetAllScopes(pt policyv1.Kind, scope, name, version string, lenient bool) ScopeLookup {
	var rootFqn string
	switch pt { //nolint:exhaustive
	case policyv1.Kind_KIND_PRINCIPAL:
		rootFqn = namer.PrincipalPolicyFQN(name, version, "")
	case policyv1.Kind_KIND_RESOURCE:
		rootFqn = namer.ResourcePolicyFQN(name, version, "")
	default:
		return ScopeLookup{}
	}

	var res ScopeLookup
	visit := func(s string) {
		fqn := namer.WithScope(rootFqn, s)
		_, policyExists := rt.Meta[namer.GenModuleIDFromFQN(fqn).RawValue()]
		if !policyExists && (pt != policyv1.Kind_KIND_RESOURCE || rt.VersionScopeParentRoles[version].GetScopes()[s] == nil) {
			return
		}

		res.Scopes = append(res.Scopes, s)
		if policyExists && res.ExistingPolicyFQN == "" {
			res.ExistingPolicyFQN = fqn
		}
	}

	visit(scope)
	if len(res.Scopes) == 0 && !lenient {
		return ScopeLookup{}
	}

	for s := range namer.ScopeParents(scope) {
		visit(s)
	}

	if len(res.Scopes) > 0 {
		res.PolicyFQN = namer.WithScope(rootFqn, res.Scopes[0])
	}

	return res
}

type scopeNode struct {
	children map[string]*scopeNode
	scope    string
}

func (rt *RuleTable) CombineScopes(principalScopes, resourceScopes []string) []string {
	// Build a map to track all unique scopes
	uniqueScopes := make(map[string]struct{})
	for _, s := range principalScopes {
		uniqueScopes[s] = struct{}{}
	}
	for _, s := range resourceScopes {
		uniqueScopes[s] = struct{}{}
	}

	root := &scopeNode{scope: "", children: make(map[string]*scopeNode)}

	for scope := range uniqueScopes {
		if scope == "" {
			continue
		}

		current := root
		parts := strings.Split(scope, ".")
		for i, part := range parts {
			fullPath := strings.Join(parts[:i+1], ".")
			if _, exists := current.children[part]; !exists {
				current.children[part] = &scopeNode{
					scope:    fullPath,
					children: make(map[string]*scopeNode),
				}
			}
			current = current.children[part]
		}
	}

	// Use DFS to traverse the tree with children first, then parents
	var result []string
	var dfs func(n *scopeNode)
	dfs = func(n *scopeNode) {
		childKeys := make([]string, 0, len(n.children))
		for k := range n.children {
			childKeys = append(childKeys, k)
		}

		for _, key := range childKeys {
			dfs(n.children[key])
		}

		if _, exists := uniqueScopes[n.scope]; exists {
			result = append(result, n.scope)
		}
	}
	dfs(root)

	return result
}

func (rt *RuleTable) GetScopeScopePermissions(scope string) policyv1.ScopePermissions {
	return rt.scopeScopePermissions[scope]
}

// checkScopePermissions reports an error if adding the policy set would make the scope permissions of its scope
// inconsistent with the policies already in the table. The policy identified by ignoredPolicyKey is not considered.
func (rt *RuleTable) checkScopePermissions(rps *runtimev1.RunnablePolicySet, ignoredPolicyKey string) error {
	var (
		kind  policyv1.Kind
		scope string
		sp    policyv1.ScopePermissions
	)

	switch ps := rps.GetPolicySet().(type) {
	case *runtimev1.RunnablePolicySet_ResourcePolicy:
		policies := ps.ResourcePolicy.GetPolicies()
		if len(policies) == 0 {
			return nil
		}
		kind, scope, sp = policyv1.Kind_KIND_RESOURCE, policies[0].GetScope(), policies[0].GetScopePermissions()
	case *runtimev1.RunnablePolicySet_PrincipalPolicy:
		policies := ps.PrincipalPolicy.GetPolicies()
		if len(policies) == 0 {
			return nil
		}
		kind, scope, sp = policyv1.Kind_KIND_PRINCIPAL, policies[0].GetScope(), policies[0].GetScopePermissions()
	default:
		return nil
	}

	if c := rt.scopePermsTracker.Check(kind, namer.PolicyKeyFromFQN(rps.GetFqn()), scope, sp, ignoredPolicyKey); c != nil {
		return &scopeperms.ConflictsError{Conflicts: []scopeperms.Conflict{*c}}
	}

	return nil
}

func (rt *RuleTable) GetSchema(fqn string) *policyv1.Schemas {
	modID := namer.GenModuleIDFromFQN(fqn)
	if s, ok := rt.Schemas[modID.RawValue()]; ok {
		return s
	}

	return nil
}

func (rt *RuleTable) GetMeta(fqn string) *runtimev1.RuleTableMetadata {
	modID := namer.GenModuleIDFromFQN(fqn)
	if s, ok := rt.Meta[modID.RawValue()]; ok {
		return s
	}

	return nil
}

func (rt *RuleTable) Evaluator(evalConf *evaluator.Conf, schemaConf *schema.Conf) (evaluator.Evaluator, error) {
	evaluator, err := NewEvaluator(evalConf, schemaConf, rt)
	return (*withoutAuditTrail)(evaluator), err
}

func migrate(rt *runtimev1.RuleTable) error {
	if rt.CompilerVersion == compilerVersion {
		return nil
	}

	log := logging.NewLogger("compiler")

	if rt.CompilerVersion > compilerVersion {
		log.Warnw(
			"Loading policies that were compiled by a newer version of Cerbos",
			"current_compiler_version", compilerVersion,
			"policies_compiler_version", rt.CompilerVersion,
		)
		return nil
	}

	log.Debugw(
		"Migrating compiled policies",
		logging.Uint32("from_compiler_version", rt.CompilerVersion),
		logging.Uint32("to_compiler_version", compilerVersion),
	)

	for version := rt.CompilerVersion; version < compilerVersion; version++ {
		err := compilerVersionMigrations[version](rt)
		if err != nil {
			return fmt.Errorf("failed to migrate compiled policies from v%d to v%d: %w", version, version+1, err)
		}
	}

	return nil
}

func migrateFromCompilerVersion0To1(rt *runtimev1.RuleTable) error {
	conditions.WalkExprs(rt, conditions.MigrateVariablesType)
	return nil
}

// migrateFromCompilerVersion1To2 adds the resource to role and principal policy evaluation keys.
// Role policy rule indices restart for each resource, and principal policy rule names only have
// to be unique within a resource, so without it rules for different resources (e.g. "*" and a
// literal kind) could share a key and therefore a condition cache entry.
func migrateFromCompilerVersion1To2(rt *runtimev1.RuleTable) error {
	for _, row := range rt.Rules {
		switch {
		case row.FromRolePolicy:
			// "<policy key>#<role>_rule-NNN" becomes "<policy key>#<role>_<resource>_rule-NNN".
			if i := strings.LastIndex(row.EvaluationKey, "_rule-"); i >= 0 {
				row.EvaluationKey = row.EvaluationKey[:i] + "_" + row.Resource + row.EvaluationKey[i:]
			}
		case row.PolicyKind == policyv1.Kind_KIND_PRINCIPAL:
			// The row only has the sanitized resource, so rules for resources that only differ
			// in sanitized characters still share a key until the rule table is rebuilt.
			// Rows of principal policies without rules have no key.
			if row.EvaluationKey != "" {
				row.EvaluationKey += "#" + row.Resource
			}
		default:
			continue
		}

		if t := row.EvaluationKeyTuple; t != nil {
			t.Resource = row.Resource
		}
	}

	return nil
}

// migrateFromCompilerVersion2To3 populates VersionScopeParentRoles, which tracks the parent roles of
// role policies by policy version. Older rule tables only have ScopeParentRoles, which is keyed by
// scope and role, so the versions are recovered from the metadata of the role policies.
//
// If several versions of a role policy exist for the same scope and role, ScopeParentRoles only has the
// parent roles of one of them. All those versions get the same parent roles, which is how they were
// evaluated before, and a warning is logged because that can only be fixed by rebuilding the rule table.
func migrateFromCompilerVersion2To3(rt *runtimev1.RuleTable) error {
	if len(rt.VersionScopeParentRoles) > 0 {
		return nil
	}

	type scopeRole struct {
		scope, role string
	}
	versions := make(map[scopeRole][]string)

	for _, meta := range rt.Meta {
		role := meta.GetRole()
		if role == "" {
			continue
		}

		version := meta.GetVersion()
		if version == "" {
			version = namer.DefaultVersion
		}
		scope := namer.ScopeFromFQN(meta.GetFqn())

		// Role policies without parent roles are recorded too because the presence of a role policy
		// in a scope affects scope resolution.
		pr := rt.ScopeParentRoles[scope].GetRoleParentRoles()[role] //nolint:staticcheck
		if pr == nil {
			pr = &runtimev1.RuleTable_RoleParentRoles_ParentRoles{}
		}
		setVersionRoleParentRoles(rt, version, scope, role, pr)

		sr := scopeRole{scope: scope, role: role}
		versions[sr] = append(versions[sr], version)
	}

	var log *logging.Logger
	for sr, vs := range versions {
		if len(vs) < 2 { //nolint:mnd
			continue
		}

		if log == nil {
			log = logging.NewLogger("compiler")
		}

		slices.Sort(vs)
		log.Warnw(
			"Role policy has multiple versions but the compiled policies only have the parent roles of one of them: all versions will use the same parent roles until the policies are compiled again",
			"role", sr.role,
			"scope", sr.scope,
			"versions", vs,
			"parent_roles", rt.ScopeParentRoles[sr.scope].GetRoleParentRoles()[sr.role].GetRoles(), //nolint:staticcheck
		)
	}

	return nil
}
