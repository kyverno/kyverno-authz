package authz_test

import (
	"context"
	"errors"
	"testing"

	v1 "github.com/kyverno/api/api/policies.kyverno.io/v1"
	"github.com/kyverno/kyverno-authz/apis"
	"github.com/kyverno/kyverno-authz/pkg/authz"
	httpcel "github.com/kyverno/kyverno-authz/pkg/cel/libs/authz/http"
	"github.com/kyverno/kyverno-authz/pkg/engine"
	"github.com/kyverno/kyverno-authz/pkg/engine/compiler"
	"github.com/kyverno/sdk/core"
	"github.com/kyverno/sdk/extensions/policy"
	"github.com/stretchr/testify/require"
	admissionv1 "k8s.io/api/admissionregistration/v1"
	"k8s.io/client-go/dynamic"
)

func TestPolicySelection(t *testing.T) {
	c := compiler.NewCompiler[dynamic.Interface, *httpcel.CheckRequest, *httpcel.CheckResponse](nil)
	compile := func(name, condition string, failure admissionv1.FailurePolicyType, exceptions ...*v1.PolicyException) engine.HTTPPolicy {
		t.Helper()
		p := &v1.ValidatingPolicy{}
		p.Name = name
		p.Spec.EvaluationConfiguration = &v1.EvaluationConfiguration{Mode: apis.EvaluationModeHTTP}
		p.Spec.FailurePolicy = &failure
		p.Spec.MatchConditions = []admissionv1.MatchCondition{{Expression: condition}}
		p.Spec.Validations = []admissionv1.Validation{{Expression: "http.Allowed().Response()"}}
		compiled, errs := c.Compile(p, exceptions)
		require.NoError(t, errs.ToAggregate())
		return compiled
	}
	miss := compile("miss", "false", admissionv1.Fail)
	exempt := compile("exempt", "true", admissionv1.Fail, &v1.PolicyException{})
	ignored := compile("ignored", "1 / 0 == 1", admissionv1.Ignore)
	broken := compile("broken", "1 / 0 == 1", admissionv1.Fail)
	allow := compile("allow", "true", admissionv1.Fail)
	unknown := policy.MakePolicyFunc(func(context.Context, dynamic.Interface, *httpcel.CheckRequest) (*httpcel.CheckResponse, error) {
		return nil, nil
	})
	partial := core.MakeSourceFunc(func(context.Context) ([]engine.HTTPPolicy, error) {
		return []engine.HTTPPolicy{miss}, errors.New("one source failed")
	})
	denied := func(r *httpcel.CheckResponse) bool { return r.Denied != nil }

	for _, tc := range []struct {
		name    string
		source  engine.HTTPSource
		skipped bool
	}{
		{"no policies", core.MakeSource[engine.HTTPPolicy](), false},
		{"all miss", core.MakeSource(miss, miss), true},
		{"partial source failure", partial, false},
		{"exception before miss", core.MakeSource(exempt, miss), false},
		{"miss before ignored error", core.MakeSource(miss, ignored), false},
		{"SDK policy without match information", core.MakeSource[engine.HTTPPolicy](miss, unknown), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := authz.NewEngine(tc.source, denied)
			out := e.Handle(t.Context(), nil, &httpcel.CheckRequest{})
			require.NoError(t, out.Error)
			require.Nil(t, out.Result)
			require.Empty(t, out.PolicyName)
			require.Equal(t, tc.skipped, out.Skipped)
		})
	}

	t.Run("first decision after a miss", func(t *testing.T) {
		e := authz.NewEngine(core.MakeSource(miss, allow, broken), denied)
		out := e.Handle(t.Context(), nil, &httpcel.CheckRequest{})
		require.NoError(t, out.Error)
		require.NotNil(t, out.Result)
		require.NotNil(t, out.Result.Ok)
		require.Equal(t, "allow", out.PolicyName)
		require.False(t, out.Skipped)
	})

	t.Run("first error before a decision", func(t *testing.T) {
		e := authz.NewEngine(core.MakeSource(miss, broken, allow), denied)
		out := e.Handle(t.Context(), nil, &httpcel.CheckRequest{})
		require.Error(t, out.Error)
		require.Nil(t, out.Result)
		require.Equal(t, "broken", out.PolicyName)
		require.False(t, out.Skipped)
	})
}
