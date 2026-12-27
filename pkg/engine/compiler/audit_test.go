package compiler_test

import (
	"strings"
	"testing"

	vpol "github.com/kyverno/api/api/policies.kyverno.io/v1"
	"github.com/kyverno/kyverno-authz/apis"
	httpauth "github.com/kyverno/kyverno-authz/pkg/cel/libs/authz/http"
	"github.com/kyverno/kyverno-authz/pkg/engine"
	"github.com/kyverno/kyverno-authz/pkg/engine/compiler"
	"github.com/stretchr/testify/require"
	admissionv1 "k8s.io/api/admissionregistration/v1"
	"k8s.io/client-go/dynamic"
)

func TestAuditAnnotationsHTTP(t *testing.T) {
	p := &vpol.ValidatingPolicy{}
	p.Name = "checkout"
	p.Spec.EvaluationConfiguration = &vpol.EvaluationConfiguration{Mode: apis.EvaluationModeHTTP}
	p.Spec.Validations = []admissionv1.Validation{{Expression: `http.Denied("closed").Response()`}}
	p.Spec.AuditAnnotations = []admissionv1.AuditAnnotation{
		{Key: "action", ValueExpression: `object.attributes.method + " " + object.attributes.path`},
		{Key: "action", ValueExpression: `"later"`},
		{Key: "", ValueExpression: `"missing"`},
		{Key: "bad/key", ValueExpression: `"invalid"`},
		{Key: strings.Repeat("x", 64), ValueExpression: `"long"`},
		{Key: "oversize", ValueExpression: `"` + strings.Repeat("x", 5*1024) + `"`},
		{Key: "large", ValueExpression: strings.Repeat("object.attributes.host + ", 40) + `"€"`},
		{Key: "body", ValueExpression: `string(object.attributes.body)`},
		{Key: "empty", ValueExpression: `""`},
		{Key: "null", ValueExpression: "null"},
		{Key: "non-string", ValueExpression: "42"},
		{Key: "invalid", ValueExpression: "bad("},
	}
	c := compiler.NewCompiler[dynamic.Interface, *httpauth.CheckRequest, *httpauth.CheckResponse](nil)
	req := &httpauth.CheckRequest{Attributes: httpauth.CheckRequestAttributes{
		Method: "POST", Host: strings.Repeat("a", 256), Path: "/pay", Body: []byte("payload"),
	}}
	for _, enabled := range []bool{false, true} {
		c.AuditAnnotations = enabled
		compiled, errs := c.Compile(p, nil)
		require.NoError(t, errs.ToAggregate())
		ctx := engine.WithAuditData(t.Context(), req.Attributes.Method, req.Attributes.Host, req.Attributes.Path)
		resp, err := compiled.Evaluate(ctx, nil, req)
		require.NoError(t, err)
		require.Equal(t, &httpauth.CheckResponse{Denied: &httpauth.CheckResponseDenied{Reason: "closed"}}, resp)
		got := engine.AuditFrom(ctx).Annotations
		if enabled {
			require.Equal(t, map[string]string{
				"checkout/action": "POST /pay",
				"checkout/large":  strings.Repeat("a", 10*1024),
			}, got)
		} else {
			require.Empty(t, got)
		}
	}

	c.AuditAnnotations = true
	exception := &vpol.PolicyException{}
	exception.Spec.MatchConditions = []admissionv1.MatchCondition{{Expression: "true"}}
	exempt, errs := c.Compile(p, []*vpol.PolicyException{exception})
	require.NoError(t, errs.ToAggregate())
	ctx := engine.WithAuditData(t.Context(), req.Attributes.Method, req.Attributes.Host, req.Attributes.Path)
	resp, err := exempt.Evaluate(ctx, nil, req)
	require.NoError(t, err)
	require.Nil(t, resp)
	require.Empty(t, engine.AuditFrom(ctx).Annotations)
}
