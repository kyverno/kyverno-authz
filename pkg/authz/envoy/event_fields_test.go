package envoy

import (
	"context"
	"strings"
	"testing"
	"time"

	authv3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	vpol "github.com/kyverno/api/api/policies.kyverno.io/v1"
	"github.com/kyverno/kyverno-authz/apis"
	"github.com/kyverno/kyverno-authz/pkg/engine"
	"github.com/kyverno/kyverno-authz/pkg/engine/compiler"
	"github.com/kyverno/kyverno-authz/pkg/events"
	"github.com/stretchr/testify/require"
	admissionv1 "k8s.io/api/admissionregistration/v1"
	"k8s.io/client-go/dynamic"
)

type auditOnlyEngine struct{ engine.EnvoyPolicy }

func (e auditOnlyEngine) Handle(ctx context.Context, client dynamic.Interface, req *authv3.CheckRequest) (out engine.Evaluation[*authv3.CheckResponse]) {
	out.Result, out.Error = e.Evaluate(ctx, client, req)
	return out
}

type auditRecorder struct {
	annotations map[string]string
}

func (r *auditRecorder) Push(ctx context.Context, _ time.Time, _ *authv3.CheckRequest, _ events.ResultAccessor) {
	r.annotations = engine.AuditFrom(ctx).Annotations
}

func TestAuditAnnotationsEnvoy(t *testing.T) {
	p := &vpol.ValidatingPolicy{}
	p.Name = "audit"
	p.Spec.EvaluationConfiguration = &vpol.EvaluationConfiguration{Mode: apis.EvaluationModeEnvoy}
	p.Spec.MatchConditions = []admissionv1.MatchCondition{{Expression: `object.attributes.request.http.method == "POST"`}}
	p.Spec.AuditAnnotations = []admissionv1.AuditAnnotation{
		{Key: "route", ValueExpression: "object.attributes.request.http.path"},
		{Key: "header", ValueExpression: `object.attributes.request.http.headers["x-trace"]`},
	}
	c := compiler.NewCompiler[dynamic.Interface, *authv3.CheckRequest, *authv3.CheckResponse](nil)
	c.AuditAnnotations = true
	compiled, errs := c.Compile(p, nil)
	require.NoError(t, errs.ToAggregate())
	recorder := &auditRecorder{}
	svc := service{
		engine:       auditOnlyEngine{compiled},
		eventHandler: events.NewCompositeWithFields(events.LogFields{"auditAnnotations": true}, recorder),
	}
	for _, tc := range []struct {
		method, path, want string
	}{
		{"POST", "/pay?ref=123#extra", "/pay"},
		{"GET", "/other", ""},
		{"POST", "/other#extra", "/other"},
		{"POST", strings.Repeat("a", 255) + "€", strings.Repeat("a", 255)},
	} {
		req := &authv3.CheckRequest{Attributes: &authv3.AttributeContext{
			Request: &authv3.AttributeContext_Request{Http: &authv3.AttributeContext_HttpRequest{
				Method: tc.method, Path: tc.path, Headers: map[string]string{"x-trace": "private"},
			}},
		}}
		recorder.annotations = nil
		resp, err := svc.Check(t.Context(), req)
		require.NoError(t, err)
		require.Equal(t, &authv3.CheckResponse{}, resp, "an audit-only policy must leave the default response unchanged")
		require.NotNil(t, recorder.annotations)
		if tc.want == "" {
			require.Empty(t, recorder.annotations)
		} else {
			require.Equal(t, map[string]string{"audit/route": tc.want}, recorder.annotations)
		}
	}
}
