package envoy

import (
	"bytes"
	"fmt"
	"testing"

	authv3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	typev3 "github.com/envoyproxy/go-control-plane/envoy/type/v3"
	"github.com/go-logr/logr"
	v1 "github.com/kyverno/api/api/policies.kyverno.io/v1"
	"github.com/kyverno/kyverno-authz/apis"
	"github.com/kyverno/kyverno-authz/pkg/engine"
	"github.com/kyverno/kyverno-authz/pkg/engine/compiler"
	"github.com/kyverno/kyverno-authz/pkg/events"
	"github.com/kyverno/sdk/core"
	"github.com/stretchr/testify/require"
	"google.golang.org/genproto/googleapis/rpc/status"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/proto"
	admissionv1 "k8s.io/api/admissionregistration/v1"
	"k8s.io/client-go/dynamic"
)

func TestAuthorizationEvents(t *testing.T) {
	c := compiler.NewCompiler[dynamic.Interface, *authv3.CheckRequest, *authv3.CheckResponse](nil)
	compile := func(name, rule string) engine.EnvoyPolicy {
		t.Helper()
		p := &v1.ValidatingPolicy{}
		p.Name = name
		p.Spec.EvaluationConfiguration = &v1.EvaluationConfiguration{Mode: apis.EvaluationModeEnvoy}
		p.Spec.MatchConditions = []admissionv1.MatchCondition{{Expression: fmt.Sprintf(`object.attributes.request.http.path == %q`, "/"+name)}}
		p.Spec.Validations = []admissionv1.Validation{{Expression: rule}}
		policy, errs := c.Compile(p, nil)
		require.NoError(t, errs.ToAggregate())
		return policy
	}
	source := core.MakeSource(
		compile("allow", `envoy.Allowed().Response()`),
		compile("deny", `envoy.Denied(403).WithBody("forbidden").Response()`),
		compile("abstain", "null"),
		compile("error", `(1 / 0 == 1) ? envoy.Allowed().Response() : null`),
	)
	var log bytes.Buffer
	writer := events.NewWriterEventSubscriber[*authv3.CheckRequest](&log, logr.Discard(), "%[3]s")
	svc := newService(source, nil, writer)
	empty := &authv3.CheckResponse{}
	allowed := &authv3.CheckResponse{
		Status:       &status.Status{Code: int32(codes.OK)},
		HttpResponse: &authv3.CheckResponse_OkResponse{OkResponse: &authv3.OkHttpResponse{}},
	}
	denied := &authv3.CheckResponse{
		Status: &status.Status{Code: int32(codes.PermissionDenied)},
		HttpResponse: &authv3.CheckResponse_DeniedResponse{DeniedResponse: &authv3.DeniedHttpResponse{
			Status: &typev3.HttpStatus{Code: typev3.StatusCode_Forbidden},
			Body:   "forbidden",
		}},
	}
	for _, tc := range []struct {
		name     string
		response *authv3.CheckResponse
		wantErr  bool
		event    string
	}{
		{"unmatched", empty, false, "Skipped"},
		{"allow", allowed, false, "Allowed"},
		{"deny", denied, false, "Denied"},
		{"abstain", empty, false, "Allowed"},
		{"error", empty, true, "Errored: division by zero"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			log.Reset()
			req := &authv3.CheckRequest{Attributes: &authv3.AttributeContext{
				Request: &authv3.AttributeContext_Request{Http: &authv3.AttributeContext_HttpRequest{Path: "/" + tc.name}},
			}}
			resp, err := svc.Check(t.Context(), req)
			if tc.wantErr {
				require.ErrorContains(t, err, "division by zero")
			} else {
				require.NoError(t, err)
			}
			require.True(t, proto.Equal(tc.response, resp), "want %v, got %v", tc.response, resp)
			require.Equal(t, tc.event, log.String())
		})
	}
}
