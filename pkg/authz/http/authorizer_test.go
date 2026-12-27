package http

import (
	"bytes"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-logr/logr"
	v1 "github.com/kyverno/api/api/policies.kyverno.io/v1"
	"github.com/kyverno/kyverno-authz/apis"
	httpcel "github.com/kyverno/kyverno-authz/pkg/cel/libs/authz/http"
	"github.com/kyverno/kyverno-authz/pkg/engine"
	"github.com/kyverno/kyverno-authz/pkg/engine/compiler"
	"github.com/kyverno/kyverno-authz/pkg/events"
	"github.com/kyverno/sdk/core"
	"github.com/stretchr/testify/require"
	admissionv1 "k8s.io/api/admissionregistration/v1"
	"k8s.io/client-go/dynamic"
)

func TestAuthorizationEvents(t *testing.T) {
	c := compiler.NewCompiler[dynamic.Interface, *httpcel.CheckRequest, *httpcel.CheckResponse](nil)
	compile := func(name, rule string) engine.HTTPPolicy {
		t.Helper()
		p := &v1.ValidatingPolicy{}
		p.Name = name
		p.Spec.EvaluationConfiguration = &v1.EvaluationConfiguration{Mode: apis.EvaluationModeHTTP}
		p.Spec.MatchConditions = []admissionv1.MatchCondition{{Expression: fmt.Sprintf(`object.attributes.host == %q`, name+".test")}}
		p.Spec.Validations = []admissionv1.Validation{{Expression: rule}}
		policy, errs := c.Compile(p, nil)
		require.NoError(t, errs.ToAggregate())
		return policy
	}
	source := core.MakeSource(
		compile("deny", `http.Denied("forbidden").Response()`),
		compile("allow", `http.Allowed().Response()`),
		compile("abstain", "null"),
		compile("error", `(1 / 0 == 1) ? http.Allowed().Response() : null`),
	)
	var log bytes.Buffer
	writer := events.NewWriterEventSubscriber[httpcel.CheckRequest](&log, logr.Discard(), "%[3]s")
	handler, err := newHandler(Config{NestedRequest: true}, source, nil, writer)
	require.NoError(t, err)
	for _, tc := range []struct {
		name  string
		code  int
		body  string
		event string
	}{
		{"unmatched", http.StatusOK, "", "Skipped"},
		{"allow", http.StatusOK, "", "Allowed"},
		{"deny", http.StatusForbidden, "forbidden", "Denied"},
		{"abstain", http.StatusOK, "", "Allowed"},
		{"error", http.StatusInternalServerError, "division by zero", "Errored: division by zero"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			log.Reset()
			recorder := httptest.NewRecorder()
			body := "GET / HTTP/1.1\r\nHost: " + tc.name + ".test\r\n\r\n"
			req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body))
			handler.ServeHTTP(recorder, req)
			require.Equal(t, tc.code, recorder.Code)
			require.Equal(t, tc.body, recorder.Body.String())
			require.Equal(t, tc.event, log.String())
		})
	}
}
