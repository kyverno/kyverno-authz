package events

import (
	"bytes"
	"errors"
	"testing"
	"time"

	authv3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	httpauth "github.com/kyverno/kyverno-authz/pkg/cel/libs/authz/http"
	"github.com/kyverno/kyverno-authz/pkg/engine"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
)

func TestLogFieldsAcrossSubscribers(t *testing.T) {
	t.Run("HTTP", func(t *testing.T) {
		req := httpauth.CheckRequest{Attributes: httpauth.CheckRequestAttributes{
			Method: "POST", Host: "example.com", Path: "/pay?ref=123#extra", Body: []byte("payload"),
			Header: map[string][]string{"X-Trace": {"unselected"}}, Query: map[string][]string{"ref": {"123"}},
		}}
		checkSubscribers(t, req, httpauth.CheckResponse{Denied: &httpauth.CheckResponseDenied{}})
	})
	t.Run("Envoy", func(t *testing.T) {
		req := &authv3.CheckRequest{Attributes: &authv3.AttributeContext{
			Request: &authv3.AttributeContext_Request{Http: &authv3.AttributeContext_HttpRequest{
				Method: "POST", Host: "example.com", Path: "/pay?ref=123#extra", Body: "payload",
				Headers: map[string]string{"x-trace": "unselected"},
			}},
		}}
		checkSubscribers(t, req, deniedResponse())
	})
}

func checkSubscribers[Req any](t *testing.T, req Req, response any) {
	t.Helper()
	var fields LogFields
	// The structured decision and policy must survive even when both are omitted from the message.
	require.NoError(t, fields.Set("timestamp, method, path, auditAnnotations"))
	var out bytes.Buffer
	ctx := t.Context()
	kube := fake.NewClientset()
	const format = "[%s] request %s: %s\n"
	k := &k8sEventSubscriber[Req]{client: kube, namespace: "default", msgFormat: format, eventChan: make(chan event[Req], 1)}
	reports := &openreportsEventSubscriber[Req]{msgFormat: format, filter: ReportsFilter{"fail": true}, eventChan: make(chan event[Req], 1)}
	handler := NewCompositeWithFields(fields, &writerEventSubscriber[Req]{writer: &out, msgFormat: format}, k, reports)
	require.True(t, NeedsRequestFields(handler))
	ctx = engine.WithAuditData(ctx, "POST", "example.com", "/pay")
	engine.AuditFrom(ctx).Annotations["limit/action"] = "pay"
	handler.Push(ctx, time.Unix(0, 0).UTC(), req, NewResultAccessor(response, nil, "limit"))

	const want = `{"auditAnnotations":{"limit/action":"pay"},"method":"POST","path":"/pay","timestamp":"1970-01-01T00:00:00Z"}`
	require.Equal(t, want+"\n", out.String())
	require.Len(t, reports.eventChan, 1)
	ev := <-reports.eventChan
	require.Zero(t, ev.req)
	report, err := reports.newReportResult(ev.t, ev.req, ev.res)
	require.NoError(t, err)
	require.Equal(t, "limit", report.Policy)
	require.Equal(t, "fail", string(report.Result))
	require.Equal(t, want, report.Description)

	go k.eventLoop(ctx)
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		list, err := kube.CoreV1().Events("default").List(ctx, metav1.ListOptions{})
		require.NoError(c, err)
		require.Len(c, list.Items, 1)
		require.Equal(c, "Denied", list.Items[0].Reason)
		require.Equal(c, want, list.Items[0].Message)
	}, 2*time.Second, time.Millisecond)
}

func TestLogFieldsOmitMissingValues(t *testing.T) {
	var out bytes.Buffer
	handler := NewCompositeWithFields(LogFields{"decision": true, "policy": true, "host": true, "auditAnnotations": true},
		&writerEventSubscriber[*authv3.CheckRequest]{writer: &out})
	handler.Push(t.Context(), time.Now(), nil, NewResultAccessor(&authv3.CheckResponse{}, nil))
	handler.Push(t.Context(), time.Now(), nil, NewResultAccessor(nil, errors.New("private details"), "limit"))
	require.Equal(t, "{\"decision\":\"Allowed\"}\n{\"decision\":\"Errored\",\"policy\":\"limit\"}\n", out.String())
}

func TestLegacyEventFormat(t *testing.T) {
	var out bytes.Buffer
	handler := NewComposite(
		&writerEventSubscriber[struct{}]{writer: &out, msgFormat: "[%s] request %s, response: %s\n"},
		&writerEventSubscriber[struct{}]{writer: &out, msgFormat: "%[3]s"},
	)
	require.False(t, NeedsRequestFields(handler))
	handler.Push(t.Context(), time.Unix(0, 0).UTC(), struct{}{}, NewResultAccessor(nil, errors.New("failure"), "policy"))
	require.Equal(t, "[1970-01-01T00:00:00Z] request {}, response: Errored: failure\nErrored: failure", out.String())
}
