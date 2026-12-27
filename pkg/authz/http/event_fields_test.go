package http

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	httpcel "github.com/kyverno/kyverno-authz/pkg/cel/libs/authz/http"
	"github.com/kyverno/kyverno-authz/pkg/engine"
	"github.com/kyverno/kyverno-authz/pkg/events"
	"github.com/stretchr/testify/require"
	"k8s.io/client-go/dynamic"
)

type canceledEngine struct{}

func (canceledEngine) Handle(ctx context.Context, _ dynamic.Interface, _ *httpcel.CheckRequest) (out engine.Evaluation[*httpcel.CheckResponse]) {
	out.Error = ctx.Err()
	return out
}

type eventRecorder struct {
	ctx context.Context
}

func (r *eventRecorder) Push(ctx context.Context, _ time.Time, _ httpcel.CheckRequest, _ events.ResultAccessor) {
	r.ctx = ctx
}

func TestRequestCancellationDoesNotCancelEvents(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	req := httptest.NewRequestWithContext(ctx, http.MethodPost, "/", nil)
	res := httptest.NewRecorder()
	recorder := &eventRecorder{}
	NewAuthorizer(canceledEngine{}, nil, nil, nil, false, recorder).ServeHTTP(res, req)
	require.Equal(t, http.StatusInternalServerError, res.Code)
	require.NotNil(t, recorder.ctx)
	require.NoError(t, recorder.ctx.Err())
}

func TestEventPathPreservesEncodedDelimiters(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	req := httptest.NewRequestWithContext(ctx, http.MethodPost, "/a%3Fb%23c?ref=123", nil)
	recorder := &eventRecorder{}
	handler := events.NewCompositeWithFields(events.LogFields{"path": true}, recorder)
	NewAuthorizer(canceledEngine{}, nil, nil, nil, false, handler).ServeHTTP(httptest.NewRecorder(), req)
	require.NotNil(t, recorder.ctx)
	require.NoError(t, recorder.ctx.Err())
	require.Equal(t, "/a?b#c", engine.AuditFrom(recorder.ctx).Fields["path"])
}
