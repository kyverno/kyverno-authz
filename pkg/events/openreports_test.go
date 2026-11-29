package events

import (
	"context"
	"testing"
	"time"

	authv3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	"github.com/go-logr/logr"
	"github.com/openreports/reports-api/pkg/client/clientset/versioned/fake"
	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// Run with -race: the event loop writes the ring buffer while the flush worker reads it.
func TestOpenreportsConcurrentPushAndFlush(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	client := fake.NewSimpleClientset()
	interval := time.Microsecond
	handler := NewOpenreportsSubscriber[string](ctx, 8, client.OpenreportsV1alpha1(), &interval, logr.Discard(), "report", "default", "[%s] request %s: %s")
	const events = 200
	for i := 0; i < events; i++ {
		// retry when the event channel is full so every event is recorded
		require.Eventually(t, func() bool {
			sub := handler.(*openreportsEventSubscriber[string])
			if len(sub.eventChan) == cap(sub.eventChan) {
				return false
			}
			handler.Push(ctx, time.Now(), "request", NewResultAccessor(&authv3.CheckResponse{}, nil))
			return true
		}, time.Second, time.Microsecond)
	}
	require.Eventually(t, func() bool {
		report, err := client.OpenreportsV1alpha1().Reports("default").Get(ctx, "report", metav1.GetOptions{})
		return err == nil && report.Summary.Pass+report.Summary.Fail+report.Summary.Error == events && len(report.Results) == 8
	}, 5*time.Second, time.Millisecond)
}

// Every snapshot must count exactly the results it contains. The buffer is
// larger than the number of events, so the summary total must equal the number
// of results; a counter updated outside the lock breaks this.
func TestOpenreportsSnapshotSummaryMatchesResults(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	client := fake.NewSimpleClientset()
	const events = 500
	handler := NewOpenreportsSubscriber[string](ctx, events, client.OpenreportsV1alpha1(), nil, logr.Discard(), "report", "default", "[%s] request %s: %s")
	sub := handler.(*openreportsEventSubscriber[string])
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < events; i++ {
			for len(sub.eventChan) == cap(sub.eventChan) {
				if ctx.Err() != nil {
					return
				}
				time.Sleep(time.Microsecond)
			}
			handler.Push(ctx, time.Now(), "request", NewResultAccessor(&authv3.CheckResponse{}, nil))
		}
	}()
	deadline := time.Now().Add(10 * time.Second)
	for {
		report := sub.newReport()
		total := report.Summary.Pass + report.Summary.Fail + report.Summary.Error
		require.Equal(t, len(report.Results), total, "summary and results come from different snapshots")
		if total == events {
			break
		}
		require.True(t, time.Now().Before(deadline), "timed out after recording %d of %d events", total, events)
	}
	<-done
}
