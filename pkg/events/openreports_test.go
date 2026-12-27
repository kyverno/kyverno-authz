package events

import (
	"context"
	"errors"
	"testing"
	"time"

	authv3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	typev3 "github.com/envoyproxy/go-control-plane/envoy/type/v3"
	"github.com/go-logr/logr"
	"github.com/openreports/reports-api/pkg/client/clientset/versioned/fake"
	"github.com/stretchr/testify/assert"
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
	results := []ResultAccessor{NewResultAccessor(&authv3.CheckResponse{}, nil), SkippedResult{}}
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
			handler.Push(ctx, time.Now(), "request", results[i%len(results)])
		}
	}()
	deadline := time.Now().Add(10 * time.Second)
	for {
		report := sub.newReport()
		total := report.Summary.Pass + report.Summary.Fail + report.Summary.Error + report.Summary.Skip
		require.Equal(t, len(report.Results), total, "summary and results come from different snapshots")
		if total == events {
			break
		}
		require.True(t, time.Now().Before(deadline), "timed out after recording %d of %d events", total, events)
	}
	<-done
}

func deniedResponse() *authv3.CheckResponse {
	return &authv3.CheckResponse{HttpResponse: &authv3.CheckResponse_DeniedResponse{
		DeniedResponse: &authv3.DeniedHttpResponse{Status: &typev3.HttpStatus{Code: typev3.StatusCode_Forbidden}},
	}}
}

func TestReportResultPolicyAttribution(t *testing.T) {
	subscriber := &openreportsEventSubscriber[string]{msgFormat: "[%s] request %s: %s"}
	report, err := subscriber.newReportResult(time.Now(), "request", NewResultAccessor(deniedResponse(), nil, "bounded"))
	require.NoError(t, err)
	require.Equal(t, "bounded", report.Policy)
	require.Equal(t, "kyverno-authz", report.Source)
	require.Equal(t, "fail", string(report.Result))
	report, err = subscriber.newReportResult(time.Now(), "request", NewResultAccessor(&authv3.CheckResponse{}, nil))
	require.NoError(t, err)
	require.Empty(t, report.Policy)
}

func TestReportsFilter(t *testing.T) {
	allowed := NewResultAccessor(&authv3.CheckResponse{}, nil, "allowed")
	denied := NewResultAccessor(deniedResponse(), nil, "bounded")
	errored := NewResultAccessor(nil, errors.New("evaluation failed"), "broken")
	for _, tc := range []struct {
		filter string
		want   []string
	}{
		{"fail,error", []string{RequestDenied, RequestErrored}},
		{"fail", []string{RequestDenied}},
		{"pass", []string{RequestAllowed}},
		{"skip", []string{RequestSkipped}},
		{" pass , fail,error,warn,skip", []string{RequestAllowed, RequestDenied, RequestErrored, RequestSkipped}},
	} {
		t.Run(tc.filter, func(t *testing.T) {
			filter, err := ParseReportsFilter(tc.filter)
			require.NoError(t, err)
			// Without a running event loop, the channel holds exactly the events that pass the filter.
			subscriber := &openreportsEventSubscriber[string]{filter: filter, eventChan: make(chan event[string], 4)}
			for _, result := range []ResultAccessor{allowed, denied, errored, SkippedResult{}} {
				subscriber.Push(context.Background(), time.Now(), "request", result)
			}
			var decisions []string
			for len(subscriber.eventChan) > 0 {
				ev := <-subscriber.eventChan
				decision, _ := ev.res.MustGet()
				decisions = append(decisions, decision)
			}
			require.Equal(t, tc.want, decisions)
		})
	}
	for _, value := range []string{"", "failure", "fail,", "pass;fail"} {
		_, err := ParseReportsFilter(value)
		require.Error(t, err, value)
	}
}

func TestFilteredReportsSkipExcludedResults(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	client := fake.NewSimpleClientset()
	filter, err := ParseReportsFilter("fail,error")
	require.NoError(t, err)
	interval := time.Millisecond
	handler := NewOpenreportsSubscriber[string](ctx, 2, client.OpenreportsV1alpha1(), &interval, logr.Discard(), "report", "default", "%[3]s", filter)
	for i := 0; i < 10; i++ {
		handler.Push(ctx, time.Now(), "request", NewResultAccessor(&authv3.CheckResponse{}, nil))
	}
	time.Sleep(20 * time.Millisecond)
	reports, err := client.OpenreportsV1alpha1().Reports("default").List(ctx, metav1.ListOptions{})
	require.NoError(t, err)
	require.Empty(t, reports.Items, "excluded results must not create a report")
	for i := 0; i < 3; i++ {
		handler.Push(ctx, time.Now(), "request", NewResultAccessor(deniedResponse(), nil, "bounded"))
	}
	handler.Push(ctx, time.Now(), "request", NewResultAccessor(nil, errors.New("evaluation failed"), "broken"))
	require.Eventually(t, func() bool {
		report, err := client.OpenreportsV1alpha1().Reports("default").Get(ctx, "report", metav1.GetOptions{})
		return err == nil && report.Summary.Fail == 3 && report.Summary.Error == 1 && report.Summary.Pass == 0 &&
			len(report.Results) == 2 && report.Results[1].Policy == "broken"
	}, time.Second, time.Millisecond)
}

func TestOpenreportsSkippedRequests(t *testing.T) {
	ctx := t.Context()
	client := fake.NewSimpleClientset().OpenreportsV1alpha1()
	filter, err := ParseReportsFilter("skip")
	require.NoError(t, err)
	handler := NewOpenreportsSubscriber[string](ctx, 4, client, nil, logr.Discard(), "report", "default", "%[3]s", filter)
	handler.Push(ctx, time.Now(), "explicit allow", NewResultAccessor(&authv3.CheckResponse{}, nil, "allow"))
	// Exercise both creation and update of the report.
	for i := 1; i <= 2; i++ {
		handler.Push(ctx, time.Now(), "unmatched", SkippedResult{})
		require.EventuallyWithT(t, func(t *assert.CollectT) {
			report, err := client.Reports("default").Get(ctx, "report", metav1.GetOptions{})
			require.NoError(t, err)
			require.Len(t, report.Results, i)
			require.Equal(t, i, report.Summary.Skip)
			require.Zero(t, report.Summary.Pass)
			result := report.Results[i-1]
			require.Equal(t, "skip", string(result.Result))
			require.Equal(t, "Skipped", result.Description)
			require.Empty(t, result.Policy)
		}, time.Second, time.Millisecond)
	}
}
