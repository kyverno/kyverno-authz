package envoy

import (
	"context"
	"time"

	authv3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	"github.com/kyverno/kyverno-authz/pkg/engine"
	"github.com/kyverno/kyverno-authz/pkg/events"
	"github.com/kyverno/kyverno-authz/pkg/metrics"
	"github.com/kyverno/sdk/core"
	"k8s.io/client-go/dynamic"
	ctrl "sigs.k8s.io/controller-runtime"
)

type service struct {
	engine       core.Engine[dynamic.Interface, *authv3.CheckRequest, engine.Evaluation[*authv3.CheckResponse]]
	dynclient    dynamic.Interface
	eventHandler events.EventIface[*authv3.CheckRequest]
}

func (s *service) Check(ctx context.Context, r *authv3.CheckRequest) (*authv3.CheckResponse, error) {
	start := time.Now()
	decision := metrics.DecisionError
	source := metrics.SourceServer
	defer func() {
		metrics.RecordAuthzDecision(metrics.ModeEnvoy, decision, source, start)
	}()
	out := s.engine.Handle(ctx, s.dynclient, r)
	response := out.Result
	if response == nil {
		response = &authv3.CheckResponse{}
		if out.Error != nil {
			source = metrics.SourceEngine
			metrics.RecordEnvoyRequestError(ctx, r, out.Error)
			s.eventHandler.Push(ctx, time.Now(), r, events.NewResultAccessor(nil, out.Error, out.PolicyName))
			ctrl.LoggerFrom(ctx).Error(out.Error, "Check failed")
			return response, out.Error
		}
	}

	if response.GetDeniedResponse() != nil {
		decision = metrics.DecisionDeny
		source = metrics.SourcePolicy
	} else if response.GetOkResponse() != nil {
		decision = metrics.DecisionAllow
		source = metrics.SourcePolicy
	} else {
		decision = metrics.DecisionAllow
		source = metrics.SourceDefault
	}
	var event events.ResultAccessor
	if out.Skipped {
		event = events.SkippedResult{}
	} else {
		event = events.NewResultAccessor(response, nil, out.PolicyName)
	}
	s.eventHandler.Push(ctx, time.Now(), r, event)
	metrics.RecordEnvoyRequest(ctx, start, r, response)
	return response, nil
}
