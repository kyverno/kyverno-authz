package authz

import (
	"context"

	"github.com/kyverno/kyverno-authz/pkg/engine"
	"github.com/kyverno/kyverno-authz/pkg/metrics"
	"github.com/kyverno/sdk/core"
	"github.com/kyverno/sdk/core/dispatchers"
	"github.com/kyverno/sdk/core/handlers"
	"github.com/kyverno/sdk/core/resulters"
	"github.com/kyverno/sdk/extensions/policy"
	"k8s.io/client-go/dynamic"
)

// NewEngine applies the same policy selection and skip reporting to both protocols.
func NewEngine[IN, OUT any](
	source core.Source[policy.Policy[dynamic.Interface, IN, *OUT]],
	denied func(*OUT) bool,
) core.Engine[dynamic.Interface, IN, engine.Evaluation[*OUT]] {
	type pol = policy.Policy[dynamic.Interface, IN, *OUT]
	type evaluation = engine.Evaluation[*OUT]
	type factoryContext = core.FactoryContext[pol, dynamic.Interface, IN]
	// SDK policies only return a result and error. Compiled policies can
	// additionally tell us why there was no result.
	type statusPolicy interface {
		EvaluateWithStatus(context.Context, dynamic.Interface, IN) evaluation
	}

	evaluator := func(_ context.Context, fc factoryContext) core.Evaluator[pol, IN, evaluation] {
		return core.MakeEvaluatorFunc(func(ctx context.Context, p pol, in IN) evaluation {
			if compiled, ok := p.(statusPolicy); ok {
				return compiled.EvaluateWithStatus(ctx, fc.Data, in)
			}
			return evaluation{Evaluation: policy.MakeEvaluation(p.Evaluate(ctx, fc.Data, in))}
		})
	}
	classify := func(out evaluation) string {
		switch {
		case out.Error != nil:
			return metrics.DecisionError
		case out.Result == nil:
			return metrics.DecisionNoMatch
		case denied(out.Result):
			return metrics.DecisionDeny
		default:
			return metrics.DecisionAllow
		}
	}
	breaker := func(context.Context, factoryContext) core.Breaker[pol, IN, evaluation] {
		return core.MakeBreakerFunc(func(_ context.Context, _ pol, _ IN, out evaluation) bool {
			return out.Result != nil
		})
	}
	resulter := func(_ context.Context, fc factoryContext) core.Resulter[pol, IN, evaluation, evaluation] {
		// A nil result can also come from an exception, an ignored error, or a
		// matching rule returning null. Only explicit match misses count.
		allSkipped := len(fc.Source.Data) > 0 && fc.Source.Error == nil
		return resulters.NewTransformer(
			func(_ pol, _ IN, out evaluation) policy.Evaluation[*OUT] {
				allSkipped = allSkipped && out.Skipped
				return out.Evaluation
			},
			func(out evaluation) evaluation {
				out.Skipped = allSkipped && out.Result == nil && out.Error == nil
				return out
			},
			engine.NewPolicyResulter[pol, IN](func(out policy.Evaluation[*OUT]) bool {
				return out.Result != nil || out.Error != nil
			}),
		)
	}
	return core.NewEngine(source, handlers.Handler(
		dispatchers.Sequential(metrics.MetricsEvaluatorFactory(evaluator, classify), breaker),
		resulter,
	))
}
