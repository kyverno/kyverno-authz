package compiler

import (
	"context"
	"fmt"

	"github.com/google/cel-go/cel"
	"github.com/google/cel-go/common/types"
	"github.com/google/cel-go/common/types/ref"
	authzcel "github.com/kyverno/kyverno-authz/pkg/cel"
	"github.com/kyverno/kyverno-authz/pkg/cel/utils"
	"github.com/kyverno/kyverno-authz/pkg/engine"
	"go.uber.org/multierr"
	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
	"k8s.io/apiserver/pkg/cel/lazy"
	"k8s.io/client-go/dynamic"
)

type compiledPolicy[DATA dynamic.Interface, IN, OUT any] struct {
	name            string
	failurePolicy   admissionregistrationv1.FailurePolicyType
	matchConditions []cel.Program
	variables       map[string]cel.Program
	rules           []cel.Program
	exceptions      []compiledException
}

type compiledException struct {
	matchConditions []cel.Program
}

func (p compiledPolicy[DATA, IN, OUT]) Name() string {
	return p.name
}

func (p compiledPolicy[DATA, IN, OUT]) Evaluate(ctx context.Context, data DATA, r IN) (OUT, error) {
	out := p.EvaluateWithStatus(ctx, data, r)
	return out.Result, out.Error
}

// EvaluateWithStatus distinguishes a match-condition miss from a matched policy
// that makes no decision, without changing the SDK's Evaluate contract.
func (p compiledPolicy[DATA, IN, OUT]) EvaluateWithStatus(_ context.Context, _ DATA, r IN) engine.Evaluation[OUT] {
	var out engine.Evaluation[OUT]
	match, err := p.match(r)
	if err == nil && !match {
		return engine.Evaluation[OUT]{Skipped: true}
	}
	if err == nil {
		out.Result, err = p.evaluateRules(r)
	}
	if p.failurePolicy == admissionregistrationv1.Fail {
		out.Error = err
	}
	return out
}

func (p compiledPolicy[DATA, IN, OUT]) match(r IN) (bool, error) {
	data := map[string]any{
		ObjectKey: r,
	}
	var errs []error
	for _, matchCondition := range p.matchConditions {
		// evaluate the condition
		out, _, err := matchCondition.Eval(data)
		// check error
		if err != nil {
			errs = append(errs, err)
			continue
		}
		// try to convert to a bool
		result, err := utils.ConvertToNative[bool](out)
		// check error
		if err != nil {
			errs = append(errs, err)
			continue
		}
		// if condition is false, skip
		if !result {
			return false, nil
		}
	}
	return true, multierr.Combine(errs...)
}

func (p compiledPolicy[DATA, IN, OUT]) setupVariables(r IN) (map[string]any, error) {
	vars := lazy.NewMapValue(authzcel.VariablesType)
	data := map[string]any{
		ObjectKey:    r,
		VariablesKey: vars,
	}
	for name, variable := range p.variables {
		vars.Append(name, func(*lazy.MapValue) ref.Val {
			out, _, err := variable.Eval(data)
			if out != nil {
				return out
			}
			if err != nil {
				return types.WrapErr(err)
			}
			return nil
		})
	}
	return data, nil
}

func (p compiledPolicy[DATA, IN, OUT]) evaluateRules(r IN) (OUT, error) {
	var zero OUT // create a zero variable of the output type

	// ammar: is it ok to pass the variables of the policy to the exception too ? check how kyverno does this
	data, err := p.setupVariables(r)
	if err != nil {
		return zero, err
	}
	// run the request against the policy exceptions
	for _, polex := range p.exceptions {
		exceptionMatches := true
		for _, matchCond := range polex.matchConditions {
			out, _, err := matchCond.Eval(data)
			if err != nil {
				return zero, err
			}

			match, ok := out.Value().(bool)
			if !ok {
				return zero, fmt.Errorf("got an output for the match condition that isn't bool")
			}
			if !match {
				exceptionMatches = false
			}
		}

		// all match condtitions didn't flip the bool, we should exempt this request
		if exceptionMatches {
			return zero, nil
		}
	}
	for _, rule := range p.rules {
		// evaluate the rule
		response, err := evaluateRule(rule, data)
		// check error
		if err != nil {
			return zero, err
		}
		if response != nil {
			// no error and evaluation result is not nil, return
			val, ok := response.(OUT)
			if !ok {
				return zero, fmt.Errorf("rule result is expected to be %T", zero)
			}
			return val, nil
		}
	}
	return zero, nil
}

func evaluateRule(rule cel.Program, data map[string]any) (any, error) {
	out, _, err := rule.Eval(data)
	// check error
	if err != nil {
		return nil, err
	}
	if out == nil {
		return nil, nil
	}
	if out == types.NullValue {
		return nil, nil
	}
	value := out.Value()
	if value == nil {
		return nil, nil
	}
	return value, nil
}
