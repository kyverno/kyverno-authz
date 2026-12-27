package compiler

import (
	"context"
	"strings"

	authv3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	"github.com/google/cel-go/cel"
	v1 "github.com/kyverno/api/api/policies.kyverno.io/v1"
	"github.com/kyverno/kyverno-authz/pkg/engine"
	"k8s.io/apimachinery/pkg/api/validate/content"
	"k8s.io/klog/v2"
)

// Audit expressions see only the fields available for logging. Keep them separate
// from policy variables and extensions, which have access to the full request.
func compileAuditAnnotations(policy *v1.ValidatingPolicy) map[string]cel.Program {
	if len(policy.Spec.AuditAnnotations) == 0 {
		return nil
	}
	env, err := cel.NewEnv(cel.Variable(ObjectKey, cel.DynType))
	if err != nil {
		klog.ErrorS(err, "Failed to create audit environment")
		return nil
	}
	programs := make(map[string]cel.Program)
	for _, annotation := range policy.Spec.AuditAnnotations {
		key := policy.Name + "/" + annotation.Key
		if len(content.IsLabelKey(key)) != 0 || programs[key] != nil {
			klog.Warningf("Ignoring invalid or duplicate audit annotation key %q", key)
			continue
		}
		if len(annotation.ValueExpression) > 5*1024 {
			klog.Warningf("Ignoring audit annotation %s with expression over 5 KiB", key)
			continue
		}
		ast, issues := env.Compile(annotation.ValueExpression)
		if issues.Err() != nil {
			klog.Warningf("Ignoring invalid audit annotation %s", key)
			continue
		}
		program, err := env.Program(ast, cel.CostLimit(10000))
		if err != nil {
			klog.ErrorS(err, "Failed to compile audit annotation", "key", key)
			continue
		}
		programs[key] = program
	}
	return programs
}

func recordAuditAnnotations(ctx context.Context, req any, programs map[string]cel.Program) {
	if len(programs) == 0 {
		return
	}
	audit := engine.AuditFrom(ctx)
	if audit == nil {
		return
	}
	var attributes any = audit.Fields
	if _, ok := req.(*authv3.CheckRequest); ok {
		attributes = map[string]any{"request": map[string]any{"http": attributes}}
	}
	data := map[string]any{ObjectKey: map[string]any{"attributes": attributes}}
	for key, program := range programs {
		out, _, err := program.Eval(data)
		if err != nil {
			continue
		}
		value, ok := out.Value().(string)
		if !ok || value == "" || audit.Annotations[key] != "" {
			continue
		}
		// AuditAnnotation limits values to 10 KiB.
		if len(value) > 10*1024 {
			value = strings.ToValidUTF8(value[:10*1024], "")
		}
		audit.Annotations[key] = value
	}
}
