package events

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/kyverno/kyverno-authz/pkg/engine"
)

const LogFieldsHelp = "Comma-separated `fields` for JSON event messages: timestamp,method,host,path,decision,policy,auditAnnotations"

type LogFields map[string]bool

func (f *LogFields) Set(value string) error {
	fields := LogFields{}
	for field := range strings.SplitSeq(value, ",") {
		field = strings.TrimSpace(field)
		switch field {
		case "timestamp", "method", "host", "path", "decision", "policy", "auditAnnotations":
			fields[field] = true
		default:
			return fmt.Errorf("invalid log field %q", field)
		}
	}
	*f = fields
	return nil
}

type formattedResult struct {
	ResultAccessor
	policy  string
	message string
}

func (r formattedResult) PolicyName() string { return r.policy }

func (f LogFields) format(ctx context.Context, t time.Time, res ResultAccessor) formattedResult {
	result := formattedResult{ResultAccessor: res}
	if namer, ok := res.(PolicyNamer); ok {
		result.policy = namer.PolicyName()
	}
	fields := make(map[string]any, len(f))
	if f["timestamp"] {
		fields["timestamp"] = t.Format(time.RFC3339)
	}
	if f["decision"] {
		fields["decision"], _ = res.MustGet()
	}
	if f["policy"] && result.policy != "" {
		fields["policy"] = result.policy
	}
	if audit := engine.AuditFrom(ctx); audit != nil {
		for key, value := range audit.Fields {
			if f[key] && value != "" {
				fields[key] = value
			}
		}
		if f["auditAnnotations"] && len(audit.Annotations) != 0 {
			fields["auditAnnotations"] = audit.Annotations
		}
	}
	// The record contains only strings and string maps.
	message, _ := json.Marshal(fields)
	result.message = string(message)
	return result
}

func formatMessage(res ResultAccessor, format, timestamp, request, result string) string {
	if formatted, ok := res.(formattedResult); ok {
		return formatted.message
	}
	return fmt.Sprintf(format, timestamp, request, result)
}
