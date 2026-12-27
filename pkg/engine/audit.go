package engine

import (
	"context"
	"strings"
)

// AuditData is shared by the sequential policy evaluations and event subscribers for one request.
type AuditData struct {
	Fields      map[string]string
	Annotations map[string]string
}

type auditKey struct{}

// AuditPath drops the query string and fragment from an unparsed request path.
func AuditPath(path string) string {
	if i := strings.IndexAny(path, "?#"); i >= 0 {
		return path[:i]
	}
	return path
}

// WithAuditData limits both audit expressions and selected log fields to the same request attributes.
func WithAuditData(ctx context.Context, method, host, path string) context.Context {
	fields := map[string]string{"method": method, "host": host, "path": path}
	for key, value := range fields {
		if len(value) > 256 {
			fields[key] = strings.ToValidUTF8(value[:256], "")
		}
	}
	return context.WithValue(ctx, auditKey{}, &AuditData{Fields: fields, Annotations: make(map[string]string)})
}

func AuditFrom(ctx context.Context) *AuditData {
	audit, _ := ctx.Value(auditKey{}).(*AuditData)
	return audit
}
