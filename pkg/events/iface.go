package events

import (
	"context"
	"fmt"
	"time"

	authv3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	"github.com/kyverno/kyverno-authz/pkg/cel/libs/authz/http"
)

var (
	RequestAllowed string = "Allowed"
	RequestDenied  string = "Denied"
	RequestErrored string = "Errored"
)

type EventIface[Req any] interface {
	Push(context.Context, time.Time, Req, ResultAccessor)
}

type CompositeEventSubscriber[Req any] struct {
	inner  []EventIface[Req]
	fields LogFields
}

// its must because if there's an invalid type in the accessor the function panics
type ResultAccessor interface {
	MustGet() (string, error)
}

// PolicyNamer is an optional interface that a ResultAccessor implements to
// expose the name of the policy that produced the decision.
type PolicyNamer interface {
	PolicyName() string
}

type resultAccessorImpl struct {
	result     any
	err        error
	policyName string
}

// NewResultAccessor returns a ResultAccessor. The optional policyName names the
// policy that produced the decision.
func NewResultAccessor(res any, err error, policyName ...string) *resultAccessorImpl {
	r := &resultAccessorImpl{
		result: res,
		err:    err,
	}
	if len(policyName) != 0 {
		r.policyName = policyName[0]
	}
	return r
}

func (r *resultAccessorImpl) PolicyName() string {
	return r.policyName
}

func (r *resultAccessorImpl) MustGet() (string, error) {
	if r.err != nil {
		return RequestErrored, r.err
	}

	switch res := r.result.(type) {
	case *authv3.CheckResponse:
		if res.GetDeniedResponse() != nil {
			return RequestDenied, nil
		}
		return RequestAllowed, nil
	case http.CheckResponse:
		if res.Denied != nil {
			return RequestDenied, nil
		}
		return RequestAllowed, nil
	default:
		// should never happen, if it does then that's a coding error
		panic(fmt.Sprintf("got an unknown type of result in the accessor %T", res))
	}
}

type event[Req any] struct {
	t   time.Time
	req Req
	res ResultAccessor
}

func newEvent[Req any](t time.Time, req Req, res ResultAccessor) event[Req] {
	ev := event[Req]{t: t, res: res}
	// A formatted event has everything it needs. Don't queue the original request.
	if _, ok := res.(formattedResult); !ok {
		ev.req = req
	}
	return ev
}

func NewComposite[Req any](subscribers ...EventIface[Req]) EventIface[Req] {
	return NewCompositeWithFields(nil, subscribers...)
}

func NewCompositeWithFields[Req any](fields LogFields, subscribers ...EventIface[Req]) EventIface[Req] {
	return &CompositeEventSubscriber[Req]{inner: subscribers, fields: fields}
}

func NeedsRequestFields[Req any](handler EventIface[Req]) bool {
	c, ok := handler.(*CompositeEventSubscriber[Req])
	return ok && (c.fields["method"] || c.fields["host"] || c.fields["path"] || c.fields["auditAnnotations"])
}

func (c *CompositeEventSubscriber[Req]) Push(ctx context.Context, t time.Time, req Req, res ResultAccessor) {
	if len(c.fields) != 0 {
		res = c.fields.format(ctx, t, res)
	}
	for _, sub := range c.inner {
		sub.Push(ctx, t, req, res)
	}
}
