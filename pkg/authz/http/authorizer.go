package http

import (
	"bufio"
	"context"
	"fmt"
	"net/http"
	"time"

	"github.com/go-logr/logr"
	"github.com/google/cel-go/cel"
	"github.com/kyverno/kyverno-authz/pkg/authz"
	httpcel "github.com/kyverno/kyverno-authz/pkg/cel/libs/authz/http"
	httpserver "github.com/kyverno/kyverno-authz/pkg/cel/libs/httpserver"
	"github.com/kyverno/kyverno-authz/pkg/cel/utils"
	"github.com/kyverno/kyverno-authz/pkg/engine"
	"github.com/kyverno/kyverno-authz/pkg/events"
	"github.com/kyverno/kyverno-authz/pkg/metrics"
	"github.com/kyverno/sdk/core"
	"k8s.io/client-go/dynamic"
	ctrl "sigs.k8s.io/controller-runtime"
)

type authorizer struct {
	engine        core.Engine[dynamic.Interface, *httpcel.CheckRequest, engine.Evaluation[*httpcel.CheckResponse]]
	dyn           dynamic.Interface
	inputProgram  cel.Program
	outputProgram cel.Program
	nestedRequest bool
	eventHandler  events.EventIface[httpcel.CheckRequest]
	// defaultDecision applies to requests that match no policy
	defaultDecision authz.DefaultDecision
	// ready reports whether policies are loaded
	ready func() bool
}

func NewAuthorizer(
	e core.Engine[dynamic.Interface, *httpcel.CheckRequest, engine.Evaluation[*httpcel.CheckResponse]],
	dyn dynamic.Interface,
	inputProg cel.Program,
	outputProg cel.Program,
	nestedRequest bool,
	eventIface events.EventIface[httpcel.CheckRequest]) *authorizer {
	return &authorizer{
		engine:        e,
		dyn:           dyn,
		inputProgram:  inputProg,
		outputProgram: outputProg,
		nestedRequest: nestedRequest,
		eventHandler:  eventIface,
		ready:         func() bool { return true },
	}
}

func (a *authorizer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	decision := metrics.DecisionError
	source := metrics.SourceServer
	defer func() {
		metrics.RecordAuthzDecision(metrics.ModeHTTP, decision, source, start)
	}()
	logger := ctrl.LoggerFrom(r.Context()).WithValues("from", r.RemoteAddr)
	logger.Info("received request")
	// reject requests until policies are loaded, so that the gateway's failure mode applies
	if !a.ready() {
		decision = metrics.DecisionUnavailable
		w.Header().Set("Retry-After", "1")
		http.Error(w, authz.NotReadyReason, http.StatusServiceUnavailable)
		return
	}
	if a.nestedRequest {
		reader := bufio.NewReader(r.Body)
		req, err := http.ReadRequest(reader)
		if err != nil {
			writeErrResp(logger, w, err)
			return
		}
		r = req
	}
	httpReq, err := httpcel.NewRequest(r)
	if err != nil {
		writeErrResp(logger, w, err)
		return
	}
	if a.inputProgram != nil {
		out, _, err := a.inputProgram.Eval(map[string]any{
			"object": &httpReq,
		})
		if err != nil {
			writeErrResp(logger, w, err)
			return
		}
		if out.Value() != nil {
			out, ok := out.Value().(*httpcel.CheckRequest)
			if ok && out != nil {
				httpReq = *out
			}
		}
	}
	response := a.engine.Handle(r.Context(), a.dyn, &httpReq)
	if response.Error != nil {
		source = metrics.SourceEngine
		metrics.RecordHTTPRequestError(r.Context(), httpReq, response.Error)
		a.eventHandler.Push(context.Background(), time.Now(), httpReq, events.NewResultAccessor(nil, response.Error, response.PolicyName))
		writeErrResp(logger, w, response.Error)
		return
	}
	result := response.Result
	if result == nil {
		source = metrics.SourceDefault
		if a.defaultDecision == authz.DefaultDecisionDeny {
			result = &httpcel.CheckResponse{
				Denied: &httpcel.CheckResponseDenied{Reason: authz.NoMatchReason},
			}
			decision = metrics.DecisionDeny
		} else {
			result = &httpcel.CheckResponse{
				Ok: &httpcel.CheckResponseOk{},
			}
			decision = metrics.DecisionAllow
		}
	} else if result.Denied != nil {
		decision = metrics.DecisionDeny
		source = metrics.SourcePolicy
	} else {
		decision = metrics.DecisionAllow
		source = metrics.SourcePolicy
	}

	// result will never be nil here because we set it in the block above
	a.eventHandler.Push(context.Background(), time.Now(), httpReq, events.NewResultAccessor(*result, nil, response.PolicyName))
	defer metrics.RecordHTTPRequest(r.Context(), start, httpReq, result)
	out, _, err := a.outputProgram.Eval(map[string]any{
		"object": result,
	})
	if err != nil {
		decision = metrics.DecisionError
		source = metrics.SourceServer
		writeErrResp(logger, w, err)
		return
	}
	if out, err := utils.ConvertToNative[httpserver.HttpResponse](out); err != nil {
		decision = metrics.DecisionError
		source = metrics.SourceServer
		writeErrResp(logger, w, err)
	} else {
		writeResponse(logger, w, out)
	}
}

func writeErrResp(logger logr.Logger, w http.ResponseWriter, err error) {
	w.WriteHeader(http.StatusInternalServerError)
	fmt.Fprint(w, err.Error()) //nolint:errcheck
	logger.Error(err, "an error has occurred")
}

func writeResponse(logger logr.Logger, w http.ResponseWriter, resp httpserver.HttpResponse) {
	if resp.Header != nil {
		for k, v := range resp.Header {
			for _, val := range v {
				w.Header().Set(k, val)
			}
		}
	}
	w.WriteHeader(resp.Status)
	if resp.Body != nil {
		_, err := w.Write(resp.Body)
		if err != nil {
			logger.Error(err, "failed to write body")
		}
	}
}
