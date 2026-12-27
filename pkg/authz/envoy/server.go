package envoy

import (
	"context"
	"net"

	authv3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	"github.com/kyverno/kyverno-authz/pkg/authz"
	"github.com/kyverno/kyverno-authz/pkg/engine"
	"github.com/kyverno/kyverno-authz/pkg/events"
	"github.com/kyverno/kyverno-authz/pkg/server"
	"google.golang.org/grpc"
	"google.golang.org/grpc/reflection"
	"k8s.io/client-go/dynamic"
)

func NewServer(network, addr string, source engine.EnvoySource, dynclient dynamic.Interface, eventHandler events.EventIface[*authv3.CheckRequest]) server.ServerFunc {
	return func(ctx context.Context) error {
		// create a server
		s := grpc.NewServer()
		svc := newService(source, dynclient, eventHandler)
		// register our authorization service
		authv3.RegisterAuthorizationServer(s, svc)
		// register reflection service
		reflection.Register(s)
		// create a listener
		l, err := net.Listen(network, addr)
		if err != nil {
			return err
		}
		// run server
		return server.RunGrpc(ctx, s, l)
	}
}

func newService(source engine.EnvoySource, dynclient dynamic.Interface, eventHandler events.EventIface[*authv3.CheckRequest]) *service {
	return &service{
		engine:       authz.NewEngine(source, func(r *authv3.CheckResponse) bool { return r.GetDeniedResponse() != nil }),
		dynclient:    dynclient,
		eventHandler: eventHandler,
	}
}
