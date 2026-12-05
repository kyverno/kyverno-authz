package authzserver

import (
	"context"
	"fmt"
	"os"
	"time"

	"github.com/cespare/xxhash/v2"
	authv3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	vpol "github.com/kyverno/api/api/policies.kyverno.io/v1"
	"github.com/kyverno/kyverno-authz/apis"
	"github.com/kyverno/kyverno-authz/pkg/authz/envoy"
	"github.com/kyverno/kyverno-authz/pkg/commands/serve/options"
	"github.com/kyverno/kyverno-authz/pkg/engine"
	vpolcompiler "github.com/kyverno/kyverno-authz/pkg/engine/compiler"
	"github.com/kyverno/kyverno-authz/pkg/engine/snapshot"
	"github.com/kyverno/kyverno-authz/pkg/engine/sources"
	"github.com/kyverno/kyverno-authz/pkg/events"
	"github.com/kyverno/kyverno-authz/pkg/probes"
	"github.com/kyverno/kyverno-authz/pkg/signals"
	"github.com/kyverno/kyverno-authz/pkg/state"
	"github.com/kyverno/kyverno-authz/pkg/utils"
	"github.com/kyverno/kyverno-authz/pkg/utils/ocifs"
	"github.com/kyverno/sdk/core"
	openreportsclient "github.com/openreports/reports-api/pkg/client/clientset/versioned/typed/openreports.io/v1alpha1"
	"github.com/spf13/cobra"
	"go.uber.org/multierr"
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/util/wait"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/clientcmd"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"
)

func Command() *cobra.Command {
	var (
		probesAddress         string
		metricsAddress        string
		grpcAddress           string
		grpcNetwork           string
		kubeConfigOverrides   clientcmd.ConfigOverrides
		externalPolicySources []string
		kubePolicySource      bool
		imagePullSecrets      []string
		allowInsecureRegistry bool
		msgFormat             string
		eventsEnabled         bool
		openreportsEnabled    bool
		reportFlushInterval   string
		resultBufSize         int
		reportsFilter         string
		lifecycle             options.Lifecycle
	)
	command := &cobra.Command{
		Use:   "authz-server",
		Short: "Start the Kyverno Authz Server",
		RunE: func(cmd *cobra.Command, args []string) error {
			filter, err := events.ParseReportsFilter(reportsFilter)
			if err != nil {
				return err
			}
			defaultDecision, err := lifecycle.Validate()
			if err != nil {
				return err
			}
			// setup signals aware context
			return signals.Do(context.Background(), func(signalCtx context.Context) error {
				// track errors
				var probesErr, serverErr, mgrErr, syncErr error
				err := func(signalCtx context.Context) error {
					logger := ctrl.LoggerFrom(signalCtx)
					kubeOk := true
					// create a rest config
					kubeConfig := clientcmd.NewNonInteractiveDeferredLoadingClientConfig(
						clientcmd.NewDefaultClientConfigLoadingRules(),
						&kubeConfigOverrides,
					)
					config, err := kubeConfig.ClientConfig()
					if err != nil {
						logger.Info("Warning, no kubernetes cluster configuration found, some features will be disabled")
						kubeOk = false
					}
					// create a cancellable context, it outlives the termination signal so that the server can drain
					ctx, cancel := context.WithCancel(context.WithoutCancel(signalCtx))
					// cancel context at the end
					defer cancel()
					// create a wait group
					var group wait.Group
					// wait all tasks in the group are over
					defer group.Wait()
					// if setup fails, stop the tasks already started, so that group.Wait returns
					started := false
					defer func() {
						if !started {
							cancel()
						}
					}()
					// track the server lifecycle
					tracker := state.NewTracker()
					// on termination signal, fail readiness, wait for the drain delay, then stop
					group.StartWithContext(ctx, func(ctx context.Context) {
						tracker.DrainOnSignal(signalCtx, ctx, lifecycle.DrainDelay, cancel)
					})
					// probes server, started first so that probes report startup progress
					if probesAddress != "" {
						probesServer := probes.NewServer(probesAddress, tracker.Serving)
						group.StartWithContext(ctx, func(ctx context.Context) {
							defer cancel()
							probesErr = probesServer.Run(ctx)
						})
					}
					// load sources
					var source engine.EnvoySource
					var mgr ctrl.Manager
					var kubeSource *sources.Kube[engine.EnvoyPolicy]
					// requests evaluate against an immutable snapshot of the policy sources
					snap := snapshot.New(core.MakeSourceFunc(func(ctx context.Context) ([]engine.EnvoyPolicy, error) {
						return source.Load(ctx)
					}), tracker, snapshot.Options{
						MinPolicies: lifecycle.MinPolicies,
						Strict:      lifecycle.Strict,
					})
					var dyn dynamic.Interface

					// envoy type generics need to be pointers due to the fact that they are protos and contain mutexes
					envoyEventHandlers := []events.EventIface[*authv3.CheckRequest]{}
					envoyEventHandlers = append(envoyEventHandlers, events.NewWriterEventSubscriber[*authv3.CheckRequest](
						os.Stdout,
						logger,
						msgFormat,
					))

					if kubeOk {
						// Create kubernetes client
						kubeclient, err := kubernetes.NewForConfig(config)
						if err != nil {
							return err
						}
						// create dynamic client
						dynclient, err := dynamic.NewForConfig(config)
						if err != nil {
							return err
						}
						dyn = dynclient
						// initialize compiler
						compiler := vpolcompiler.NewCompiler[dynamic.Interface, *authv3.CheckRequest, *authv3.CheckResponse](dynclient)
						namespace, _, err := kubeConfig.Namespace()
						if err != nil {
							return fmt.Errorf("failed to get namespace from kubeconfig: %w", err)
						}
						if namespace == "" || namespace == "default" {
							logger.Info(fmt.Sprintf("Using namespace '%s' - consider setting explicit namespace", namespace))
						}

						// add the k8s events event handler
						if eventsEnabled {
							envoyEventHandlers = append(envoyEventHandlers,
								events.NewK8sEventSubscriber[*authv3.CheckRequest](
									ctx, kubeclient, namespace,
									logger, msgFormat))
						}

						// add the openreports event handler
						if openreportsEnabled {
							if exists, err := utils.CrdExists(config, "reports.openreports.io"); err != nil {
								logger.Error(err, "failed to check if openreports CRD exists")
							} else if exists {
								orClient, err := openreportsclient.NewForConfig(config)
								if err != nil {
									logger.Error(err, "failed to instantiate openreports client")
								} else {
									// the parse duration function returns a zero duration on error
									// hence why we need to create a pointer variable to easily differentiate the absence of this value
									var intervalPtr *time.Duration
									flushInterval, err := time.ParseDuration(reportFlushInterval)
									if err == nil {
										intervalPtr = &flushInterval
									} else {
										logger.Info("error parsing the reports flush interval, will push results to the report immediately")
									}
									reportName := "envoy-authz-report"
									if podName := os.Getenv("POD_NAME"); podName != "" {
										podNameHash := xxhash.Sum64String(podName)
										reportName = fmt.Sprintf("%s-%x", reportName, podNameHash)
									} else {
										logger.Info("POD_NAME environment variable not set, using default report name. there may be a clash")
									}

									envoyEventHandlers = append(envoyEventHandlers, events.NewOpenreportsSubscriber[*authv3.CheckRequest](
										ctx, resultBufSize,
										orClient, intervalPtr, logger,
										reportName, namespace, msgFormat, filter))
								}
							}
						}

						rOpts, nOpts, err := ocifs.RegistryOpts(kubeclient.CoreV1().Secrets(namespace), allowInsecureRegistry, imagePullSecrets...)
						if err != nil {
							return fmt.Errorf("failed to initialize registry opts: %w", err)
						}
						extSources, err := utils.GetExternalSources(compiler, nOpts, rOpts, externalPolicySources...)
						if err != nil {
							return err
						}
						source = sources.NewComposite(extSources...)
						// if kube policy source is enabled
						if kubePolicySource {
							// create a controller manager
							scheme := runtime.NewScheme()
							if err := vpol.Install(scheme); err != nil {
								return err
							}
							mgr, err = ctrl.NewManager(config, ctrl.Options{
								Scheme: scheme,
								Metrics: metricsserver.Options{
									BindAddress: metricsAddress,
								},
								Cache: cache.Options{
									ByObject: map[client.Object]cache.ByObject{
										&vpol.ValidatingPolicy{}: {
											Field: fields.OneTermEqualSelector("spec.evaluation.mode", string(apis.EvaluationModeEnvoy)),
										},
									},
								},
							})
							if err != nil {
								return fmt.Errorf("failed to construct manager: %w", err)
							}
							kubeSource, err = sources.NewKube("envoy", mgr, compiler, snap.Trigger)
							if err != nil {
								return fmt.Errorf("failed to create envoy source: %w", err)
							}
							source = sources.NewComposite(kubeSource, source)
							// start manager
							group.StartWithContext(ctx, func(ctx context.Context) {
								// cancel context at the end
								defer cancel()
								mgrErr = mgr.Start(ctx)
							})
						}
					} else {
						rOpts, nOpts, err := ocifs.RegistryOpts(nil, allowInsecureRegistry)
						if err != nil {
							return fmt.Errorf("failed to initialize registry opts: %w", err)
						}
						// initialize compiler
						compiler := vpolcompiler.NewCompiler[dynamic.Interface, *authv3.CheckRequest, *authv3.CheckResponse](nil)
						extSources, err := utils.GetExternalSources(compiler, nOpts, rOpts, externalPolicySources...)
						if err != nil {
							return err
						}
						source = sources.NewComposite(extSources...)
					}
					// load policies in the background, the server is not ready until the first snapshot is published
					group.StartWithContext(ctx, func(ctx context.Context) {
						tracker.Syncing()
						if mgr != nil {
							if !mgr.GetCache().WaitForCacheSync(ctx) {
								if ctx.Err() == nil {
									syncErr = fmt.Errorf("failed to wait for envoy cache sync")
									cancel()
								}
								return
							}
							if err := kubeSource.Sync(ctx); err != nil {
								syncErr = err
								cancel()
								return
							}
						}
						snap.Run(ctx)
					})

					ev := events.NewComposite(envoyEventHandlers...)
					// auth server
					authServer := envoy.NewServer(grpcNetwork, grpcAddress, snap, dyn, ev, envoy.Options{
						DefaultDecision: defaultDecision,
						Tracker:         tracker,
						ShutdownTimeout: lifecycle.ShutdownTimeout,
					})
					group.StartWithContext(ctx, func(ctx context.Context) {
						// grpc auth server
						defer cancel()
						serverErr = authServer.Run(ctx)
					})
					// setup succeeded, the tasks run until the context is cancelled
					started = true
					return nil
				}(signalCtx)
				return multierr.Combine(err, probesErr, serverErr, mgrErr, syncErr)
			})
		},
	}
	command.Flags().StringVar(&probesAddress, "probes-address", "", "Address to listen on for health checks")
	command.Flags().StringVar(&grpcAddress, "grpc-address", ":9081", "Address to listen on")
	command.Flags().StringVar(&grpcNetwork, "grpc-network", "tcp", "Network to listen on")
	command.Flags().StringVar(&metricsAddress, "metrics-address", ":9082", "Address to listen on for metrics")
	command.Flags().StringArrayVar(&externalPolicySources, "external-policy-source", nil, "External policy sources")
	command.Flags().StringArrayVar(&imagePullSecrets, "image-pull-secret", nil, "Image pull secrets")
	command.Flags().BoolVar(&allowInsecureRegistry, "allow-insecure-registry", false, "Allow insecure registry")
	command.Flags().BoolVar(&kubePolicySource, "kube-policy-source", true, "Enable in-cluster kubernetes policy source")
	command.Flags().BoolVar(&eventsEnabled, "events-enabled", false, "Enable k8s events on authz, if not running in k8s this flag won't take effect")
	command.Flags().BoolVar(&openreportsEnabled, "openreports-enabled", false, "Enable reporting in the openreports format, if not running in k8s or the openreports CRD is not installed this flag won't take effect")
	command.Flags().StringVar(&reportFlushInterval, "report-flush-interval", "", "how often do results get flushed into the openreports report (if active)")
	command.Flags().StringVar(&reportsFilter, "reports-filter", "fail,error", "Comma-separated OpenReports results to store: pass,fail,error,warn,skip (does not filter logs or metrics)")
	command.Flags().StringVar(&msgFormat, "log-msg-format", "[%s] envoy: request %s, response: %s\n", "The format in which request logs would be shown in stdout")
	command.Flags().IntVar(&resultBufSize, "result-buffer-size", 500, "Event buffer size for openreports, note that if the total exceeded the 1MB etcd limit, report flushing will error")
	lifecycle.AddFlags(command.Flags())
	clientcmd.BindOverrideFlags(&kubeConfigOverrides, command.Flags(), clientcmd.RecommendedConfigOverrideFlags("kube-"))
	return command
}
