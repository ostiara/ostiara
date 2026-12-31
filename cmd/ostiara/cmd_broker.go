package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"

	"github.com/ostiara/ostiara/internal/audit"
	"github.com/ostiara/ostiara/internal/broker"
	"github.com/ostiara/ostiara/internal/classify"
	"github.com/ostiara/ostiara/internal/kube"
	"github.com/ostiara/ostiara/internal/notify"
	"github.com/ostiara/ostiara/internal/recording"
	"github.com/ostiara/ostiara/internal/trace"
)

// runBroker serves the broker API until interrupted.
func runBroker(args []string) error {
	fs := flag.NewFlagSet("broker", flag.ContinueOnError)
	addr := fs.String("addr", ":8080", "address to listen on")
	kubeconfig := fs.String("kubeconfig", "", "path to kubeconfig (default: in-cluster, $KUBECONFIG or ~/.kube/config)")
	authMode := fs.String("auth", "tokenreview", "how to identify callers: tokenreview, or header (dev only)")
	audience := fs.String("token-audience", "", "only accept tokens issued for this audience, e.g. ostiara (tokenreview only)")
	tlsCert := fs.String("tls-cert", "", "TLS certificate file (PEM); serve HTTPS when set with -tls-key")
	tlsKey := fs.String("tls-key", "", "TLS private key file (PEM)")
	auditPath := fs.String("audit-log", "-", "where to append audit events as JSON lines: - for stdout, or a file path")
	recordingsDir := fs.String("recordings-dir", "", "record every exec session into this directory (asciicast files); empty means off")
	tetragonNS := fs.String("tetragon-namespace", "", "record what each shell actually runs in the audit log, from the Tetragon pods in this namespace (docs/audit.md); empty means off")
	tetragonSelector := fs.String("tetragon-selector", "app.kubernetes.io/name=tetragon", "label selector for the Tetragon pods, one per node")
	tetragonContainer := fs.String("tetragon-container", "export-stdout", "the container in them that logs its events as JSON")
	recordInput := fs.Bool("record-input", false, "also record keystrokes, which can include passwords typed at prompts that don't echo")
	notifyDetail := fs.String("notify-detail", "full", "chat messages: full, or minimal (no pods, commands or reasons)")
	policyFile := fs.String("policy-file", "", "approval rules per namespace (YAML); empty means one approval from anyone but the requester")
	actionsFile := fs.String("actions-file", "", "catalog of predefined actions (YAML); empty means the built-in ps, df, env")
	recordingsBucket := fs.String("recordings-bucket", "", "also move finished recordings to this bucket: s3://name?region=..., gs://name or azblob://container (needs the container image's build)")
	recordingMax := fs.Int64("recording-max-bytes", recording.DefaultLimit, "cap per recording; longer sessions are cut off and marked truncated")
	checkpointEvery := fs.Duration("audit-checkpoint-interval", time.Minute, "how often to publish the audit log's head to the Kubernetes audit log (0 turns it off)")
	checkpointNS := fs.String("audit-checkpoint-namespace", "", "namespace for checkpoint leases (default: the broker's own, or ostiara-system)")
	sessionsIn := fs.String("sessions", "memory", "where sessions are kept: memory (one replica, lost on restart) or kubernetes (Session objects, shared by replicas)")
	sessionsNS := fs.String("sessions-namespace", "", "namespace for Session objects (default: the broker's own, or ostiara-system)")
	retention := fs.Duration("session-retention", 7*24*time.Hour, "how long finished sessions stay listed")
	replicaName := fs.String("replica", os.Getenv("POD_NAME"), "this broker replica's name, as -peers names it")
	peerList := fs.String("peers", "", "every broker replica as name=host:port, comma-separated, so a replay finds the replica that recorded it")
	watchProt := fs.Bool("watch-protection", false, "alert in chat and the audit log when an enforced namespace's label, ostiara's admission policies or break-glass change (needs RBAC to watch them)")
	webhookToken := fs.String("audit-webhook-token-file", "", "accept the API server's audit events at POST /v1/audit-events with this bearer token, and alert in chat on direct pod access")
	auditSub := fs.String("audit-subscription", "", "read the API server's audit events from this subscription and alert in chat on direct pod access, e.g. gcppubsubv2://projects/p/subscriptions/s (needs the container image's build)")
	brokerUser := fs.String("broker-user", defaultBrokerUser, "the broker's Kubernetes username, whose pod access isn't direct")
	chatLinkTTL := fs.Duration("chat-link-ttl", 30*24*time.Hour, "how long a Slack account linked with ostiara chat link may approve before it must be linked again")
	var cls classifierFlags
	fs.StringVar(&cls.kind, "classifier", "", "check lines in guarded shells where the policy says classify: claude, vertex, bedrock, openai or webhook; empty means off")
	fs.StringVar(&cls.model, "classifier-model", "", "model: for claude, vertex or bedrock (default "+classify.DefaultModel+"), required for openai, e.g. gpt-5-mini or gemini-2.5-flash")
	fs.StringVar(&cls.effort, "classifier-effort", "", "claude, vertex or bedrock: low (default), medium or high; openai: the reasoning_effort to send, e.g. none to turn thinking off on Ollama, or minimal or low; unset sends none")
	fs.StringVar(&cls.url, "classifier-url", "", "openai: the API base, e.g. https://api.openai.com/v1; webhook: the endpoint; claude: a gateway in place of the Claude API")
	fs.StringVar(&cls.project, "classifier-project", "", "vertex: the Google Cloud project")
	fs.StringVar(&cls.region, "classifier-region", "", "vertex or bedrock: the region, e.g. global or us-east-1")
	fs.DurationVar(&cls.timeout, "classifier-timeout", 5*time.Second, "how long a line waits for the classifier")
	fs.StringVar(&cls.onError, "classifier-on-error", "approve", "when the classifier is down or slow: approve (wait for an approver) or allow (run the line)")
	drainTimeout := fs.Duration("drain-timeout", 30*time.Second, "on shutdown, how long to wait for open shells and port-forwards before cutting them")
	if err := fs.Parse(args); err != nil {
		return err
	}

	if *authMode == "header" {
		if err := checkHeaderMode(*addr, os.Getenv("KUBERNETES_SERVICE_HOST") != ""); err != nil {
			return err
		}
	}

	logger := slog.New(slog.NewTextHandler(os.Stderr, nil))
	clientset, config, err := kube.NewClient(*kubeconfig)
	if err != nil {
		return err
	}
	auth, err := newAuthenticator(*authMode, *audience, clientset)
	if err != nil {
		return err
	}
	if *authMode == "header" {
		logger.Warn("auth=header trusts the X-Ostiara-User header; use only for local development")
	}
	tlsConf, err := loadTLS(*tlsCert, *tlsKey)
	if err != nil {
		return err
	}
	if tlsConf == nil {
		logger.Warn("serving plain HTTP: callers' tokens cross the network unencrypted; set -tls-cert and -tls-key")
	}

	auditLog, closeAudit, err := openAudit(*auditPath)
	if err != nil {
		return err
	}
	if key := os.Getenv("OSTIARA_AUDIT_KEY"); key != "" {
		auditLog.WithKey([]byte(key))
		logger.Info("audit log lines are signed (HMAC)")
	}
	defer closeAudit()

	slackApp, slackAppToken, err := slackAppFromEnv()
	if err != nil {
		return err
	}
	var extra []notify.Sender
	if slackApp != nil {
		extra = append(extra, slackApp)
	}
	notifier, err := newNotifier(logger, *notifyDetail, extra...)
	if err != nil {
		return err
	}
	recordings, err := openRecordings(*recordingsDir, *recordingMax, *recordingsBucket)
	if err != nil {
		return err
	}
	if recordings != nil && recordings.Bucket != nil {
		defer recordings.Bucket.Close()
	}
	if recordings == nil {
		logger.Warn("sessions aren't recorded; set -recordings-dir to keep what was done in each shell")
	}
	if notifier != nil {
		defer notifier.Close()
	}

	store, err := newSessionStore(*sessionsIn, *sessionsNS, config)
	if err != nil {
		return err
	}
	peers, err := parsePeers(*peerList, *replicaName, tlsConf)
	if err != nil {
		return err
	}
	brokerSrv, err := newBrokerServer(store, auth, clientset, config, logger, auditLog, notifier, recordings, *recordInput).WithActions(*actionsFile)
	if err != nil {
		return err
	}
	if *tetragonNS != "" {
		brokerSrv.WithTracing(&trace.Tetragon{Client: clientset, Namespace: *tetragonNS, Selector: *tetragonSelector, Container: *tetragonContainer})
	}
	brokerSrv.WithReplicas(*replicaName, peers)
	if slackApp != nil && slackApp.Buttons {
		links, err := newChatLinks(*sessionsIn, *sessionsNS, clientset)
		if err != nil {
			return err
		}
		brokerSrv.WithChat(links, slackApp, *chatLinkTTL)
		slackApp.Remember = brokerSrv.SetChatMessage
	}
	if err := cls.apply(context.Background(), brokerSrv, logger); err != nil {
		return err
	}
	if _, err := brokerSrv.WithPolicy(*policyFile); err != nil {
		return err
	}
	handler := brokerSrv.Handler()
	alerts := newAccessAlerts(logger, clientset, *brokerUser, auditLog, notifier)
	if *webhookToken != "" {
		token, err := readToken(*webhookToken)
		if err != nil {
			return err
		}
		if tlsConf == nil {
			logger.Warn("the audit webhook's token crosses the network unencrypted; set -tls-cert and -tls-key")
		}
		mux := http.NewServeMux()
		mux.Handle("POST /v1/audit-events", alerts.webhook(token))
		mux.Handle("/", handler)
		handler = mux
	}

	srv := &http.Server{
		Addr:              *addr,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		TLSConfig:         tlsConf,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// Checkpoints stop after the server has shut down, so the last one covers every line.
	cpCtx, cpStop := context.WithCancel(context.Background())
	checkpointsDone := startCheckpoints(cpCtx, logger, auditLog, clientset, *checkpointEvery, *checkpointNS)
	defer func() { cpStop(); <-checkpointsDone }()

	go sweepSessions(ctx, logger, store, *retention)
	go brokerSrv.ShipRecordings(ctx, time.Minute)
	if *watchProt {
		go watchProtection(ctx, logger, clientset, *replicaName, auditLog, notifier)
	}
	if *auditSub != "" {
		go alerts.subscribe(ctx, *auditSub)
	}
	if slackApp != nil && slackApp.Buttons {
		go slackApp.Listen(ctx, slackAppToken, brokerSrv, logger)
	}

	errCh := make(chan error, 1)
	go func() {
		logger.Info("broker listening", "addr", *addr, "apiServer", config.Host, "auth", *authMode,
			"tokenAudience", *audience, "tls", tlsConf != nil, "auditLog", *auditPath,
			"sessions", *sessionsIn, "replica", *replicaName, "peers", len(peersOf(peers)), "recordingsBucket", *recordingsBucket)
		if tlsConf != nil {
			errCh <- srv.ListenAndServeTLS("", "")
		} else {
			errCh <- srv.ListenAndServe()
		}
	}()

	select {
	case err := <-errCh:
		return err
	case <-ctx.Done():
		logger.Info("shutting down")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		err := srv.Shutdown(shutdownCtx) // stops new requests; open shells are hijacked and carry on
		if open := brokerSrv.Streams(); open > 0 {
			logger.Info("waiting for open sessions to end", "open", open, "upTo", *drainTimeout)
		}
		if cut := brokerSrv.Drain(*drainTimeout); cut > 0 {
			logger.Warn("cut sessions still open at the drain timeout", "cut", cut)
		}
		return err
	}
}

// newChatLinks keeps Slack links where the sessions are: in memory, or in a ConfigMap that
// every replica shares, which must exist (deploy/broker.yaml and the chart create it).
func newChatLinks(sessions, namespace string, clientset kubernetes.Interface) (broker.LinkStore, error) {
	if sessions == "memory" {
		return &broker.MemoryLinks{}, nil
	}
	ns := namespace
	if ns == "" {
		ns = kube.OwnNamespace("ostiara-system")
	}
	links := &broker.ConfigMapLinks{Client: clientset, Namespace: ns}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := links.Read(ctx); err != nil {
		return nil, fmt.Errorf("slack approvals keep links in ConfigMap %s/%s, which the broker can't read: %w", ns, broker.ChatLinksConfigMap, err)
	}
	return links, nil
}

// newSessionStore keeps sessions in memory, or in Session objects that every replica shares.
func newSessionStore(where, namespace string, config *rest.Config) (*broker.Store, error) {
	switch where {
	case "memory":
		return broker.NewStore(), nil
	case "kubernetes":
		client, err := dynamic.NewForConfig(config)
		if err != nil {
			return nil, err
		}
		if namespace == "" {
			namespace = kube.OwnNamespace("ostiara-system")
		}
		return broker.NewStoreWith(broker.NewKubeBackend(client, namespace)), nil
	default:
		return nil, fmt.Errorf("unknown -sessions %q (want memory or kubernetes)", where)
	}
}

// parsePeers reads -peers; one replica, or none listed, needs no peers.
func parsePeers(list, self string, tlsConf *tls.Config) (*broker.Peers, error) {
	addrs := map[string]string{}
	for _, item := range strings.Split(list, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		name, addr, ok := strings.Cut(item, "=")
		if !ok || name == "" || addr == "" {
			return nil, fmt.Errorf("-peers wants name=host:port items, got %q", item)
		}
		addrs[name] = addr
	}
	if len(addrs) < 2 {
		return nil, nil
	}
	if self == "" {
		return nil, errors.New("-peers needs -replica (or $POD_NAME): this replica's name")
	}
	if _, ok := addrs[self]; !ok {
		return nil, fmt.Errorf("-replica %q isn't one of -peers", self)
	}
	var pinned *tls.Config
	if tlsConf != nil {
		pinned = broker.PinnedTLS(tlsConf.Certificates[0])
	}
	return broker.NewPeers(addrs, pinned), nil
}

func peersOf(p *broker.Peers) map[string]string {
	if p == nil {
		return nil
	}
	return p.Addrs
}

// sweepSessions deletes finished sessions older than keep, now and every 10 minutes.
func sweepSessions(ctx context.Context, logger *slog.Logger, store *broker.Store, keep time.Duration) {
	for {
		if n, err := store.Sweep(keep); err != nil {
			logger.Warn("sweeping old sessions failed", "err", err)
		} else if n > 0 {
			logger.Info("swept old sessions", "deleted", n)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(10 * time.Minute):
		}
	}
}

// startCheckpoints publishes the audit log's head to the Kubernetes audit log until ctx ends,
// then once more; the returned channel closes when it's done.
func startCheckpoints(ctx context.Context, logger *slog.Logger, auditLog *audit.Log, clientset kubernetes.Interface, every time.Duration, namespace string) <-chan struct{} {
	done := make(chan struct{})
	if every <= 0 {
		logger.Warn("audit checkpoints are off: whoever controls the broker could rewrite log lines not yet shipped")
		close(done)
		return done
	}
	if namespace == "" {
		namespace = kube.OwnNamespace("ostiara-system")
	}
	cp := &audit.Checkpointer{Log: auditLog, Publish: kube.LeasePublisher(clientset, namespace)}
	logger.Info("publishing audit checkpoints", "every", every, "namespace", namespace)
	go func() {
		defer close(done)
		cp.Run(ctx, every, func(err error) { logger.Warn("audit checkpoint not published", "err", err) })
	}()
	return done
}

// newAuthenticator picks how the broker identifies callers.
func newAuthenticator(mode, audience string, clientset kubernetes.Interface) (broker.Authenticator, error) {
	switch mode {
	case "tokenreview":
		return broker.TokenReviewAuth{Reviews: clientset.AuthenticationV1().TokenReviews(), Audience: audience}, nil
	case "header":
		if audience != "" {
			return nil, errors.New("-token-audience needs -auth tokenreview")
		}
		return broker.HeaderAuth{}, nil
	default:
		return nil, fmt.Errorf("unknown -auth %q (want tokenreview or header)", mode)
	}
}

// loadTLS reads the broker's certificate; both files empty means plain HTTP (nil config).
func loadTLS(certFile, keyFile string) (*tls.Config, error) {
	if certFile == "" && keyFile == "" {
		return nil, nil
	}
	if certFile == "" || keyFile == "" {
		return nil, errors.New("set both -tls-cert and -tls-key, or neither")
	}
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, fmt.Errorf("load TLS certificate: %w", err)
	}
	return &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}, nil
}

// checkHeaderMode keeps -auth header on this machine: loopback only, never inside a pod.
func checkHeaderMode(addr string, inCluster bool) error {
	if inCluster {
		return errors.New("-auth header is for local development and won't run inside a cluster; use -auth tokenreview")
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("bad -addr %q: %w", addr, err)
	}
	ip := net.ParseIP(host)
	if host == "localhost" || (ip != nil && ip.IsLoopback()) {
		return nil
	}
	return fmt.Errorf("-auth header lets anyone claim any identity, so it only listens on this machine: use -addr 127.0.0.1:8080 (got %q)", addr)
}

// openAudit opens the audit destination: stdout for "-", otherwise a file opened for appending.
func openAudit(path string) (*audit.Log, func(), error) {
	if path == "-" || path == "" {
		return audit.New(os.Stdout), func() {}, nil
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
	if err != nil {
		return nil, nil, fmt.Errorf("open audit log: %w", err)
	}
	return audit.New(f), func() { f.Close() }, nil
}

func newBrokerServer(store *broker.Store, auth broker.Authenticator, clientset kubernetes.Interface, config *rest.Config,
	logger *slog.Logger, auditLog *audit.Log, notifier *notify.Dispatcher, recordings *recording.Store, recordInput bool) *broker.Server {
	srv := broker.NewServer(store, auth, clientset, config, logger, auditLog)
	if recordings != nil {
		srv.WithRecordings(*recordings, recordInput)
	}
	if notifier != nil {
		srv.WithNotifier(notifier)
	}
	return srv
}

// slackAppFromEnv reads a Slack app's bot token and channel, and its app-level token for
// buttons, from the environment (mount them from a Secret); nil if no bot token is set.
func slackAppFromEnv() (*notify.SlackApp, string, error) {
	bot := strings.TrimSpace(os.Getenv("OSTIARA_SLACK_BOT_TOKEN"))
	if bot == "" {
		return nil, "", nil
	}
	channel := strings.TrimSpace(os.Getenv("OSTIARA_SLACK_CHANNEL"))
	appToken := strings.TrimSpace(os.Getenv("OSTIARA_SLACK_APP_TOKEN"))
	switch {
	case !strings.HasPrefix(bot, "xoxb-"):
		return nil, "", errors.New("OSTIARA_SLACK_BOT_TOKEN must be the app's bot token (xoxb-…)") // don't echo it
	case channel == "":
		return nil, "", errors.New("OSTIARA_SLACK_CHANNEL must name the channel to post in, by ID (e.g. C0123456789)")
	case appToken != "" && !strings.HasPrefix(appToken, "xapp-"):
		return nil, "", errors.New("OSTIARA_SLACK_APP_TOKEN must be the app-level token (xapp-…)")
	}
	return &notify.SlackApp{BotToken: bot, Channel: channel, Buttons: appToken != ""}, appToken, nil
}

// newNotifier reads webhook URLs from the environment (mount them from a Secret), and adds
// extra senders such as a Slack app; none means no chat.
func newNotifier(logger *slog.Logger, detail string, extra ...notify.Sender) (*notify.Dispatcher, error) {
	if detail != "full" && detail != "minimal" {
		return nil, fmt.Errorf("-notify-detail must be full or minimal, got %q", detail)
	}
	var senders []notify.Sender
	for _, w := range []struct {
		env  string
		make func(string) notify.Sender
	}{
		{"OSTIARA_SLACK_WEBHOOK_URL", func(u string) notify.Sender { return notify.Slack{URL: u} }},
		{"OSTIARA_TEAMS_WEBHOOK_URL", func(u string) notify.Sender { return notify.Teams{URL: u} }},
	} {
		raw := strings.TrimSpace(os.Getenv(w.env))
		if raw == "" {
			continue
		}
		u, err := url.Parse(raw)
		if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
			return nil, fmt.Errorf("%s isn't a valid http(s) URL", w.env) // don't echo it: it's a secret
		}
		if u.Scheme != "https" {
			logger.Warn("webhook URL isn't https; use http only for local testing", "env", w.env)
		}
		senders = append(senders, w.make(raw))
	}
	senders = append(senders, extra...)
	if len(senders) == 0 {
		return nil, nil
	}
	names := []string{}
	for _, s := range senders {
		names = append(names, s.Name())
	}
	logger.Info("chat notifications on", "to", strings.Join(names, ","), "detail", detail)
	d := notify.NewDispatcher(logger, senders...)
	if detail == "minimal" {
		d.Minimal()
	}
	return d, nil
}

// openRecordings checks the recordings directory is writable, and the bucket reachable, now
// rather than at the first session.
func openRecordings(dir string, limit int64, bucketURL string) (*recording.Store, error) {
	if dir == "" {
		if bucketURL != "" {
			return nil, errors.New("-recordings-bucket needs -recordings-dir: recordings are written there first")
		}
		return nil, nil
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("recordings directory: %w", err)
	}
	probe, err := os.CreateTemp(dir, ".write-check-*")
	if err != nil {
		return nil, fmt.Errorf("recordings directory %s isn't writable: %w", dir, err)
	}
	probe.Close()
	os.Remove(probe.Name())
	st := &recording.Store{Dir: dir, Limit: limit}
	if bucketURL != "" {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		b, err := recording.OpenBucket(ctx, bucketURL)
		if err != nil {
			return nil, err
		}
		if err := b.Check(ctx); err != nil {
			b.Close()
			return nil, fmt.Errorf("recordings bucket %s isn't reachable: %w", bucketURL, err)
		}
		st.Bucket = b
	}
	return st, nil
}

type classifierFlags struct {
	kind, model, effort, url, project, region, onError string
	timeout                                            time.Duration
}

// apply builds the classifier the flags name. Keys come from the environment: ANTHROPIC_API_KEY
// for claude, OSTIARA_CLASSIFIER_TOKEN for openai and webhook; vertex and bedrock use the pod's
// cloud identity.
func (f classifierFlags) apply(ctx context.Context, srv *broker.Server, logger *slog.Logger) error {
	if f.kind == "" {
		return nil
	}
	if f.onError != "approve" && f.onError != "allow" {
		return fmt.Errorf("-classifier-on-error must be approve or allow, not %q", f.onError)
	}
	var c classify.Classifier
	var err error
	switch f.kind {
	case "claude":
		if os.Getenv("ANTHROPIC_API_KEY") == "" && f.url == "" {
			return errors.New("-classifier=claude needs ANTHROPIC_API_KEY, or a gateway in -classifier-url")
		}
		c, err = classify.NewClaude(f.model, f.effort, f.url)
	case "vertex":
		if f.project == "" || f.region == "" {
			return errors.New("-classifier=vertex needs -classifier-project and -classifier-region")
		}
		c, err = classify.NewVertex(ctx, f.project, f.region, f.model, f.effort)
	case "bedrock":
		c, err = classify.NewBedrock(ctx, f.region, f.model, f.effort)
	case "openai":
		if f.url == "" || f.model == "" {
			return errors.New("-classifier=openai needs -classifier-url (e.g. https://api.openai.com/v1) and -classifier-model")
		}
		c = &classify.OpenAI{BaseURL: f.url, Model: f.model, Effort: f.effort, Key: os.Getenv("OSTIARA_CLASSIFIER_TOKEN")}
	case "webhook":
		if f.url == "" {
			return errors.New("-classifier=webhook needs -classifier-url")
		}
		c = &classify.Webhook{URL: f.url, Token: os.Getenv("OSTIARA_CLASSIFIER_TOKEN")}
	default:
		return fmt.Errorf("-classifier must be claude, vertex, bedrock, openai or webhook, not %q", f.kind)
	}
	if err != nil {
		return err
	}
	srv.WithClassifier(c, f.timeout, f.onError == "allow")
	logger.Info("guarded shells use a classifier where the policy says classify", "classifier", c.Name(), "onError", f.onError)
	return nil
}
