package main

import (
	"context"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"syscall"
	"time"

	"crypto/tls"
	"crypto/x509"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/health"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/reflection"

	pb "github.com/envsync-cloud/minikms/api/proto/minikms/v1"
	"github.com/envsync-cloud/minikms/internal/audit"
	"github.com/envsync-cloud/minikms/internal/auth"
	"github.com/envsync-cloud/minikms/internal/config"
	"github.com/envsync-cloud/minikms/internal/crypto"
	"github.com/envsync-cloud/minikms/internal/dpop"
	"github.com/envsync-cloud/minikms/internal/escrow"
	grpcadapter "github.com/envsync-cloud/minikms/internal/grpc"
	"github.com/envsync-cloud/minikms/internal/intercept"
	"github.com/envsync-cloud/minikms/internal/keys"
	"github.com/envsync-cloud/minikms/internal/pki"
	"github.com/envsync-cloud/minikms/internal/ratelimit"
	"github.com/envsync-cloud/minikms/internal/service"
	"github.com/envsync-cloud/minikms/internal/store"
)

func loadMTLSServerCreds(cfg *config.Config) (credentials.TransportCredentials, error) {
	if cfg.TLSCAFile == "" {
		return nil, fmt.Errorf("MINIKMS_TLS_CA_FILE is required when MINIKMS_TLS_ENABLED=true")
	}
	cert, err := tls.LoadX509KeyPair(cfg.TLSCert, cfg.TLSKey)
	if err != nil {
		return nil, fmt.Errorf("load server keypair: %w", err)
	}
	pemBytes, err := os.ReadFile(cfg.TLSCAFile)
	if err != nil {
		return nil, fmt.Errorf("read client CA: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pemBytes) {
		return nil, fmt.Errorf("parse client CA")
	}
	return credentials.NewTLS(&tls.Config{
		Certificates:     []tls.Certificate{cert},
		ClientCAs:        pool,
		ClientAuth:       tls.RequireAndVerifyClientCert,
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: crypto.ClassicalCurvePreferences(),
	}), nil
}

func main() {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	cfg, err := config.Load()
	if err != nil {
		log.Fatalf("Failed to load config: %v", err)
	}
	if err := cfg.ValidateDPoP(); err != nil {
		log.Fatalf("Failed to load config: %v", err)
	}
	if err := cfg.ValidateHybridKEM(); err != nil {
		log.Fatalf("Failed to load config: %v", err)
	}
	if err := cfg.ValidateRateLimit(); err != nil {
		log.Fatalf("Failed to load config: %v", err)
	}
	if err := cfg.ValidatePool(); err != nil {
		log.Fatalf("Failed to load config: %v", err)
	}
	if err := cfg.ValidateUnixSocket(); err != nil {
		log.Fatalf("Failed to load config: %v", err)
	}
	if !cfg.TLSEnabled && !cfg.MayServePlaintext() {
		log.Fatalf("Refusing to start without TLS: set MINIKMS_TLS_ENABLED=true or MINIKMS_ALLOW_INSECURE=true for local development only")
	}

	// Load root key — this is the ONLY place the root key is loaded (Issue #1)
	rootKeyHolder := keys.GetRootKeyHolder()
	rootKeyHex, err := keys.LoadRootKeyHex(cfg.RootKey, cfg.RootKeyFile)
	if err != nil {
		log.Fatalf("Failed to load root key source: %v", err)
	}
	if err := rootKeyHolder.Load(rootKeyHex); err != nil {
		log.Fatalf("Failed to load root key: %v", err)
	}
	log.Println("Root key loaded successfully")

	// Initialize stores. Each dependency gets its own BootRetryTimeout. A slow
	// Postgres does not consume the Redis budget, and the first failed ping
	// does not exit.
	pgStore, err := store.OpenPostgresWithSettings(ctx, cfg.DBUrl, store.PoolSettings{
		MaxConns:         int32(cfg.DBPoolMax),
		MinConns:         int32(cfg.DBPoolMin),
		StatementTimeout: time.Duration(cfg.DBStatementTimeoutMS) * time.Millisecond,
		IdleInTxTimeout:  time.Duration(cfg.DBIdleInTxTimeoutMS) * time.Millisecond,
		ApplicationName:  "minikms",
	})
	if err != nil {
		log.Fatalf("Failed to connect to PostgreSQL: %v", err)
	}
	defer pgStore.Close()
	log.Println("PostgreSQL connected")

	redisStore, err := store.OpenRedis(ctx, cfg.RedisURL)
	if err != nil {
		log.Fatalf("Failed to connect to Redis: %v", err)
	}
	defer redisStore.Close()
	log.Println("Redis connected")

	// Initialize key management
	orgKeyMgr := keys.NewOrgKeyManager(rootKeyHolder)
	dekManager := keys.NewAppDEKManager(orgKeyMgr, pgStore, cfg.MaxEncryptionsPerKey)
	versionManager := keys.NewKeyVersionManager(pgStore, cfg.MaxEncryptionsPerKey)

	// Initialize audit logger
	auditLogger := audit.NewAuditLogger(pgStore)

	// Split the root key immediately after unseal when escrow is enabled. The
	// independent seal key protects stored shares without creating a dependency
	// on the root key that those shares are intended to recover.
	var escrowMgr *escrow.Manager
	var escrowCustodians []string
	if cfg.EscrowEnabled {
		sealKey, err := escrow.LoadSealKey(cfg.EscrowSealKey, cfg.EscrowSealKeyFile)
		if err != nil {
			log.Fatalf("Failed to load escrow seal key: %v", err)
		}
		escrowMgr, err = escrow.NewManager(pgStore, auditLogger, sealKey)
		crypto.ZeroizeBytes(sealKey)
		if err != nil {
			log.Fatalf("Failed to initialize escrow manager: %v", err)
		}
		escrowCustodians, err = escrow.ParseCustodians(cfg.EscrowCustodians, cfg.ShamirTotalShares)
		if err != nil {
			log.Fatalf("Invalid escrow custodian configuration: %v", err)
		}

		rootKey, err := rootKeyHolder.GetKey()
		if err != nil {
			log.Fatalf("Failed to access root key for escrow: %v", err)
		}
		rootSet, created, err := escrowMgr.EnsureSplit(ctx, escrow.RootScope, escrow.KeyTypeRoot,
			rootKey, escrowCustodians, cfg.ShamirThreshold, "system")
		crypto.ZeroizeBytes(rootKey)
		if err != nil {
			log.Fatalf("Failed to escrow root key: %v", err)
		}
		log.Printf("Root escrow ready (set: %s, newly created: %t)", rootSet.ID, created)
	}

	// Initialize rate limiter. The gRPC interceptor chain calls Allow.
	limiter := ratelimit.NewRateLimiter(redisStore.Client(), cfg.RateLimitPerSecond, cfg.RateLimitBurst)

	// Load the shared PKI root CA. Generating it in-process would give every
	// replica a different trust root and invalidate rolling deployments.
	rootCert, rootKey, err := pki.LoadRootCAFromSources(
		cfg.RootCACert, cfg.RootCACertFile, cfg.RootCAKey, cfg.RootCAKeyFile,
	)
	if err != nil {
		log.Fatalf("Failed to load PKI root CA: %v", err)
	}
	log.Println("Shared PKI root CA loaded successfully")

	// Initialize Org CA wrap manager
	orgCAWrapMgr := keys.NewOrgCAWrapManager(pgStore)
	orgCAWrapMgr.SetHybridKEM(cfg.HybridWritesEnabled())
	wrapKeyMgr := keys.NewOrgWrapKeyManager(pgStore, orgKeyMgr)

	// Load a stable shared session signing key so JWTs survive restarts and can
	// be verified by every miniKMS replica.
	sessionSigningKey, err := auth.LoadSessionSigningKey(cfg.SessionSigningKey, cfg.SessionSigningKeyFile)
	if err != nil {
		log.Fatalf("Failed to load session signing key: %v", err)
	}
	log.Println("Session signing key loaded successfully")

	// Initialize services
	kmsSvc := service.NewKMSService(dekManager, auditLogger)
	keySvc := service.NewKeyService(dekManager, versionManager, auditLogger)
	auditSvc := service.NewAuditService(auditLogger, pgStore)
	pkiSvc := service.NewPKIService(rootCert, rootKey, auditLogger, pgStore)
	pkiSvc.SetOrgKeyManager(orgKeyMgr)
	pkiSvc.SetOrgCAWrapManager(orgCAWrapMgr)
	pkiSvc.SetShamirConfig(cfg.ShamirTotalShares, cfg.ShamirThreshold)
	if escrowMgr != nil {
		pkiSvc.SetEscrowManager(escrowMgr, escrowCustodians)
	}

	sessionSvc := service.NewSessionService(
		sessionSigningKey,
		"minikms",
		8*time.Hour,
		pgStore,
		pgStore,
		pgStore,
		auditLogger,
		redisStore,
	)
	sessionSvc.SetOrgKeyManager(orgKeyMgr)

	vaultSvc := service.NewVaultService(
		dekManager,
		orgCAWrapMgr,
		pgStore,
		auditLogger,
		sessionSvc,
	)
	vaultSvc.SetOrgKeyManager(orgKeyMgr)
	vaultSvc.SetWrapKeyManager(wrapKeyMgr)
	vaultSvc.SetHybridWrites(cfg.HybridWritesEnabled())

	// Create gRPC adapters
	kmsAdapter := grpcadapter.NewKMSAdapter(kmsSvc, keySvc)
	pkiAdapter := grpcadapter.NewPKIAdapter(pkiSvc)
	// Managed member keys stay in the certificate store on every listener.
	// CreateOrgCA returns one admin session so later PKI and KMS calls can authenticate.
	pkiAdapter.SetBootstrapSessionIssuer(sessionSvc)
	auditAdapter := grpcadapter.NewAuditAdapter(auditSvc)
	vaultAdapter := grpcadapter.NewVaultAdapter(vaultSvc)
	sessionAdapter := grpcadapter.NewSessionAdapter(sessionSvc)

	// Create gRPC server. Plaintext listens only with an explicit opt-in.
	var opts []grpc.ServerOption
	if cfg.TLSEnabled {
		creds, err := loadMTLSServerCreds(cfg)
		if err != nil {
			log.Fatalf("Failed to load TLS credentials: %v", err)
		}
		opts = append(opts, grpc.Creds(creds))
	} else if !cfg.MayServePlaintext() {
		log.Fatalf("Refusing to start without TLS: set MINIKMS_TLS_ENABLED=true or MINIKMS_ALLOW_INSECURE=true for local development only")
	} else {
		log.Printf("WARNING: serving without TLS because MINIKMS_ALLOW_INSECURE=true (local development only)")
	}
	mode, err := dpop.ParseMode(cfg.DPoPMode)
	if err != nil {
		log.Fatalf("Failed to load config: %v", err)
	}
	proofs := &dpop.Checker{
		Mode:           mode,
		Issuer:         cfg.DPoPIssuer,
		Audience:       cfg.DPoPAudience,
		AllowedOrigins: dpop.SplitOrigins(cfg.DPoPAllowedHTUOrigins),
		MaxAge:         time.Duration(cfg.DPoPMaxProofAgeSec) * time.Second,
		MaxCalls:       cfg.DPoPMaxCallsPerProof,
		Replay:         dpop.NewRedisReplay(redisStore.Client()),
	}
	if mode != dpop.ModeOff {
		proofs.Keyfunc = dpop.NewJWKS(cfg.DPoPJWKSURL).Keyfunc
	}
	opts = append(opts, intercept.ServerOptionsWithDPoP(auth.NewJWTValidator(pgStore), limiter, proofs, cfg.MayServePlaintext(), cfg.RateLimitBatchAccounting)...)
	opts = append(opts, grpcadapter.LocalTransportOptions()...)

	grpcServer := grpc.NewServer(opts...)

	// Register gRPC services
	pb.RegisterKMSServiceServer(grpcServer, kmsAdapter)
	pb.RegisterPKIServiceServer(grpcServer, pkiAdapter)
	pb.RegisterAuditServiceServer(grpcServer, auditAdapter)
	pb.RegisterVaultServiceServer(grpcServer, vaultAdapter)
	pb.RegisterSessionServiceServer(grpcServer, sessionAdapter)

	// Register health check
	healthServer := health.NewServer()
	healthpb.RegisterHealthServer(grpcServer, healthServer)
	healthServer.SetServingStatus("minikms", healthpb.HealthCheckResponse_SERVING)

	if cfg.ReflectionEnabled {
		reflection.Register(grpcServer)
	}

	// TCP stays the default listener. MINIKMS_UNIX_SOCKET adds a second listener
	// on the same server. An empty path does not open a socket.
	tcpLn, extra, err := listen(cfg)
	if err != nil {
		log.Fatalf("Failed to listen: %v", err)
	}
	for _, ln := range extra {
		go func(ln net.Listener) {
			if err := grpcServer.Serve(ln); err != nil {
				log.Fatalf("gRPC unix socket server failed: %v", err)
			}
		}(ln)
	}

	// Graceful shutdown
	go func() {
		sigCh := make(chan os.Signal, 1)
		signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
		sig := <-sigCh
		fmt.Printf("\nReceived signal %v, shutting down...\n", sig)
		healthServer.SetServingStatus("minikms", healthpb.HealthCheckResponse_NOT_SERVING)
		grpcServer.GracefulStop()
		cancel()
	}()

	if cfg.UnixSocket != "" {
		log.Printf("miniKMS gRPC server starting on %s and unix://%s (TLS: %v)", cfg.GRPCAddr, cfg.UnixSocket, cfg.TLSEnabled)
	} else {
		log.Printf("miniKMS gRPC server starting on %s (TLS: %v)", cfg.GRPCAddr, cfg.TLSEnabled)
	}
	if err := grpcServer.Serve(tcpLn); err != nil {
		log.Fatalf("gRPC server failed: %v", err)
	}
}
