// Package intercept installs the miniKMS gRPC server interceptor chain.
package intercept

import (
	"context"
	"errors"
	"log"
	"net"
	"runtime/debug"
	"strings"

	"github.com/golang-jwt/jwt/v5"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"

	pb "github.com/envsync-cloud/minikms/api/proto/minikms/v1"
	"github.com/envsync-cloud/minikms/internal/auth"
	"github.com/envsync-cloud/minikms/internal/authn"
	"github.com/envsync-cloud/minikms/internal/dpop"
	"github.com/envsync-cloud/minikms/internal/service"
)

// BatchAccountingRPC charges one token per RPC, including Vault.BatchRead.
// BatchAccountingKeys charges one token per key in Vault.BatchRead, capped at
// service.MaxVaultBatchReadKeys. Other methods still cost one token.
const (
	BatchAccountingRPC  = "rpc"
	BatchAccountingKeys = "keys"
)

// TokenValidator is the session check performed for protected RPCs.
// *auth.JWTValidator implements it.
type TokenValidator interface {
	ValidateByJTI(ctx context.Context, jti, rawJWT string) (*auth.TokenEntry, error)
}

// Limiter is the shared Redis rate limiter.
// *ratelimit.RateLimiter implements it.
type Limiter interface {
	Allow(ctx context.Context, key string) (bool, error)
}

// ServerOptions returns server options for the interceptor chain.
// Unary and stream order is recovery (outer), then auth, then rate limit.
func ServerOptions(validator TokenValidator, limiter Limiter) []grpc.ServerOption {
	return serverOptions(&chain{validator: validator, limiter: limiter})
}

// ServerOptionsWithDPoP installs the forwarded-proof check after session auth.
// A nil checker leaves session auth unchanged. batchAccounting is rpc or keys.
// An empty value charges one token per RPC.
func ServerOptionsWithDPoP(validator TokenValidator, limiter Limiter, proofs *dpop.Checker, allowPlaintextBootstrap bool, batchAccounting string) []grpc.ServerOption {
	if batchAccounting != BatchAccountingKeys {
		batchAccounting = BatchAccountingRPC
	}
	return serverOptions(&chain{
		validator:               validator,
		limiter:                 limiter,
		proofs:                  proofs,
		allowPlaintextBootstrap: allowPlaintextBootstrap,
		batchAccounting:         batchAccounting,
	})
}

const defaultServiceClientCN = "envsync-api"

func serverOptions(c *chain) []grpc.ServerOption {
	if c.serviceClientCN == "" {
		c.serviceClientCN = defaultServiceClientCN
	}
	return []grpc.ServerOption{
		grpc.ChainUnaryInterceptor(c.recoverUnary, c.authUnary, c.rateUnary),
		grpc.ChainStreamInterceptor(c.recoverStream, c.authStream, c.rateStream),
	}
}

type chain struct {
	validator               TokenValidator
	limiter                 Limiter
	proofs                  *dpop.Checker
	serviceClientCN         string
	allowPlaintextBootstrap bool
	batchAccounting         string
}

// batchLimiter spends more than one token in a single Redis update.
// *ratelimit.RateLimiter implements it. Limiters that only implement Allow
// cannot charge a multi-key batch; that call fails closed.
type batchLimiter interface {
	AllowN(ctx context.Context, key string, n int) (bool, error)
}

// bearerClaims accepts auth.Claims (org_id) and session tokens (org).
type bearerClaims struct {
	jwt.RegisteredClaims
	OrgID      string `json:"org_id,omitempty"`
	Org        string `json:"org,omitempty"`
	Role       string `json:"role,omitempty"`
	Kind       string `json:"kind,omitempty"`
	App        string `json:"app,omitempty"`
	Env        string `json:"env,omitempty"`
	CertSerial string `json:"cert_serial,omitempty"`
}

func (c bearerClaims) tenantID() string {
	if c.OrgID != "" {
		return c.OrgID
	}
	return c.Org
}

func isPreAuth(fullMethod string) bool {
	switch fullMethod {
	case healthpb.Health_Check_FullMethodName,
		pb.SessionService_IssueSessionChallenge_FullMethodName,
		// CreateSession is the proto RPC that performs CreateSessionByCert.
		pb.SessionService_CreateSession_FullMethodName:
		return true
	default:
		return false
	}
}

func (c *chain) recoverUnary(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (resp any, err error) {
	defer func() {
		if rec := recover(); rec != nil {
			log.Printf("grpc panic recovered method=%s\n%s", info.FullMethod, debug.Stack())
			resp = nil
			err = status.Error(codes.Internal, "internal server error")
		}
	}()
	return handler(ctx, req)
}

func (c *chain) recoverStream(srv any, ss grpc.ServerStream, info *grpc.StreamServerInfo, handler grpc.StreamHandler) (err error) {
	defer func() {
		if rec := recover(); rec != nil {
			log.Printf("grpc panic recovered method=%s\n%s", info.FullMethod, debug.Stack())
			err = status.Error(codes.Internal, "internal server error")
		}
	}()
	return handler(srv, ss)
}

func (c *chain) authUnary(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
	ctx, err := c.authorize(ctx, info.FullMethod)
	if err != nil {
		return nil, err
	}
	return handler(ctx, req)
}

func (c *chain) authStream(srv any, ss grpc.ServerStream, info *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
	ctx, err := c.authorize(ss.Context(), info.FullMethod)
	if err != nil {
		return err
	}
	return handler(srv, &contextStream{ServerStream: ss, ctx: ctx})
}

func (c *chain) authorize(ctx context.Context, fullMethod string) (context.Context, error) {
	ctx, err := c.authenticate(ctx, fullMethod)
	if err != nil {
		return nil, err
	}
	if c.proofs == nil {
		return ctx, nil
	}
	return c.proofs.Apply(ctx, fullMethod)
}

func (c *chain) rateUnary(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
	if err := c.allow(ctx, info.FullMethod, c.requestCost(info.FullMethod, req)); err != nil {
		return nil, err
	}
	return handler(ctx, req)
}

func (c *chain) rateStream(srv any, ss grpc.ServerStream, info *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
	if err := c.allow(ss.Context(), info.FullMethod, 1); err != nil {
		return err
	}
	return handler(srv, ss)
}

// requestCost is 1 for every RPC unless batch accounting is "keys" and the
// call is Vault.BatchRead. The charge is capped at MaxVaultBatchReadKeys so
// an oversized batch is rejected by the handler as InvalidArgument instead of
// being stuck behind a cost the bucket can never pay.
func (c *chain) requestCost(fullMethod string, req any) int {
	if c == nil || c.batchAccounting != BatchAccountingKeys {
		return 1
	}
	if fullMethod != pb.VaultService_BatchRead_FullMethodName {
		return 1
	}
	batch, ok := req.(*pb.VaultBatchReadRequest)
	if !ok {
		return 1
	}
	n := len(batch.GetKeys())
	if n < 1 {
		return 1
	}
	if n > service.MaxVaultBatchReadKeys {
		return service.MaxVaultBatchReadKeys
	}
	return n
}

func (c *chain) authenticate(ctx context.Context, fullMethod string) (context.Context, error) {
	if fullMethod == pb.PKIService_CreateOrgCA_FullMethodName {
		name := c.serviceClientCN
		if name == "" {
			name = defaultServiceClientCN
		}
		if verifiedServiceClient(ctx, name) || (c.allowPlaintextBootstrap && !peerHasTLS(ctx)) {
			return ctx, nil
		}
		return nil, status.Error(codes.Unauthenticated, "unauthenticated")
	}
	if isPreAuth(fullMethod) {
		return ctx, nil
	}
	raw, err := bearerToken(ctx)
	if err != nil {
		return nil, status.Error(codes.Unauthenticated, "unauthenticated")
	}
	claims, err := parseBearerClaims(raw)
	if err != nil {
		return nil, status.Error(codes.Unauthenticated, "unauthenticated")
	}
	jti := claims.ID
	tenantID := claims.tenantID()
	actorID := claims.Subject
	if jti == "" || tenantID == "" || actorID == "" {
		return nil, status.Error(codes.Unauthenticated, "unauthenticated")
	}
	if c.validator == nil {
		return nil, status.Error(codes.Unauthenticated, "unauthenticated")
	}
	entry, err := c.validator.ValidateByJTI(ctx, jti, raw)
	if err != nil || entry == nil {
		return nil, status.Error(codes.Unauthenticated, "unauthenticated")
	}
	principal := authn.Principal{
		TenantID:   tenantID,
		ActorID:    actorID,
		Role:       claims.Role,
		Scopes:     entry.Scopes,
		Kind:       claims.Kind,
		AppID:      claims.App,
		EnvID:      claims.Env,
		CertSerial: claims.CertSerial,
	}
	if principal.Kind == authn.KindMachine && principal.EnvID != "" && rawKMSMethod(fullMethod) {
		return nil, status.Error(codes.PermissionDenied, "permission denied")
	}
	return authn.WithPrincipal(ctx, principal), nil
}

func rawKMSMethod(fullMethod string) bool {
	switch fullMethod {
	case pb.KMSService_Encrypt_FullMethodName,
		pb.KMSService_Decrypt_FullMethodName,
		pb.KMSService_BatchEncrypt_FullMethodName,
		pb.KMSService_BatchDecrypt_FullMethodName,
		pb.KMSService_ReEncrypt_FullMethodName:
		return true
	default:
		return false
	}
}

func bearerToken(ctx context.Context) (string, error) {
	md, ok := metadata.FromIncomingContext(ctx)
	if !ok {
		return "", errors.New("missing metadata")
	}
	vals := md.Get("authorization")
	if len(vals) == 0 {
		return "", errors.New("missing authorization")
	}
	token := strings.TrimSpace(vals[0])
	if len(token) >= 7 && strings.EqualFold(token[:7], "bearer ") {
		token = strings.TrimSpace(token[7:])
	}
	if token == "" {
		return "", errors.New("empty authorization")
	}
	return token, nil
}

func peerHasTLS(ctx context.Context) bool {
	caller, ok := peer.FromContext(ctx)
	if !ok {
		return false
	}
	_, ok = caller.AuthInfo.(credentials.TLSInfo)
	return ok
}

func verifiedServiceClient(ctx context.Context, name string) bool {
	if name == "" {
		return false
	}
	caller, ok := peer.FromContext(ctx)
	if !ok {
		return false
	}
	info, ok := caller.AuthInfo.(credentials.TLSInfo)
	if !ok || len(info.State.VerifiedChains) == 0 || len(info.State.VerifiedChains[0]) == 0 {
		return false
	}
	cert := info.State.VerifiedChains[0][0]
	if cert.Subject.CommonName == name {
		return true
	}
	for _, dns := range cert.DNSNames {
		if dns == name {
			return true
		}
	}
	return false
}

func parseBearerClaims(raw string) (*bearerClaims, error) {
	claims := &bearerClaims{}
	if _, _, err := jwt.NewParser().ParseUnverified(raw, claims); err != nil {
		return nil, err
	}
	return claims, nil
}

func (c *chain) allow(ctx context.Context, fullMethod string, cost int) error {
	if c.limiter == nil {
		return status.Error(codes.Unavailable, "rate limiter unavailable")
	}
	if cost < 1 {
		cost = 1
	}
	var (
		allowed bool
		err     error
	)
	if cost == 1 {
		allowed, err = c.limiter.Allow(ctx, rateKey(ctx))
	} else if limiter, ok := c.limiter.(batchLimiter); ok {
		allowed, err = limiter.AllowN(ctx, rateKey(ctx), cost)
	} else {
		return status.Error(codes.Unavailable, "rate limiter unavailable")
	}
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return status.FromContextError(err).Err()
		}
		log.Printf("grpc rate limit check failed method=%s", fullMethod)
		return status.Error(codes.Unavailable, "rate limiter unavailable")
	}
	if !allowed {
		return status.Error(codes.ResourceExhausted, "rate limit exceeded")
	}
	return nil
}

// rateKey is one bucket per authenticated principal, otherwise per client IP.
func rateKey(ctx context.Context) string {
	if p, ok := authn.FromContext(ctx); ok && p.TenantID != "" && p.ActorID != "" {
		return "p:" + p.TenantID + ":" + p.ActorID
	}
	pr, ok := peer.FromContext(ctx)
	if !ok || pr.Addr == nil {
		return "anonymous"
	}
	host, _, err := net.SplitHostPort(pr.Addr.String())
	if err != nil || host == "" {
		return "ip:" + pr.Addr.String()
	}
	return "ip:" + host
}

type contextStream struct {
	grpc.ServerStream
	ctx context.Context
}

func (s *contextStream) Context() context.Context { return s.ctx }
