// Drill for the forwarded-proof modes on a disposable two-replica stack.
// It does not target production. Latency figures printed here are measured.
package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"runtime"
	"sort"
	"time"

	pb "github.com/envsync-cloud/minikms/api/proto/minikms/v1"
	"github.com/envsync-cloud/minikms/examples/internal/sessionproof"
	"github.com/envsync-cloud/minikms/internal/authn"
	"github.com/envsync-cloud/minikms/internal/dpop"
	"github.com/golang-jwt/jwt/v5"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

const (
	issuer   = "https://issuer.drill.local"
	audience = "https://issuer.drill.local"
	htu      = "https://api.drill.local/decrypt"
	origin   = "https://api.drill.local"
)

func main() {
	mode := envOr("DRILL_MODE", "off")
	addr1 := envOr("MINIKMS_ADDR_1", "localhost:50051")
	addr2 := envOr("MINIKMS_ADDR_2", "localhost:50052")
	accessKey := mustRSA()
	proofKey := mustP256()
	serveJWKS(accessKey)

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	first := dial(addr1)
	second := dial(addr2)
	defer func() { _ = first.Close() }()
	defer func() { _ = second.Close() }()

	orgID := "org-drill-" + mode
	admin := adminContext(ctx, first, orgID)
	member := memberContext(ctx, admin, first, orgID)
	writer := pb.NewKMSServiceClient(first)
	reader := pb.NewKMSServiceClient(second)

	switch mode {
	case "off":
		mustEncryptDecrypt(member, writer, reader, orgID, nil)
		printDecryptLatency(mode, timedDecrypts(member, writer, reader, orgID, nil, nil, false))
		fmt.Println("result=pass mode=off behavior=user-data-without-proof-accepted label=measured")
	case "monitor":
		mustEncryptDecrypt(member, writer, reader, orgID, map[string]string{
			"x-envsync-dpop":         "not-a-proof",
			"x-envsync-access-token": "not-a-token",
			"x-envsync-request-id":   "req-monitor",
			"x-envsync-org":          orgID,
		})
		fmt.Println("result=pass mode=monitor behavior=invalid-proof-did-not-block label=measured")
	case "enforce":
		measureCheckerCPU(accessKey, proofKey)
		_, err := decrypt(member, reader, orgID, "ciphertext", "ver", nil)
		if status.Code(err) != codes.Unauthenticated {
			log.Fatalf("missing proof code=%s err=%v", status.Code(err), err)
		}
		bad := map[string]string{
			"x-envsync-dpop":         "not-a-proof",
			"x-envsync-access-token": "not-a-token",
			"x-envsync-request-id":   "req-bad",
			"x-envsync-org":          orgID,
		}
		_, err = decrypt(member, reader, orgID, "ciphertext", "ver", bad)
		if status.Code(err) != codes.Unauthenticated {
			log.Fatalf("invalid proof code=%s err=%v", status.Code(err), err)
		}
		mustEncryptDecrypt(member, writer, reader, orgID, proofHeaders(accessKey, proofKey, orgID, "POST"))
		printDecryptLatency(mode, timedDecrypts(member, writer, reader, orgID, accessKey, proofKey, true))
		fmt.Println("result=pass mode=enforce behavior=valid-proof-accepted-invalid-rejected label=measured")
	default:
		log.Fatalf("unknown DRILL_MODE %s", mode)
	}
}

func mustEncryptDecrypt(ctx context.Context, writer, reader pb.KMSServiceClient, orgID string, extra map[string]string) *pb.EncryptResponse {
	callCtx := ctx
	if extra != nil {
		callCtx = metadata.AppendToOutgoingContext(ctx, pairs(extra)...)
	}
	enc, err := writer.Encrypt(callCtx, &pb.EncryptRequest{
		TenantId: orgID, ScopeId: "app-drill", Plaintext: []byte("drill"), Aad: "drill",
	})
	if err != nil {
		log.Fatalf("encrypt: %v", err)
	}
	dec, err := reader.Decrypt(callCtx, &pb.DecryptRequest{
		TenantId: orgID, ScopeId: "app-drill", Ciphertext: enc.Ciphertext, Aad: "drill", KeyVersionId: enc.KeyVersionId,
	})
	if err != nil {
		log.Fatalf("decrypt: %v", err)
	}
	if string(dec.Plaintext) != "drill" {
		log.Fatalf("plaintext mismatch")
	}
	return enc
}

func decrypt(ctx context.Context, reader pb.KMSServiceClient, orgID, ciphertext, version string, extra map[string]string) (*pb.DecryptResponse, error) {
	if extra != nil {
		ctx = metadata.AppendToOutgoingContext(ctx, pairs(extra)...)
	}
	return reader.Decrypt(ctx, &pb.DecryptRequest{
		TenantId: orgID, ScopeId: "app-drill", Ciphertext: ciphertext, Aad: "drill", KeyVersionId: version,
	})
}

func timedDecrypts(ctx context.Context, writer, reader pb.KMSServiceClient, orgID string, access *rsa.PrivateKey, proof *ecdsa.PrivateKey, withProof bool) []time.Duration {
	const warmup = 100
	const n = 500
	encCtx := ctx
	if withProof {
		encCtx = metadata.AppendToOutgoingContext(ctx, pairs(proofHeaders(access, proof, orgID, "POST"))...)
	}
	enc, err := writer.Encrypt(encCtx, &pb.EncryptRequest{
		TenantId: orgID, ScopeId: "app-drill", Plaintext: []byte("drill"), Aad: "drill",
	})
	if err != nil {
		log.Fatalf("latency encrypt: %v", err)
	}
	runtime.GC()
	samples := make([]time.Duration, 0, n)
	for i := 0; i < warmup+n; i++ {
		var headers map[string]string
		if withProof {
			headers = proofHeaders(access, proof, orgID, "GET")
		}
		start := time.Now()
		_, err := decrypt(ctx, reader, orgID, enc.Ciphertext, enc.KeyVersionId, headers)
		elapsed := time.Since(start)
		if err != nil {
			log.Fatalf("latency decrypt %d: %v", i, err)
		}
		if i >= warmup {
			samples = append(samples, elapsed)
		}
	}
	return samples
}

func printDecryptLatency(mode string, samples []time.Duration) {
	p50 := percentile(samples, 0.50)
	p95 := percentile(samples, 0.95)
	p99 := percentile(samples, 0.99)
	max := percentile(samples, 1)
	fmt.Printf("decrypt_p50_ms=%.3f decrypt_p95_ms=%.3f decrypt_p99_ms=%.3f decrypt_max_ms=%.3f samples=%d mode=%s label=measured host=local-disposable-compose\n",
		float64(p50.Microseconds())/1000, float64(p95.Microseconds())/1000, float64(p99.Microseconds())/1000, float64(max.Microseconds())/1000, len(samples), mode)
}

func measureCheckerCPU(access *rsa.PrivateKey, proof *ecdsa.PrivateKey) {
	checker := &dpop.Checker{
		Mode:           dpop.ModeEnforce,
		Issuer:         issuer,
		Audience:       audience,
		AllowedOrigins: []string{origin},
		MaxAge:         60 * time.Second,
		MaxCalls:       16,
		Keyfunc: func(token *jwt.Token) (any, error) {
			if token.Method == nil || token.Method.Alg() != jwt.SigningMethodRS256.Alg() {
				return nil, fmt.Errorf("unexpected access token alg")
			}
			return &access.PublicKey, nil
		},
		Replay: dpop.NewMemoryReplay(),
	}
	const warmup = 50
	const n = 1000
	samples := make([]time.Duration, 0, n)
	for i := 0; i < warmup+n; i++ {
		headers := proofHeaders(access, proof, "org-cpu", "GET")
		ctx := authn.WithPrincipal(context.Background(), authn.Principal{
			TenantID: "org-cpu",
			ActorID:  "drill-user",
			Scopes:   []string{"vault:read", "vault:write"},
		})
		ctx = metadata.NewIncomingContext(ctx, metadata.Pairs(pairs(headers)...))
		start := time.Now()
		if _, err := checker.Apply(ctx, pb.KMSService_Decrypt_FullMethodName); err != nil {
			log.Fatalf("checker: %v", err)
		}
		if i >= warmup {
			samples = append(samples, time.Since(start))
		}
	}
	p99 := percentile(samples, 0.99)
	fmt.Printf("interceptor_cpu_p99_us=%d samples=%d label=measured scope=in-process-checker-excludes-redis\n", p99.Microseconds(), len(samples))
}

func percentile(samples []time.Duration, p float64) time.Duration {
	sorted := append([]time.Duration(nil), samples...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i] < sorted[j] })
	idx := int(p * float64(len(sorted)-1))
	return sorted[idx]
}

func adminContext(ctx context.Context, conn *grpc.ClientConn, orgID string) context.Context {
	token, _, err := sessionproof.OpenOrgSession(ctx, pb.NewPKIServiceClient(conn), orgID, orgID)
	if err != nil {
		log.Fatalf("bootstrap: %v", err)
	}
	return metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+token)
}

func memberContext(ctx, admin context.Context, conn *grpc.ClientConn, orgID string) context.Context {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		log.Fatal(err)
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "drill@example.com"},
	}, key)
	if err != nil {
		log.Fatal(err)
	}
	csrPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER})
	member, err := pb.NewPKIServiceClient(conn).IssueMemberCert(admin, &pb.IssueMemberCertRequest{
		MemberId: "drill-user", MemberEmail: "drill@example.com", OrgId: orgID, Role: "admin",
		CsrPem: string(csrPEM),
	})
	if err != nil {
		log.Fatalf("member cert: %v", err)
	}
	if member.KeyPem != "" || member.CertPem == "" || member.SerialHex == "" {
		log.Fatal("member cert did not keep the private key with the caller")
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		log.Fatal(err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	token, err := sessionproof.Mint(ctx, pb.NewSessionServiceClient(conn), member.CertPem, string(keyPEM), member.SerialHex, []string{"vault:read", "vault:write"})
	if err != nil {
		log.Fatalf("member session: %v", err)
	}
	return metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+token)
}

func pairs(values map[string]string) []string {
	out := make([]string, 0, len(values)*2)
	for key, value := range values {
		out = append(out, key, value)
	}
	return out
}

func proofHeaders(access *rsa.PrivateKey, proof *ecdsa.PrivateKey, orgID, htm string) map[string]string {
	token := signAccess(access, thumbprint(proof))
	return map[string]string{
		"x-envsync-dpop":         signProof(proof, token, htm),
		"x-envsync-access-token": token,
		"x-envsync-request-id":   fmt.Sprintf("req-%d", time.Now().UnixNano()),
		"x-envsync-org":          orgID,
	}
}

func signAccess(key *rsa.PrivateKey, jkt string) string {
	claims := jwt.MapClaims{
		"sub": "drill-user", "iss": issuer, "aud": []string{audience},
		"exp": time.Now().Add(time.Hour).Unix(), "iat": time.Now().Unix(),
		"cnf": map[string]string{"jkt": jkt},
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	tok.Header["kid"] = "drill"
	raw, err := tok.SignedString(key)
	if err != nil {
		log.Fatal(err)
	}
	return raw
}

func signProof(key *ecdsa.PrivateKey, accessToken, htm string) string {
	sum := sha256.Sum256([]byte(accessToken))
	x, y := coordinates(key)
	tok := jwt.NewWithClaims(jwt.SigningMethodES256, jwt.MapClaims{
		"jti": fmt.Sprintf("jti-%d", time.Now().UnixNano()),
		"htm": htm, "htu": htu, "iat": time.Now().Unix(),
		"ath": base64.RawURLEncoding.EncodeToString(sum[:]),
	})
	tok.Header["typ"] = "dpop+jwt"
	tok.Header["jwk"] = map[string]string{"kty": "EC", "crv": "P-256", "x": x, "y": y}
	raw, err := tok.SignedString(key)
	if err != nil {
		log.Fatal(err)
	}
	return raw
}

func thumbprint(key *ecdsa.PrivateKey) string {
	x, y := coordinates(key)
	sum := sha256.Sum256([]byte(`{"crv":"P-256","kty":"EC","x":"` + x + `","y":"` + y + `"}`))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func coordinates(key *ecdsa.PrivateKey) (string, string) {
	x := make([]byte, 32)
	y := make([]byte, 32)
	key.X.FillBytes(x)
	key.Y.FillBytes(y)
	return base64.RawURLEncoding.EncodeToString(x), base64.RawURLEncoding.EncodeToString(y)
}

func serveJWKS(key *rsa.PrivateKey) {
	pub := key.PublicKey
	payload, _ := json.Marshal(map[string]any{"keys": []map[string]string{{
		"kty": "RSA", "kid": "drill", "alg": "RS256", "use": "sig",
		"n": base64.RawURLEncoding.EncodeToString(pub.N.Bytes()),
		"e": base64.RawURLEncoding.EncodeToString(bigEndian(pub.E)),
	}}})
	mux := http.NewServeMux()
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("content-type", "application/json")
		_, _ = w.Write(payload)
	})
	ln, err := net.Listen("tcp", "0.0.0.0:18099")
	if err != nil {
		log.Fatalf("jwks listen: %v", err)
	}
	go func() { _ = (&http.Server{Handler: mux}).Serve(ln) }()
}

func bigEndian(value int) []byte {
	var buf [8]byte
	i := len(buf)
	for value > 0 {
		i--
		buf[i] = byte(value)
		value >>= 8
	}
	return buf[i:]
}

func mustRSA() *rsa.PrivateKey {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		log.Fatal(err)
	}
	return key
}

func mustP256() *ecdsa.PrivateKey {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		log.Fatal(err)
	}
	return key
}

func dial(address string) *grpc.ClientConn {
	conn, err := grpc.NewClient(address, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		log.Fatal(err)
	}
	return conn
}

func envOr(name, fallback string) string {
	if value := os.Getenv(name); value != "" {
		return value
	}
	return fallback
}
