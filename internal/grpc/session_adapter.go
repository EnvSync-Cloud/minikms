package grpc

import (
	"context"

	pb "github.com/envsync-cloud/minikms/api/proto/minikms/v1"
	"github.com/envsync-cloud/minikms/internal/service"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// SessionAdapter bridges the proto SessionServiceServer interface to the internal SessionService.
type SessionAdapter struct {
	pb.UnimplementedSessionServiceServer
	sessionSvc *service.SessionService
}

// NewSessionAdapter creates a new SessionAdapter.
func NewSessionAdapter(sessionSvc *service.SessionService) *SessionAdapter {
	return &SessionAdapter{sessionSvc: sessionSvc}
}

func (a *SessionAdapter) IssueSessionChallenge(ctx context.Context, req *pb.IssueSessionChallengeRequest) (*pb.IssueSessionChallengeResponse, error) {
	resp, err := a.sessionSvc.IssueSessionChallenge(ctx, req.GetCertSerial())
	if err != nil {
		return nil, toStatusError(err)
	}
	return &pb.IssueSessionChallengeResponse{
		Nonce:     resp.Nonce,
		ExpiresAt: timestamppb.New(resp.ExpiresAt),
	}, nil
}

func (a *SessionAdapter) CreateSession(ctx context.Context, req *pb.CreateSessionRequest) (*pb.CreateSessionResponse, error) {
	if req.GetCertAuth() == nil {
		return nil, status.Error(codes.InvalidArgument, "cert_auth is required")
	}
	auth := req.GetCertAuth()
	resp, err := a.sessionSvc.CreateSessionByCert(ctx, &service.CreateSessionByCertRequest{
		CertPEM:     auth.CertPem,
		SignedNonce: auth.SignedNonce,
		Nonce:       auth.Nonce,
		Scopes:      req.Scopes,
	})

	if err != nil {
		return nil, toStatusError(err)
	}

	return &pb.CreateSessionResponse{
		SessionToken: resp.SessionToken,
		ExpiresAt:    timestamppb.New(resp.ExpiresAt),
		Scopes:       resp.Scopes,
	}, nil
}

func (a *SessionAdapter) ValidateSession(ctx context.Context, req *pb.ValidateSessionRequest) (*pb.ValidateSessionResponse, error) {
	resp, err := a.sessionSvc.ValidateSession(ctx, &service.ValidateSessionRequest{
		SessionToken: req.SessionToken,
	})
	if err != nil {
		return nil, toStatusError(err)
	}

	pbResp := &pb.ValidateSessionResponse{
		Valid:      resp.Valid,
		MemberId:   resp.MemberID,
		OrgId:      resp.OrgID,
		Role:       resp.Role,
		CertSerial: resp.CertSerial,
		Scopes:     resp.Scopes,
	}
	if resp.Valid {
		pbResp.ExpiresAt = timestamppb.New(resp.ExpiresAt)
	}

	return pbResp, nil
}

func (a *SessionAdapter) RevokeSession(ctx context.Context, req *pb.RevokeSessionRequest) (*pb.RevokeSessionResponse, error) {
	err := a.sessionSvc.RevokeSession(ctx, req.SessionToken)
	if err != nil {
		return nil, toStatusError(err)
	}

	return &pb.RevokeSessionResponse{Success: true}, nil
}

func (a *SessionAdapter) RevokeMemberSessions(ctx context.Context, req *pb.RevokeMemberSessionsRequest) (*pb.RevokeMemberSessionsResponse, error) {
	count, err := a.sessionSvc.RevokeMemberSessions(ctx, req.MemberId, req.OrgId)
	if err != nil {
		return nil, toStatusError(err)
	}

	return &pb.RevokeMemberSessionsResponse{RevokedCount: int32(count)}, nil
}

func (a *SessionAdapter) ListSessions(ctx context.Context, req *pb.ListSessionsRequest) (*pb.ListSessionsResponse, error) {
	resp, err := a.sessionSvc.ListSessions(ctx, req.MemberId, req.OrgId)
	if err != nil {
		return nil, toStatusError(err)
	}

	sessions := make([]*pb.SessionInfo, len(resp.Sessions))
	for i, s := range resp.Sessions {
		sessions[i] = &pb.SessionInfo{
			Jti:        s.JTI,
			CertSerial: s.CertSerial,
			Scopes:     s.Scopes,
			IssuedAt:   timestamppb.New(s.IssuedAt),
			ExpiresAt:  timestamppb.New(s.ExpiresAt),
			Revoked:    s.Revoked,
		}
	}

	return &pb.ListSessionsResponse{Sessions: sessions}, nil
}

func (a *SessionAdapter) IssueMachineSession(ctx context.Context, req *pb.IssueMachineSessionRequest) (*pb.CreateSessionResponse, error) {
	resp, err := a.sessionSvc.IssueMachineSessionForCaller(ctx, req.GetAppId(), req.GetEnvId(), req.GetScopes())
	if err != nil {
		return nil, toStatusError(err)
	}
	return &pb.CreateSessionResponse{
		SessionToken: resp.SessionToken,
		ExpiresAt:    timestamppb.New(resp.ExpiresAt),
		Scopes:       resp.Scopes,
	}, nil
}
