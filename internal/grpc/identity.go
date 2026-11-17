package grpc

import (
	"context"
	"time"

	"github.com/ahmedbaig/dashboard-auth/api"
	authv1 "github.com/ahmedbaig/dashboard-auth/proto/gen/go/dashboard/auth/v1"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func optStamp(t *time.Time) *timestamppb.Timestamp {
	if t == nil {
		return nil
	}
	return timestamppb.New(*t)
}

func toIdentity(i api.Identity) *authv1.Identity {
	return &authv1.Identity{Id: i.ID, Provider: i.Provider, Email: i.Email, CreatedAt: timestamppb.New(i.CreatedAt), LastUsedAt: optStamp(i.LastUsedAt)}
}

func toIdentities(in []api.Identity) []*authv1.Identity {
	out := make([]*authv1.Identity, 0, len(in))
	for _, i := range in {
		out = append(out, toIdentity(i))
	}
	return out
}

func (h *Auth) StartMicrosoftLogin(ctx context.Context, req *authv1.StartMicrosoftLoginRequest) (*authv1.StartMicrosoftLoginResponse, error) {
	out, err := h.microsoft.Start(ctx, req.GetReturnTo())
	if err != nil {
		return nil, err
	}
	return &authv1.StartMicrosoftLoginResponse{AuthorizeUrl: out.AuthorizeURL}, nil
}

func (h *Auth) CompleteMicrosoftLogin(ctx context.Context, req *authv1.CompleteMicrosoftLoginRequest) (*authv1.CompleteMicrosoftLoginResponse, error) {
	out, err := h.microsoft.Complete(ctx, req.GetCode(), req.GetState(), client(ctx))
	if err != nil {
		return nil, err
	}
	return &authv1.CompleteMicrosoftLoginResponse{User: toUser(out.User), Session: toSession(out.Session), Tokens: toTokens(out.Tokens), ReturnTo: out.ReturnTo}, nil
}

func (h *Auth) ListIdentities(ctx context.Context, _ *authv1.ListIdentitiesRequest) (*authv1.ListIdentitiesResponse, error) {
	c, err := caller(ctx)
	if err != nil {
		return nil, err
	}
	out, err := h.microsoft.Identities(ctx, c)
	if err != nil {
		return nil, err
	}
	return &authv1.ListIdentitiesResponse{Identities: toIdentities(out.Identities)}, nil
}

func (h *Auth) DeleteIdentity(ctx context.Context, req *authv1.DeleteIdentityRequest) (*authv1.DeleteIdentityResponse, error) {
	c, err := caller(ctx)
	if err != nil {
		return nil, err
	}
	in, err := valid(api.IDRequest{ID: req.GetId()})
	if err != nil {
		return nil, err
	}
	return &authv1.DeleteIdentityResponse{}, h.microsoft.Unlink(ctx, c, in.ID)
}
