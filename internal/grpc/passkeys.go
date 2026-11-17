package grpc

import (
	"context"

	"github.com/ahmedbaig/dashboard-auth/api"
	authv1 "github.com/ahmedbaig/dashboard-auth/proto/gen/go/dashboard/auth/v1"
	"google.golang.org/protobuf/types/known/structpb"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func toPasskey(p api.Passkey) *authv1.Passkey {
	return &authv1.Passkey{Id: p.ID, Name: p.Name, CreatedAt: timestamppb.New(p.CreatedAt), LastUsedAt: optStamp(p.LastUsedAt)}
}

func (h *Auth) BeginPasskeyRegistration(ctx context.Context, _ *authv1.BeginPasskeyRegistrationRequest) (*authv1.BeginPasskeyRegistrationResponse, error) {
	c, err := caller(ctx)
	if err != nil {
		return nil, err
	}
	out, err := h.passkeys.BeginRegistration(ctx, c)
	if err != nil {
		return nil, err
	}
	opts, err := structpb.NewStruct(out.Options)
	if err != nil {
		return nil, err
	}
	return &authv1.BeginPasskeyRegistrationResponse{Options: opts}, nil
}

func (h *Auth) FinishPasskeyRegistration(ctx context.Context, req *authv1.FinishPasskeyRegistrationRequest) (*authv1.FinishPasskeyRegistrationResponse, error) {
	c, err := caller(ctx)
	if err != nil {
		return nil, err
	}
	in, err := valid(api.FinishPasskeyRegistrationRequest{Name: req.GetName(), Credential: req.GetCredential().AsMap()})
	if err != nil {
		return nil, err
	}
	out, err := h.passkeys.FinishRegistration(ctx, c, in)
	if err != nil {
		return nil, err
	}
	return &authv1.FinishPasskeyRegistrationResponse{Passkey: toPasskey(out.Passkey)}, nil
}

func (h *Auth) BeginPasskeyLogin(ctx context.Context, _ *authv1.BeginPasskeyLoginRequest) (*authv1.BeginPasskeyLoginResponse, error) {
	out, err := h.passkeys.BeginLogin(ctx)
	if err != nil {
		return nil, err
	}
	opts, err := structpb.NewStruct(out.Options)
	if err != nil {
		return nil, err
	}
	return &authv1.BeginPasskeyLoginResponse{FlowId: out.FlowID, Options: opts}, nil
}

func (h *Auth) FinishPasskeyLogin(ctx context.Context, req *authv1.FinishPasskeyLoginRequest) (*authv1.FinishPasskeyLoginResponse, error) {
	in, err := valid(api.FinishPasskeyLoginRequest{FlowID: req.GetFlowId(), Credential: req.GetCredential().AsMap()})
	if err != nil {
		return nil, err
	}
	out, err := h.passkeys.FinishLogin(ctx, in, client(ctx))
	if err != nil {
		return nil, err
	}
	return &authv1.FinishPasskeyLoginResponse{User: toUser(out.User), Session: toSession(out.Session), Tokens: toTokens(out.Tokens)}, nil
}

func (h *Auth) ListPasskeys(ctx context.Context, _ *authv1.ListPasskeysRequest) (*authv1.ListPasskeysResponse, error) {
	c, err := caller(ctx)
	if err != nil {
		return nil, err
	}
	out, err := h.passkeys.List(ctx, c)
	if err != nil {
		return nil, err
	}
	res := &authv1.ListPasskeysResponse{}
	for _, p := range out.Passkeys {
		res.Passkeys = append(res.Passkeys, toPasskey(p))
	}
	return res, nil
}

func (h *Auth) RenamePasskey(ctx context.Context, req *authv1.RenamePasskeyRequest) (*authv1.RenamePasskeyResponse, error) {
	c, err := caller(ctx)
	if err != nil {
		return nil, err
	}
	in, err := valid(api.RenamePasskeyRequest{ID: req.GetId(), Name: req.GetName()})
	if err != nil {
		return nil, err
	}
	out, err := h.passkeys.Rename(ctx, c, in)
	if err != nil {
		return nil, err
	}
	return &authv1.RenamePasskeyResponse{Passkey: toPasskey(out.Passkey)}, nil
}

func (h *Auth) DeletePasskey(ctx context.Context, req *authv1.DeletePasskeyRequest) (*authv1.DeletePasskeyResponse, error) {
	c, err := caller(ctx)
	if err != nil {
		return nil, err
	}
	in, err := valid(api.IDRequest{ID: req.GetId()})
	if err != nil {
		return nil, err
	}
	return &authv1.DeletePasskeyResponse{}, h.passkeys.Delete(ctx, c, in.ID)
}
