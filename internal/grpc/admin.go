package grpc

import (
	"context"

	"github.com/ahmedbaig/dashboard-auth/api"
	authv1 "github.com/ahmedbaig/dashboard-auth/proto/gen/go/dashboard/auth/v1"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func toDetail(d api.UserDetail) *authv1.UserDetail {
	return &authv1.UserDetail{User: toUser(d.User), Disabled: d.Disabled, CreatedAt: timestamppb.New(d.CreatedAt), LastLoginAt: optStamp(d.LastLoginAt)}
}

func (h *Auth) ListUsers(ctx context.Context, req *authv1.ListUsersRequest) (*authv1.ListUsersResponse, error) {
	if err := admin(ctx); err != nil {
		return nil, err
	}
	in, err := valid(api.ListUsersRequest{Query: req.GetQuery(), Page: int(req.GetPage()), PageSize: int(req.GetPageSize())})
	if err != nil {
		return nil, err
	}
	out, err := h.users.List(ctx, in)
	if err != nil {
		return nil, err
	}
	res := &authv1.ListUsersResponse{Total: out.Total, Page: int32(out.Page), PageSize: int32(out.PageSize)}
	for _, u := range out.Users {
		res.Users = append(res.Users, toDetail(u))
	}
	return res, nil
}

func (h *Auth) GetUser(ctx context.Context, req *authv1.GetUserRequest) (*authv1.GetUserResponse, error) {
	if err := admin(ctx); err != nil {
		return nil, err
	}
	in, err := valid(api.UserIDRequest{UserID: req.GetUserId()})
	if err != nil {
		return nil, err
	}
	out, err := h.users.Get(ctx, in.UserID)
	if err != nil {
		return nil, err
	}
	return &authv1.GetUserResponse{User: toDetail(out.User), LiveSessions: int32(out.LiveSessions), Passkeys: int32(out.Passkeys), Identities: toIdentities(out.Identities)}, nil
}

func (h *Auth) SetUserDisabled(ctx context.Context, req *authv1.SetUserDisabledRequest) (*authv1.SetUserDisabledResponse, error) {
	if err := admin(ctx); err != nil {
		return nil, err
	}
	c, err := caller(ctx)
	if err != nil {
		return nil, err
	}
	in, err := valid(api.SetUserDisabledRequest{UserID: req.GetUserId(), Disabled: req.GetDisabled()})
	if err != nil {
		return nil, err
	}
	out, err := h.users.SetDisabled(ctx, c, in)
	if err != nil {
		return nil, err
	}
	return &authv1.SetUserDisabledResponse{User: toDetail(out.User), SessionsRevoked: int32(out.SessionsRevoked)}, nil
}

func (h *Auth) ListUserSessions(ctx context.Context, req *authv1.ListUserSessionsRequest) (*authv1.ListUserSessionsResponse, error) {
	if err := admin(ctx); err != nil {
		return nil, err
	}
	in, err := valid(api.UserIDRequest{UserID: req.GetUserId()})
	if err != nil {
		return nil, err
	}
	out, err := h.users.Sessions(ctx, in.UserID)
	if err != nil {
		return nil, err
	}
	res := &authv1.ListUserSessionsResponse{}
	for _, s := range out.Sessions {
		res.Sessions = append(res.Sessions, toSession(s))
	}
	return res, nil
}

func (h *Auth) RevokeUserSessions(ctx context.Context, req *authv1.RevokeUserSessionsRequest) (*authv1.RevokeUserSessionsResponse, error) {
	if err := admin(ctx); err != nil {
		return nil, err
	}
	in, err := valid(api.UserIDRequest{UserID: req.GetUserId()})
	if err != nil {
		return nil, err
	}
	out, err := h.users.RevokeSessions(ctx, in.UserID)
	if err != nil {
		return nil, err
	}
	return &authv1.RevokeUserSessionsResponse{Revoked: int32(out.Revoked)}, nil
}
