package controllers

import (
	"context"
	"net/http"

	"github.com/ahmedbaig/dashboard-auth/api"
	"github.com/ahmedbaig/dashboard-auth/internal/http/services"
	"github.com/ahmedbaig/dashboard-auth/internal/session"
)

func NewUsers(svc *services.UsersService) *Users { return &Users{svc: svc} }

func (createdUser) StatusCode() int { return http.StatusCreated }

func (c *Users) Create(ctx context.Context, in api.CreateUserRequest) (createdUser, error) {
	out, err := c.svc.Create(ctx, in)
	return createdUser{out}, err
}

func (c *Users) SetAccess(ctx context.Context, in api.SetUserAccessRequest) (api.SetUserAccessResponse, error) {
	return c.svc.SetAccess(ctx, in)
}

func (c *Users) List(ctx context.Context, in api.ListUsersRequest) (api.ListUsersResponse, error) {
	return c.svc.List(ctx, in)
}

func (c *Users) Get(ctx context.Context, in api.UserIDRequest) (api.GetUserResponse, error) {
	return c.svc.Get(ctx, in.UserID)
}

func (c *Users) SetDisabled(ctx context.Context, in api.SetUserDisabledRequest) (api.SetUserDisabledResponse, error) {
	caller, err := session.RequireCaller(ctx)
	if err != nil {
		return api.SetUserDisabledResponse{}, err
	}
	return c.svc.SetDisabled(ctx, caller, in)
}

func (c *Users) Sessions(ctx context.Context, in api.UserIDRequest) (api.ListUserSessionsResponse, error) {
	return c.svc.Sessions(ctx, in.UserID)
}

func (c *Users) RevokeSessions(ctx context.Context, in api.UserIDRequest) (api.RevokeOthersResponse, error) {
	return c.svc.RevokeSessions(ctx, in.UserID)
}
