package controllers

import (
	"context"
	"net/http"

	"github.com/ahmedbaig/dashboard-auth/api"
	"github.com/ahmedbaig/dashboard-auth/internal/http/services"
	"github.com/ahmedbaig/dashboard-auth/internal/session"
	"github.com/ahmedbaig/go-backend-http"
)

func NewIdentities(svc *services.MicrosoftService) *Identities { return &Identities{svc: svc} }

func (c *Identities) List(ctx context.Context, _ none) (api.ListIdentitiesResponse, error) {
	caller, err := session.RequireCaller(ctx)
	if err != nil {
		return api.ListIdentitiesResponse{}, err
	}
	return c.svc.Identities(ctx, caller)
}

func (c *Identities) Delete(w http.ResponseWriter, r *http.Request) error {
	in, err := httpx.Bind[api.IDRequest](r, httpx.NoBody())
	if err != nil {
		return err
	}
	caller, err := session.RequireCaller(r.Context())
	if err != nil {
		return err
	}
	if err := c.svc.Unlink(r.Context(), caller, in.ID); err != nil {
		return err
	}
	httpx.NoContent(w)
	return nil
}
