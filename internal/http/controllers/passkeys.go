package controllers

import (
	"context"
	"net/http"

	"github.com/ahmedbaig/dashboard-auth/api"
	"github.com/ahmedbaig/dashboard-auth/internal/http/services"
	"github.com/ahmedbaig/dashboard-auth/internal/session"
	"github.com/ahmedbaig/go-backend-http"
)

func NewPasskeys(svc *services.PasskeysService) *Passkeys { return &Passkeys{svc: svc} }

func (c *Passkeys) BeginRegistration(ctx context.Context, _ none) (api.PasskeyOptions, error) {
	caller, err := session.RequireCaller(ctx)
	if err != nil {
		return api.PasskeyOptions{}, err
	}
	return c.svc.BeginRegistration(ctx, caller)
}

func (c *Passkeys) FinishRegistration(ctx context.Context, in api.FinishPasskeyRegistrationRequest) (api.PasskeyResponse, error) {
	caller, err := session.RequireCaller(ctx)
	if err != nil {
		return api.PasskeyResponse{}, err
	}
	return c.svc.FinishRegistration(ctx, caller, in)
}

func (c *Passkeys) BeginLogin(ctx context.Context, _ none) (api.BeginPasskeyLoginResponse, error) {
	return c.svc.BeginLogin(ctx)
}

func (c *Passkeys) FinishLogin(w http.ResponseWriter, r *http.Request) error {
	in, err := httpx.Bind[api.FinishPasskeyLoginRequest](r)
	if err != nil {
		return err
	}
	out, err := c.svc.FinishLogin(r.Context(), in, session.ClientFrom(r))
	if err != nil {
		return err
	}
	httpx.OK(w, out)
	return nil
}

func (c *Passkeys) List(ctx context.Context, _ none) (api.ListPasskeysResponse, error) {
	caller, err := session.RequireCaller(ctx)
	if err != nil {
		return api.ListPasskeysResponse{}, err
	}
	return c.svc.List(ctx, caller)
}

func (c *Passkeys) Rename(ctx context.Context, in api.RenamePasskeyRequest) (api.PasskeyResponse, error) {
	caller, err := session.RequireCaller(ctx)
	if err != nil {
		return api.PasskeyResponse{}, err
	}
	return c.svc.Rename(ctx, caller, in)
}

func (c *Passkeys) Delete(w http.ResponseWriter, r *http.Request) error {
	in, err := httpx.Bind[api.IDRequest](r, httpx.NoBody())
	if err != nil {
		return err
	}
	caller, err := session.RequireCaller(r.Context())
	if err != nil {
		return err
	}
	if err := c.svc.Delete(r.Context(), caller, in.ID); err != nil {
		return err
	}
	httpx.NoContent(w)
	return nil
}
