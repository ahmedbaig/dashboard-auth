package services

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"time"

	"github.com/ahmedbaig/dashboard-auth/api"
	"github.com/ahmedbaig/dashboard-auth/internal/constants"
	"github.com/ahmedbaig/dashboard-auth/internal/session"
	dash "github.com/ahmedbaig/dashboard-db-handler/types/dashboard"
	"github.com/ahmedbaig/go-backend-db"
	"github.com/ahmedbaig/go-backend-http"
	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/redis/go-redis/v9"
	"golang.org/x/oauth2"
)

var (
	errMicrosoftOff     = httpx.E(httpx.CodeNotFound).WithMessage("Microsoft sign in is not set up")
	errMicrosoftExpired = httpx.E(httpx.CodeUnauthenticated).WithMessage("The Microsoft sign in expired. Try again")
	errMicrosoftFailed  = httpx.E(httpx.CodeUnauthenticated).WithMessage("Microsoft sign in failed")
	errNoLinkedAccount  = httpx.E(httpx.CodeForbidden).WithMessage("No dashboard account uses this Microsoft address")
)

func NewMicrosoftService(auth *AuthService, users *UsersService, rdb redis.UniversalClient, o MicrosoftOptions) *MicrosoftService {
	if o.Authority == "" {
		o.Authority = constants.MicrosoftAuthority
	}
	if o.Issuer == "" {
		o.Issuer = constants.MicrosoftIssuer
	}
	authority := strings.TrimRight(o.Authority, "/")
	ctx := context.Background()
	if o.HTTPClient != nil {
		ctx = oidc.ClientContext(ctx, o.HTTPClient)
	}
	keys := oidc.NewRemoteKeySet(ctx, authority+constants.MicrosoftKeysPath)
	return &MicrosoftService{
		auth: auth, users: users, rdb: rdb, o: o,
		oauth: &oauth2.Config{
			ClientID: o.ClientID, ClientSecret: o.ClientSecret, RedirectURL: o.RedirectURL,
			Scopes:   []string{oidc.ScopeOpenID, "email", "profile"},
			Endpoint: oauth2.Endpoint{AuthURL: authority + constants.MicrosoftAuthorizePath, TokenURL: authority + constants.MicrosoftTokenPath, AuthStyle: oauth2.AuthStyleInParams},
		},
		verifier: oidc.NewVerifier(o.Issuer, keys, &oidc.Config{ClientID: o.ClientID}),
	}
}

func (s *MicrosoftService) key(state string) string {
	return s.o.Prefix + constants.KeyOIDCState + state
}

func (s *MicrosoftService) Start(ctx context.Context, returnTo string) (api.MicrosoftStart, error) {
	if !s.o.Enabled {
		return api.MicrosoftStart{}, errMicrosoftOff
	}
	st := oidcState{Verifier: oauth2.GenerateVerifier(), Nonce: session.RandomToken(24), ReturnTo: returnTo}
	state := session.RandomToken(24)
	b, err := json.Marshal(st)
	if err != nil {
		return api.MicrosoftStart{}, err
	}
	if err := s.rdb.Set(ctx, s.key(state), b, constants.OIDCStateTTL).Err(); err != nil {
		return api.MicrosoftStart{}, unavailable(err)
	}
	url := s.oauth.AuthCodeURL(state, oauth2.S256ChallengeOption(st.Verifier), oidc.Nonce(st.Nonce),
		oauth2.SetAuthURLParam("response_mode", "query"), oauth2.SetAuthURLParam("prompt", "select_account"))
	httpx.LoggerFrom(ctx).InfoContext(ctx, "microsoft login started")
	return api.MicrosoftStart{AuthorizeURL: url}, nil
}

func (s *MicrosoftService) state(ctx context.Context, state string) (oidcState, error) {
	b, err := s.rdb.GetDel(ctx, s.key(state)).Bytes()
	if errors.Is(err, redis.Nil) {
		return oidcState{}, errMicrosoftExpired
	}
	if err != nil {
		return oidcState{}, unavailable(err)
	}
	var st oidcState
	if err := json.Unmarshal(b, &st); err != nil {
		return oidcState{}, errMicrosoftExpired
	}
	return st, nil
}

func (s *MicrosoftService) claims(ctx context.Context, code string, st oidcState) (microsoftClaims, error) {
	ctx, cancel := context.WithTimeout(ctx, constants.OIDCTimeout)
	defer cancel()
	if s.o.HTTPClient != nil {
		ctx = context.WithValue(ctx, oauth2.HTTPClient, s.o.HTTPClient)
	}
	tok, err := s.oauth.Exchange(ctx, code, oauth2.VerifierOption(st.Verifier))
	if err != nil {
		return microsoftClaims{}, errMicrosoftFailed.Wrap(err)
	}
	raw, _ := tok.Extra("id_token").(string)
	if raw == "" {
		return microsoftClaims{}, errMicrosoftFailed.Wrap(errors.New("no id_token"))
	}
	idt, err := s.verifier.Verify(ctx, raw)
	if err != nil {
		return microsoftClaims{}, errMicrosoftFailed.Wrap(err)
	}
	var c microsoftClaims
	if err := idt.Claims(&c); err != nil {
		return microsoftClaims{}, errMicrosoftFailed.Wrap(err)
	}
	if c.Nonce != st.Nonce || c.Subject == "" {
		return microsoftClaims{}, errMicrosoftFailed.Wrap(errors.New("nonce or subject mismatch"))
	}
	if c.Email == "" {
		c.Email = c.PreferredUsername
	}
	c.Email = NormalizeEmail(c.Email)
	return c, nil
}

func (s *MicrosoftService) link(ctx context.Context, c microsoftClaims) (Account, error) {
	now := time.Now()
	ident, err := s.users.idents.FindOne(ctx, db.W().Eq(af.Provider, constants.ProviderMicrosoft).Eq(af.Subject, c.Subject))
	if err == nil {
		if _, err := s.users.idents.Update(ctx, db.W().Eq(af.ID, ident.ID), map[string]any{af.LastUsedAt: now, af.Email: c.Email}); err != nil {
			return Account{}, upstream(err)
		}
		return s.users.ByID(ctx, ident.UserID)
	}
	if !isNotFound(err) {
		return Account{}, upstream(err)
	}
	if c.Email == "" {
		return Account{}, errNoLinkedAccount
	}
	acc, err := s.users.ByEmail(ctx, c.Email)
	if isNotFound(err) {
		httpx.LoggerFrom(ctx).InfoContext(ctx, "microsoft login refused, no account for address", slog.String("loginEmail", c.Email))
		return Account{}, errNoLinkedAccount
	}
	if err != nil {
		return Account{}, err
	}
	if _, err := s.users.idents.Create(ctx, dash.AuthIdentity{UserID: acc.User.ID, Provider: constants.ProviderMicrosoft, Subject: c.Subject, Email: c.Email, CreatedAt: now, LastUsedAt: &now}); err != nil {
		return Account{}, upstream(err)
	}
	httpx.LoggerFrom(ctx).InfoContext(ctx, "microsoft account linked", slog.Int64("targetUserId", acc.User.ID), slog.String("loginEmail", c.Email))
	return acc, nil
}

func (s *MicrosoftService) Complete(ctx context.Context, code, state string, client session.Client) (api.MicrosoftLogin, error) {
	if !s.o.Enabled {
		return api.MicrosoftLogin{}, errMicrosoftOff
	}
	st, err := s.state(ctx, state)
	if err != nil {
		httpx.LoggerFrom(ctx).InfoContext(ctx, "microsoft callback with unknown state")
		return api.MicrosoftLogin{}, err
	}
	c, err := s.claims(ctx, code, st)
	if err != nil {
		httpx.LoggerFrom(ctx).WarnContext(ctx, "microsoft token rejected", slog.Any("error", err))
		return api.MicrosoftLogin{ReturnTo: st.ReturnTo}, err
	}
	acc, err := s.link(ctx, c)
	if err != nil {
		return api.MicrosoftLogin{ReturnTo: st.ReturnTo}, err
	}
	res, err := s.auth.start(ctx, acc, client, constants.MethodMicrosoft)
	return api.MicrosoftLogin{LoginResponse: res, ReturnTo: st.ReturnTo}, err
}

func (s *MicrosoftService) Identities(ctx context.Context, c session.Caller) (api.ListIdentitiesResponse, error) {
	idents, err := s.users.identities(ctx, c.User.ID)
	return api.ListIdentitiesResponse{Identities: idents}, err
}

func (s *MicrosoftService) Unlink(ctx context.Context, c session.Caller, id int64) error {
	if _, err := s.users.idents.Delete(ctx, db.W().Eq(af.ID, id).Eq(af.UserID, c.User.ID)); err != nil {
		return upstream(err, "Linked account not found")
	}
	httpx.LoggerFrom(ctx).InfoContext(ctx, "sign in account unlinked", slog.Int64("identityId", id))
	return nil
}
