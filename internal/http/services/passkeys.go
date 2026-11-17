package services

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"

	"github.com/ahmedbaig/dashboard-auth/api"
	"github.com/ahmedbaig/dashboard-auth/internal/constants"
	"github.com/ahmedbaig/dashboard-auth/internal/session"
	dash "github.com/ahmedbaig/dashboard-db-handler/types/dashboard"
	"github.com/ahmedbaig/go-backend-db"
	"github.com/ahmedbaig/go-backend-http"
	"github.com/ahmedbaig/go-backend-types"
	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/redis/go-redis/v9"
)

var (
	errPasskeysOff    = httpx.E(httpx.CodeNotFound).WithMessage("Passkeys are not set up")
	errPasskeyExpired = httpx.E(httpx.CodeUnauthenticated).WithMessage("The passkey request expired. Try again")
	errPasskeyFailed  = httpx.E(httpx.CodeUnauthenticated).WithMessage("The passkey was not accepted")
	errNoPasskey      = httpx.E(httpx.CodeNotFound).WithMessage("Passkey not found")
	b64url            = base64.RawURLEncoding
	hf                = dash.AuthWebauthnHandleFields
)

func NewPasskeysService(auth *AuthService, users *UsersService, rdb redis.UniversalClient, c *db.Client, o PasskeyOptions) (*PasskeysService, error) {
	s := &PasskeysService{
		auth: auth, users: users, rdb: rdb, o: o, now: auth.now,
		keys: dash.AuthPasskeyService(c), handles: dash.AuthWebauthnHandleService(c),
	}
	if !o.Enabled {
		return s, nil
	}
	wa, err := webauthn.New(&webauthn.Config{
		RPID: o.RPID, RPDisplayName: o.RPName, RPOrigins: o.Origins,
		AuthenticatorSelection: protocol.AuthenticatorSelection{
			ResidentKey:      protocol.ResidentKeyRequirementRequired,
			UserVerification: protocol.VerificationPreferred,
		},
	})
	s.wa = wa
	return s, err
}

func (u passkeyUser) WebAuthnID() []byte                         { return u.handle }
func (u passkeyUser) WebAuthnName() string                       { return u.user.Email }
func (u passkeyUser) WebAuthnCredentials() []webauthn.Credential { return u.creds }

func (u passkeyUser) WebAuthnDisplayName() string {
	if u.user.Name != "" {
		return u.user.Name
	}
	return u.user.Email
}

func (s *PasskeysService) ready() error {
	if s.wa == nil {
		return errPasskeysOff
	}
	return nil
}

func (s *PasskeysService) handle(ctx context.Context, userID int64) ([]byte, error) {
	h, err := s.handles.FindOne(ctx, db.W().Eq(hf.UserID, userID))
	if err == nil {
		return b64url.DecodeString(h.Handle)
	}
	if !isNotFound(err) {
		return nil, upstream(err)
	}
	raw := make([]byte, constants.PasskeyHandleBytes)
	if _, err := rand.Read(raw); err != nil {
		return nil, err
	}
	if _, err := s.handles.Create(ctx, dash.AuthWebauthnHandle{UserID: userID, Handle: b64url.EncodeToString(raw)}); err != nil {
		return nil, upstream(err)
	}
	return raw, nil
}

func (s *PasskeysService) credentials(ctx context.Context, userID int64) ([]dash.AuthPasskey, []webauthn.Credential, error) {
	rows, err := s.keys.FindMany(ctx, db.Params{Where: db.W().Eq(pf.UserID, userID), OrderBy: []db.Order{{Field: pf.ID, Direction: db.Asc}}, Take: db.Take(100)})
	if err != nil {
		return nil, nil, upstream(err)
	}
	creds := make([]webauthn.Credential, 0, len(rows))
	for _, r := range rows {
		var c webauthn.Credential
		if err := json.Unmarshal([]byte(r.Credential), &c); err != nil {
			return nil, nil, err
		}
		creds = append(creds, c)
	}
	return rows, creds, nil
}

func (s *PasskeysService) owner(ctx context.Context, u types.User) (passkeyUser, error) {
	h, err := s.handle(ctx, u.ID)
	if err != nil {
		return passkeyUser{}, err
	}
	_, creds, err := s.credentials(ctx, u.ID)
	return passkeyUser{handle: h, user: u, creds: creds}, err
}

func (s *PasskeysService) save(ctx context.Context, key string, sd *webauthn.SessionData) error {
	b, err := json.Marshal(sd)
	if err != nil {
		return err
	}
	return unavailable(s.rdb.Set(ctx, key, b, constants.PasskeyChallengeTTL).Err())
}

func (s *PasskeysService) take(ctx context.Context, key string) (webauthn.SessionData, error) {
	b, err := s.rdb.GetDel(ctx, key).Bytes()
	if errors.Is(err, redis.Nil) {
		return webauthn.SessionData{}, errPasskeyExpired
	}
	if err != nil {
		return webauthn.SessionData{}, unavailable(err)
	}
	var sd webauthn.SessionData
	if err := json.Unmarshal(b, &sd); err != nil {
		return webauthn.SessionData{}, errPasskeyExpired
	}
	return sd, nil
}

func asMap(v any) (map[string]any, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	var m map[string]any
	return m, json.Unmarshal(b, &m)
}

func toPasskey(r dash.AuthPasskey) api.Passkey {
	return api.Passkey{ID: r.ID, Name: r.Name, CreatedAt: r.CreatedAt, LastUsedAt: r.LastUsedAt}
}

func (s *PasskeysService) BeginRegistration(ctx context.Context, c session.Caller) (api.PasskeyOptions, error) {
	if err := s.ready(); err != nil {
		return api.PasskeyOptions{}, err
	}
	u, err := s.owner(ctx, c.User)
	if err != nil {
		return api.PasskeyOptions{}, err
	}
	opts, sd, err := s.wa.BeginRegistration(u,
		webauthn.WithResidentKeyRequirement(protocol.ResidentKeyRequirementRequired),
		webauthn.WithExclusions(webauthn.Credentials(u.creds).CredentialDescriptors()))
	if err != nil {
		return api.PasskeyOptions{}, err
	}
	if err := s.save(ctx, s.o.Prefix+constants.KeyPasskeyReg+c.SID, sd); err != nil {
		return api.PasskeyOptions{}, err
	}
	m, err := asMap(opts)
	return api.PasskeyOptions{Options: m}, err
}

func cleanName(name string) string {
	name = strings.TrimSpace(name)
	if name == "" {
		return constants.PasskeyDefaultName
	}
	if r := []rune(name); len(r) > constants.PasskeyNameMax {
		name = string(r[:constants.PasskeyNameMax])
	}
	return name
}

func transports(c webauthn.Credential) string {
	out := make([]string, 0, len(c.Transport))
	for _, t := range c.Transport {
		out = append(out, string(t))
	}
	return strings.Join(out, ",")
}

func (s *PasskeysService) FinishRegistration(ctx context.Context, c session.Caller, in api.FinishPasskeyRegistrationRequest) (api.PasskeyResponse, error) {
	if err := s.ready(); err != nil {
		return api.PasskeyResponse{}, err
	}
	sd, err := s.take(ctx, s.o.Prefix+constants.KeyPasskeyReg+c.SID)
	if err != nil {
		return api.PasskeyResponse{}, err
	}
	body, err := json.Marshal(in.Credential)
	if err != nil {
		return api.PasskeyResponse{}, err
	}
	parsed, err := protocol.ParseCredentialCreationResponseBytes(body)
	if err != nil {
		httpx.LoggerFrom(ctx).InfoContext(ctx, "passkey registration rejected", slog.Any("error", err))
		return api.PasskeyResponse{}, errPasskeyFailed.Wrap(err)
	}
	u, err := s.owner(ctx, c.User)
	if err != nil {
		return api.PasskeyResponse{}, err
	}
	cred, err := s.wa.CreateCredential(u, sd, parsed)
	if err != nil {
		httpx.LoggerFrom(ctx).InfoContext(ctx, "passkey registration rejected", slog.Any("error", err))
		return api.PasskeyResponse{}, errPasskeyFailed.Wrap(err)
	}
	raw, err := json.Marshal(cred)
	if err != nil {
		return api.PasskeyResponse{}, err
	}
	row, err := s.keys.Create(ctx, dash.AuthPasskey{
		UserID: c.User.ID, CredentialID: b64url.EncodeToString(cred.ID), PublicKey: b64url.EncodeToString(cred.PublicKey),
		SignCount: int64(cred.Authenticator.SignCount), Transports: transports(*cred), Aaguid: hex.EncodeToString(cred.Authenticator.AAGUID),
		Name: cleanName(in.Name), Credential: string(raw), CreatedAt: s.now(),
	})
	if err != nil {
		return api.PasskeyResponse{}, upstream(err)
	}
	httpx.LoggerFrom(ctx).InfoContext(ctx, "passkey added", slog.Int64("passkeyId", row.ID), slog.String("aaguid", row.Aaguid))
	return api.PasskeyResponse{Passkey: toPasskey(row)}, nil
}

func (s *PasskeysService) BeginLogin(ctx context.Context) (api.BeginPasskeyLoginResponse, error) {
	if err := s.ready(); err != nil {
		return api.BeginPasskeyLoginResponse{}, err
	}
	opts, sd, err := s.wa.BeginDiscoverableLogin(webauthn.WithUserVerification(protocol.VerificationPreferred))
	if err != nil {
		return api.BeginPasskeyLoginResponse{}, err
	}
	flow := session.RandomToken(24)
	if err := s.save(ctx, s.o.Prefix+constants.KeyPasskeyAuth+flow, sd); err != nil {
		return api.BeginPasskeyLoginResponse{}, err
	}
	m, err := asMap(opts)
	return api.BeginPasskeyLoginResponse{FlowID: flow, Options: m}, err
}

func (s *PasskeysService) lookup(ctx context.Context) webauthn.DiscoverableUserHandler {
	return func(_, userHandle []byte) (webauthn.User, error) {
		h, err := s.handles.FindOne(ctx, db.W().Eq(hf.Handle, b64url.EncodeToString(userHandle)))
		if err != nil {
			return nil, errPasskeyFailed.Wrap(err)
		}
		acc, err := s.users.ByID(ctx, h.UserID)
		if err != nil {
			return nil, err
		}
		_, creds, err := s.credentials(ctx, h.UserID)
		if err != nil {
			return nil, err
		}
		return passkeyUser{handle: userHandle, user: acc.User, creds: creds}, nil
	}
}

func (s *PasskeysService) FinishLogin(ctx context.Context, in api.FinishPasskeyLoginRequest, client session.Client) (api.LoginResponse, error) {
	if err := s.ready(); err != nil {
		return api.LoginResponse{}, err
	}
	sd, err := s.take(ctx, s.o.Prefix+constants.KeyPasskeyAuth+in.FlowID)
	if err != nil {
		return api.LoginResponse{}, err
	}
	body, err := json.Marshal(in.Credential)
	if err != nil {
		return api.LoginResponse{}, err
	}
	parsed, err := protocol.ParseCredentialRequestResponseBytes(body)
	if err != nil {
		httpx.LoggerFrom(ctx).InfoContext(ctx, "passkey login rejected", slog.Any("error", err))
		return api.LoginResponse{}, errPasskeyFailed.Wrap(err)
	}
	found, cred, err := s.wa.ValidatePasskeyLogin(s.lookup(ctx), sd, parsed)
	if err != nil {
		httpx.LoggerFrom(ctx).InfoContext(ctx, "passkey login rejected", slog.Any("error", err))
		return api.LoginResponse{}, errPasskeyFailed.Wrap(err)
	}
	owner := found.(passkeyUser)
	if cred.Authenticator.CloneWarning {
		httpx.LoggerFrom(ctx).WarnContext(ctx, "passkey sign count went backwards, possible clone", slog.Int64("targetUserId", owner.user.ID))
	}
	raw, err := json.Marshal(cred)
	if err != nil {
		return api.LoginResponse{}, err
	}
	now := s.now()
	if _, err := s.keys.Update(ctx, db.W().Eq(pf.CredentialID, b64url.EncodeToString(cred.ID)),
		map[string]any{pf.SignCount: int64(cred.Authenticator.SignCount), pf.Credential: string(raw), pf.LastUsedAt: now}); err != nil {
		return api.LoginResponse{}, upstream(err)
	}
	acc, err := s.users.ByID(ctx, owner.user.ID)
	if err != nil {
		return api.LoginResponse{}, err
	}
	return s.auth.start(ctx, acc, client, constants.MethodPasskey)
}

func (s *PasskeysService) List(ctx context.Context, c session.Caller) (api.ListPasskeysResponse, error) {
	rows, _, err := s.credentials(ctx, c.User.ID)
	if err != nil {
		return api.ListPasskeysResponse{}, err
	}
	out := api.ListPasskeysResponse{Passkeys: []api.Passkey{}}
	for _, r := range rows {
		out.Passkeys = append(out.Passkeys, toPasskey(r))
	}
	return out, nil
}

func (s *PasskeysService) Rename(ctx context.Context, c session.Caller, in api.RenamePasskeyRequest) (api.PasskeyResponse, error) {
	row, err := s.keys.Update(ctx, db.W().Eq(pf.ID, in.ID).Eq(pf.UserID, c.User.ID), map[string]any{pf.Name: cleanName(in.Name)})
	if err != nil {
		if isNotFound(err) {
			return api.PasskeyResponse{}, errNoPasskey
		}
		return api.PasskeyResponse{}, upstream(err)
	}
	httpx.LoggerFrom(ctx).InfoContext(ctx, "passkey renamed", slog.Int64("passkeyId", in.ID))
	return api.PasskeyResponse{Passkey: toPasskey(row)}, nil
}

func (s *PasskeysService) Delete(ctx context.Context, c session.Caller, id int64) error {
	if _, err := s.keys.Delete(ctx, db.W().Eq(pf.ID, id).Eq(pf.UserID, c.User.ID)); err != nil {
		if isNotFound(err) {
			return errNoPasskey
		}
		return upstream(err)
	}
	httpx.LoggerFrom(ctx).InfoContext(ctx, "passkey deleted", slog.Int64("passkeyId", id))
	return nil
}
