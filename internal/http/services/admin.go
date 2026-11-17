package services

import (
	"context"
	"log/slog"
	"strings"

	"github.com/ahmedbaig/dashboard-auth/api"
	"github.com/ahmedbaig/dashboard-auth/internal/constants"
	"github.com/ahmedbaig/dashboard-auth/internal/session"
	dash "github.com/ahmedbaig/dashboard-db-handler/types/dashboard"
	"github.com/ahmedbaig/go-backend-db"
	"github.com/ahmedbaig/go-backend-http"
)

func (s *UsersService) detail(ctx context.Context, u dash.User) (api.UserDetail, error) {
	acc, err := s.account(ctx, u)
	if err != nil {
		return api.UserDetail{}, err
	}
	return api.UserDetail{User: acc.User, Disabled: u.Disabled, CreatedAt: u.CreatedAt, LastLoginAt: u.LastLoginAt}, nil
}

func pageOf(in api.ListUsersRequest) (int, int) {
	p, size := max(in.Page, 1), in.PageSize
	if size <= 0 {
		size = constants.UsersPageSize
	}
	return p, min(size, constants.UsersPageSizeMax)
}

func (s *UsersService) List(ctx context.Context, in api.ListUsersRequest) (api.ListUsersResponse, error) {
	p, size := pageOf(in)
	where := db.W()
	if q := strings.TrimSpace(in.Query); q != "" {
		where = db.OrOf(db.W().Field(uf.Email, db.Contains(strings.ToLower(q))), db.W().Field(uf.Name, db.Contains(q)))
	}
	total, err := s.users.Count(ctx, where)
	if err != nil {
		return api.ListUsersResponse{}, upstream(err)
	}
	rows, err := s.users.FindMany(ctx, db.Params{Where: where, OrderBy: []db.Order{{Field: uf.ID, Direction: db.Asc}}, Skip: (p - 1) * size, Take: db.Take(size)})
	if err != nil {
		return api.ListUsersResponse{}, upstream(err)
	}
	out := api.ListUsersResponse{Users: []api.UserDetail{}, Total: total, Page: p, PageSize: size}
	for _, u := range rows {
		d, err := s.detail(ctx, u)
		if err != nil {
			return api.ListUsersResponse{}, err
		}
		out.Users = append(out.Users, d)
	}
	return out, nil
}

func (s *UsersService) Get(ctx context.Context, userID int64) (api.GetUserResponse, error) {
	u, err := s.users.FindOne(ctx, db.W().Eq(uf.ID, userID))
	if err != nil {
		return api.GetUserResponse{}, upstream(err, "User not found")
	}
	d, err := s.detail(ctx, u)
	if err != nil {
		return api.GetUserResponse{}, err
	}
	live, err := s.sessions.store.List(ctx, userID)
	if err != nil {
		return api.GetUserResponse{}, unavailable(err)
	}
	keys, err := s.keys.Count(ctx, db.W().Eq(pf.UserID, userID))
	if err != nil {
		return api.GetUserResponse{}, upstream(err)
	}
	idents, err := s.identities(ctx, userID)
	if err != nil {
		return api.GetUserResponse{}, err
	}
	return api.GetUserResponse{User: d, LiveSessions: len(live), Passkeys: int(keys), Identities: idents}, nil
}

func (s *UsersService) identities(ctx context.Context, userID int64) ([]api.Identity, error) {
	rows, err := s.idents.FindMany(ctx, db.Params{Where: db.W().Eq(af.UserID, userID), OrderBy: []db.Order{{Field: af.ID, Direction: db.Asc}}, Take: db.Take(50)})
	if err != nil {
		return nil, upstream(err)
	}
	out := []api.Identity{}
	for _, r := range rows {
		out = append(out, api.Identity{ID: r.ID, Provider: r.Provider, Email: r.Email, CreatedAt: r.CreatedAt, LastUsedAt: r.LastUsedAt})
	}
	return out, nil
}

func (s *UsersService) SetDisabled(ctx context.Context, c session.Caller, in api.SetUserDisabledRequest) (api.SetUserDisabledResponse, error) {
	if in.Disabled && in.UserID == c.User.ID {
		httpx.LoggerFrom(ctx).WarnContext(ctx, "disable refused, admin tried to disable themselves")
		return api.SetUserDisabledResponse{}, httpx.E(httpx.CodeValidation).WithMessage("You cannot disable your own account")
	}
	u, err := s.users.Update(ctx, db.W().Eq(uf.ID, in.UserID), map[string]any{uf.Disabled: in.Disabled})
	if err != nil {
		return api.SetUserDisabledResponse{}, upstream(err, "User not found")
	}
	d, err := s.detail(ctx, u)
	if err != nil {
		return api.SetUserDisabledResponse{}, err
	}
	n := 0
	if in.Disabled {
		if n, err = s.sessions.revokeAll(ctx, in.UserID, constants.ReasonDisabled); err != nil {
			return api.SetUserDisabledResponse{}, err
		}
	}
	httpx.LoggerFrom(ctx).InfoContext(ctx, "user disabled changed", slog.Int64("targetUserId", in.UserID), slog.Bool("disabled", in.Disabled), slog.Int("sessionsRevoked", n))
	return api.SetUserDisabledResponse{User: d, SessionsRevoked: n}, nil
}

func (s *UsersService) Sessions(ctx context.Context, userID int64) (api.ListUserSessionsResponse, error) {
	if _, err := s.ByID(ctx, userID); err != nil {
		return api.ListUserSessionsResponse{}, err
	}
	recs, err := s.sessions.store.List(ctx, userID)
	if err != nil {
		return api.ListUserSessionsResponse{}, unavailable(err)
	}
	out := api.ListUserSessionsResponse{Sessions: []api.Session{}}
	for _, r := range recs {
		out.Sessions = append(out.Sessions, toSession(r, ""))
	}
	return out, nil
}

func (s *UsersService) RevokeSessions(ctx context.Context, userID int64) (api.RevokeOthersResponse, error) {
	if _, err := s.ByID(ctx, userID); err != nil {
		return api.RevokeOthersResponse{}, err
	}
	n, err := s.sessions.revokeAll(ctx, userID, constants.ReasonRevoked)
	if err != nil {
		return api.RevokeOthersResponse{}, err
	}
	httpx.LoggerFrom(ctx).InfoContext(ctx, "user signed out everywhere", slog.Int64("targetUserId", userID), slog.Int("revoked", n))
	return api.RevokeOthersResponse{Revoked: n}, nil
}

func (s *UsersService) BootstrapOpen(ctx context.Context) (bool, error) {
	if !s.o.Bootstrap {
		return false, nil
	}
	n, err := s.roles.Count(ctx, db.W().Eq(rf.Role, api.RoleAdmin))
	if err != nil {
		return false, upstream(err)
	}
	return n == 0, nil
}
