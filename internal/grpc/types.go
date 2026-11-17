package grpc

import (
	"log/slog"
	"net"

	"github.com/ahmedbaig/dashboard-auth/internal/http/services"
	authv1 "github.com/ahmedbaig/dashboard-auth/proto/gen/go/dashboard/auth/v1"
	"github.com/ahmedbaig/go-backend-proto/grpcx"
)

type Auth struct {
	authv1.UnimplementedAuthServiceServer
	auth     *services.AuthService
	sessions *services.SessionsService
	users    *services.UsersService
}

type Server struct {
	srv  *grpcx.Server
	addr string
	log  *slog.Logger
	lis  net.Listener
}
