package principal

import (
	"context"

	"github.com/ahmedbaig/go-backend-types"
	"google.golang.org/grpc"
)

type Principal struct {
	User types.User
	SID  string
}

type key struct{}

type stream struct {
	grpc.ServerStream
	ctx context.Context
}
