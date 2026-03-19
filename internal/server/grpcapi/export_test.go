package grpcapi

import (
	"github.com/Bekw/gophkeeper/internal/server/grpcapi/pb"
	"github.com/Bekw/gophkeeper/internal/server/model"
)

// ProtoTypeToModel is exported for use in tests.
// In production code use the unexported protoTypeToModel.
func ProtoTypeToModel(t pb.SecretType) model.SecretType {
	return protoTypeToModel(t)
}

// ModelTypeToProto is exported for use in tests.
func ModelTypeToProto(t model.SecretType) pb.SecretType {
	return modelTypeToProto(t)
}
