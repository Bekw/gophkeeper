package grpcapi_test

import (
	"testing"

	"github.com/Bekw/gophkeeper/internal/server/grpcapi"
	"github.com/Bekw/gophkeeper/internal/server/grpcapi/pb"
	"github.com/Bekw/gophkeeper/internal/server/model"
)

// TestProtoTypeConversions verifies that all SecretType values round-trip
// correctly through the proto↔model conversion helpers exposed for testing.
func TestProtoTypeToModel(t *testing.T) {
	t.Parallel()

	cases := []struct {
		proto pb.SecretType
		want  model.SecretType
	}{
		{pb.SecretType_SECRET_TYPE_LOGIN_PASSWORD, model.SecretTypeLoginPassword},
		{pb.SecretType_SECRET_TYPE_TEXT, model.SecretTypeText},
		{pb.SecretType_SECRET_TYPE_BINARY, model.SecretTypeBinary},
		{pb.SecretType_SECRET_TYPE_CARD, model.SecretTypeCard},
		{pb.SecretType_SECRET_TYPE_UNSPECIFIED, ""},
	}

	for _, tc := range cases {
		got := grpcapi.ProtoTypeToModel(tc.proto)
		if got != tc.want {
			t.Errorf("ProtoTypeToModel(%v) = %q, want %q", tc.proto, got, tc.want)
		}
	}
}

func TestModelTypeToProto(t *testing.T) {
	t.Parallel()

	cases := []struct {
		model model.SecretType
		want  pb.SecretType
	}{
		{model.SecretTypeLoginPassword, pb.SecretType_SECRET_TYPE_LOGIN_PASSWORD},
		{model.SecretTypeText, pb.SecretType_SECRET_TYPE_TEXT},
		{model.SecretTypeBinary, pb.SecretType_SECRET_TYPE_BINARY},
		{model.SecretTypeCard, pb.SecretType_SECRET_TYPE_CARD},
		{"", pb.SecretType_SECRET_TYPE_UNSPECIFIED},
	}

	for _, tc := range cases {
		got := grpcapi.ModelTypeToProto(tc.model)
		if got != tc.want {
			t.Errorf("ModelTypeToProto(%q) = %v, want %v", tc.model, got, tc.want)
		}
	}
}
