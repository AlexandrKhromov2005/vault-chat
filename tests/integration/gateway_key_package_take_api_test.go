package integration

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/alicebob/miniredis/v2"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"

	authv1 "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/auth/v1"
	chatv1 "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/chat/v1"
	authhandler "github.com/AlexandrKhromov2005/vault-chat/internal/auth/handler"
	chathandler "github.com/AlexandrKhromov2005/vault-chat/internal/chat/handler"
	chatrepo "github.com/AlexandrKhromov2005/vault-chat/internal/chat/repository"
	chatservice "github.com/AlexandrKhromov2005/vault-chat/internal/chat/service"
	"github.com/AlexandrKhromov2005/vault-chat/internal/gateway/router"
)

func TestGatewayKeyPackageTakeAPI_AuthenticatedRealTLSAndPostgres(t *testing.T) {
	f := newKeyPackageAPI(t)
	pool := newKeyPackageTakeBudgetPool(t)
	actor, actorTokens := f.registerAndLogin("actor")
	peer, _ := f.registerAndLogin("peer")
	_, outsiderTokens := f.registerAndLogin("outsider")
	device := uuid.NewString()
	login := newLogin(t, f.repo, peer)
	enrollDevice(t, f.repo, peer, login.ID, device, newDeviceBytes(t))
	publishTrustVersion(t, f.repo, peer, 1)
	kp := newKeyPackageFor(t, peer, device, 1)
	mustPublishKeyPackage(t, f.repo, kp)
	spare := newKeyPackageFor(t, peer, device, 1)
	rooms := chatrepo.NewRoomRepository(pool)
	encrypted, err := rooms.GetOrCreateEncryptedDirect(f.ctx, actor, peer)
	require.NoError(t, err)
	plain, err := rooms.GetOrCreateDirect(f.ctx, actor, peer)
	require.NoError(t, err)
	cfg := keyPackageRPCConfigs(t)
	authAddr := keyPackageRPCListener(t, cfg["auth"], func(s *grpc.Server) { authv1.RegisterAuthServiceServer(s, authhandler.NewAuthGRPCHandler(f.svc)) })
	authChat, err := cfg["chat"].Dial(authAddr, "auth")
	require.NoError(t, err)
	t.Cleanup(func() { _ = authChat.Close() })
	authGateway, err := cfg["gateway"].Dial(authAddr, "auth")
	require.NoError(t, err)
	t.Cleanup(func() { _ = authGateway.Close() })
	chatAddr := keyPackageRPCListener(t, cfg["chat"], func(s *grpc.Server) {
		chatv1.RegisterChatServiceServer(s, chathandler.NewGRPCHandler(chatservice.NewService(rooms), chatservice.NewMessageService(rooms), authv1.NewAuthServiceClient(authChat), slog.New(slog.NewJSONHandler(io.Discard, nil))))
	})
	chatGateway, err := cfg["gateway"].Dial(chatAddr, "chat")
	require.NoError(t, err)
	t.Cleanup(func() { _ = chatGateway.Close() })
	gateway := httptest.NewServer(router.New(gatewayDeps(t, authGateway, miniredis.RunT(t).Addr(), 1000, chatGateway)))
	t.Cleanup(gateway.Close)

	callTake := func(token, room, body string) (int, string, map[string]any) {
		req, err := http.NewRequestWithContext(f.ctx, http.MethodPost, gateway.URL+"/api/v1/rooms/"+room+"/key-packages/take", bytes.NewBufferString(body))
		require.NoError(t, err)
		req.Header.Set("Content-Type", "application/json")
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		resp, err := gateway.Client().Do(req)
		require.NoError(t, err)
		defer func() { _ = resp.Body.Close() }()
		raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		require.NoError(t, err)
		var decoded map[string]any
		require.NoError(t, json.Unmarshal(raw, &decoded))
		return resp.StatusCode, resp.Header.Get("Cache-Control"), decoded
	}
	rows := func() int {
		var n int
		require.NoError(t, pool.QueryRow(f.ctx, "SELECT count(*) FROM key_package_take_reservations").Scan(&n))
		return n
	}
	valid := `{"peer_device_id":"` + device + `","peer_trust_version":"1"}`
	code, _, _ := callTake("", encrypted.ID, valid)
	require.Equal(t, 401, code)
	code, _, _ = callTake(outsiderTokens.access, encrypted.ID, valid)
	require.Equal(t, 404, code)
	code, _, _ = callTake(actorTokens.access, plain.ID, valid)
	require.Equal(t, 404, code)
	code, _, _ = callTake(actorTokens.access, encrypted.ID, `{"peer_device_id":"`+device+`","peer_trust_version":"1","peer_trust_version":"1"}`)
	require.Equal(t, 400, code)
	require.Zero(t, rows())
	code, cache, body := callTake(actorTokens.access, encrypted.ID, valid)
	require.Equal(t, 200, code, body)
	require.Equal(t, "no-store", cache)
	require.Len(t, body, 9)
	require.Equal(t, encrypted.ID, body["room_id"])
	require.Equal(t, peer, body["user_id"])
	require.Equal(t, device, body["device_id"])
	require.Equal(t, hex.EncodeToString(kp.Reference), body["reference"])
	require.Equal(t, hex.EncodeToString(kp.Wire), body["wire"])
	require.Equal(t, hex.EncodeToString(sha256Sum(kp.Wire)), body["wire_digest"])
	require.Equal(t, "1", body["trust_version"])
	require.Equal(t, 1, rows())
	wire, consumed, _ := keyPackageTombstoneState(t, f.pool, peer, device, kp.Reference)
	require.Empty(t, wire)
	require.NotNil(t, consumed)
	for i := 0; i < 3; i++ {
		code, cache, body = callTake(actorTokens.access, encrypted.ID, valid)
		require.Equal(t, 404, code, body)
		require.Equal(t, "no-store", cache)
		require.NotContains(t, body, "wire")
	}
	mustPublishKeyPackage(t, f.repo, spare)
	code, cache, body = callTake(actorTokens.access, encrypted.ID, valid)
	require.Equal(t, 429, code, body)
	require.Equal(t, "no-store", cache)
	require.Equal(t, 4, rows())
	wire, consumed, _ = keyPackageTombstoneState(t, f.pool, peer, device, spare.Reference)
	require.Equal(t, spare.Wire, wire)
	require.Nil(t, consumed)
}
