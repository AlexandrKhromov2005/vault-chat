package integration

import (
	"context"
	"fmt"
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	chatv1 "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/chat/v1"
)

// Real Auth, Chat, PostgreSQL and Gateway. A bearer token, not a forged
// user-id header, remains the only source of actor identity at the RPC edge.
func TestChatMemberAPI_RoleAssignmentRevocation(t *testing.T) {
	authConn, _ := startAuth(t)
	chatConn, _ := startChat(t, authConn)
	gateway := startGateway(t, authConn, 1000, chatConn)
	api := gateway.URL + "/api/v1"
	var ids []string
	var credentials []tokens
	for _, name := range []string{"roleowner", "rolemod", "roleadded", "roleoutsider"} {
		code, body := call(t, http.MethodPost, api+"/auth/register", "", fmt.Sprintf(`{"email":"%s@example.com","username":"%s","password":"password1"}`, name, name))
		require.Equal(t, 201, code, body)
		ids = append(ids, body["user_id"].(string))
		credentials = append(credentials, login(t, api+"/auth", name+"@example.com"))
	}
	owner, moderator, added, outsider := credentials[0], credentials[1], credentials[2], credentials[3]
	code, channel := call(t, http.MethodPost, api+"/rooms/channels", owner.access, `{"name":"roles","private":true}`)
	require.Equal(t, 201, code, channel)
	roomID := channel["room_id"].(string)
	room := api + "/rooms/" + roomID
	rolePath := room + "/members/" + ids[1] + "/role"
	memberPath := room + "/members/" + ids[2]
	code, _ = call(t, http.MethodPut, room+"/members/"+ids[1], owner.access, "")
	require.Equal(t, 204, code)
	code, _ = call(t, http.MethodPut, memberPath, moderator.access, "")
	require.Equal(t, 403, code)
	code, _ = call(t, http.MethodPut, rolePath, "", `{"role":"moderator"}`)
	require.Equal(t, 401, code)
	code, _ = call(t, http.MethodPut, rolePath, moderator.access, `{"role":"moderator"}`)
	require.Equal(t, 403, code, "member cannot self-promote")
	code, _ = call(t, http.MethodPut, rolePath, outsider.access, `{"role":"moderator"}`)
	require.Equal(t, 404, code)
	code, _ = call(t, http.MethodPut, rolePath, owner.access, `{"role":"owner"}`)
	require.Equal(t, 400, code)
	code, _ = call(t, http.MethodPut, room+"/members/"+ids[0]+"/role", owner.access, `{"role":"member"}`)
	require.Equal(t, 409, code)
	for _, want := range []bool{true, false} {
		got, resp := call(t, http.MethodPut, rolePath, owner.access, `{"role":"moderator"}`)
		require.Equal(t, 200, got, resp)
		require.Equal(t, want, resp["changed"])
	}
	code, _ = call(t, http.MethodPut, memberPath, moderator.access, "")
	require.Equal(t, 204, code)
	code, roster := call(t, http.MethodGet, room+"/members", added.access, "")
	require.Equal(t, 200, code, roster)
	roles := make(map[string]string)
	for _, raw := range roster["members"].([]any) {
		member := raw.(map[string]any)
		roles[member["user_id"].(string)] = member["role"].(string)
	}
	require.Equal(t, map[string]string{ids[0]: "owner", ids[1]: "moderator", ids[2]: "member"}, roles)
	code, _ = call(t, http.MethodDelete, memberPath, moderator.access, "")
	require.Equal(t, 403, code)
	client := chatv1.NewChatServiceClient(chatConn)
	forged := metadata.NewOutgoingContext(context.Background(), metadata.Pairs("authorization", "Bearer "+moderator.access, "x-user-id", ids[0]))
	_, err := client.SetMemberRole(forged, &chatv1.SetMemberRoleRequest{RoomId: roomID, UserId: ids[2], Role: "moderator"})
	require.Equal(t, codes.PermissionDenied, status.Code(err))
	_, err = client.SetMemberRole(context.Background(), &chatv1.SetMemberRoleRequest{RoomId: roomID, UserId: ids[2], Role: "moderator"})
	require.Equal(t, codes.Unauthenticated, status.Code(err))
	for _, want := range []bool{true, false} {
		got, resp := call(t, http.MethodPut, rolePath, owner.access, `{"role":"member"}`)
		require.Equal(t, 200, got, resp)
		require.Equal(t, want, resp["changed"])
	}
	code, _ = call(t, http.MethodPut, room+"/members/"+ids[3], moderator.access, "")
	require.Equal(t, 403, code, "revocation takes effect on the next request")
	_, err = client.AddMember(forged, &chatv1.AddMemberRequest{RoomId: roomID, UserId: ids[3]})
	require.Equal(t, codes.PermissionDenied, status.Code(err))
}
