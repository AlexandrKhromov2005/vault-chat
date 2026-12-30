package integration

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/stretchr/testify/require"

	"github.com/AlexandrKhromov2005/vault-chat/internal/agentconnector"
	"github.com/AlexandrKhromov2005/vault-chat/internal/agentmcp"
)

const mcpIntegrationEmail = "mcpagent@example.com"

// The helper runs the actual MCP server over stdio in a separate process. The
// Gateway URL and credentials are only those of this synthetic test fixture.
func TestMCPGatewayHelperProcess(_ *testing.T) {
	if os.Getenv("VAULT_MCP_INTEGRATION_HELPER") != "1" {
		return
	}
	gateway := os.Getenv("VAULT_MCP_INTEGRATION_GATEWAY")
	if !strings.HasPrefix(gateway, "http://127.0.0.1:") {
		os.Exit(2)
	}
	client, err := agentconnector.NewClient(gateway, mcpIntegrationEmail, testPassword, nil)
	if err != nil || client.Login(context.Background()) != nil {
		os.Exit(3)
	}
	policy, err := agentmcp.LoadPolicy(os.Getenv)
	if err != nil {
		os.Exit(4)
	}
	if err := agentmcp.NewServer(client, policy, client.UserID()).Run(context.Background(), &mcp.StdioTransport{}); err != nil {
		os.Exit(5)
	}
	os.Exit(0)
}

func mcpGatewayCommand(ctx context.Context, gateway, rooms string, send bool) *exec.Cmd {
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestMCPGatewayHelperProcess$")
	cmd.Env = append(os.Environ(),
		"VAULT_MCP_INTEGRATION_HELPER=1", "VAULT_MCP_INTEGRATION_GATEWAY="+gateway,
		"VAULT_AGENT_ALLOWED_ROOM_IDS="+rooms, fmt.Sprintf("VAULT_AGENT_MCP_ALLOW_SEND=%t", send))
	return cmd
}

func mcpGatewayTool[T any](ctx context.Context, t *testing.T, session *mcp.ClientSession, name string, args any) T {
	t.Helper()
	res, err := session.CallTool(ctx, &mcp.CallToolParams{Name: name, Arguments: args})
	require.NoError(t, err)
	require.False(t, res.IsError, res.Content)
	wire, err := json.Marshal(res.StructuredContent)
	require.NoError(t, err)
	var output T
	require.NoError(t, json.Unmarshal(wire, &output))
	return output
}

func mcpGatewayDenied(ctx context.Context, t *testing.T, session *mcp.ClientSession, name string, args any, want string) {
	t.Helper()
	res, err := session.CallTool(ctx, &mcp.CallToolParams{Name: name, Arguments: args})
	require.NoError(t, err)
	require.True(t, res.IsError)
	wire, err := json.Marshal(res.Content)
	require.NoError(t, err)
	require.Contains(t, string(wire), want)
	require.NotContains(t, string(wire), testPassword)
}

// This is an independent wire-level client, not the SDK used by the first
// session. It negotiates MCP using newline-delimited JSON-RPC on stdio.
func mcpGatewayReadOnlyWire(ctx context.Context, t *testing.T, gateway, allowed string) {
	t.Helper()
	cmd := mcpGatewayCommand(ctx, gateway, allowed, false)
	stdin, err := cmd.StdinPipe()
	require.NoError(t, err)
	stdout, err := cmd.StdoutPipe()
	require.NoError(t, err)
	cmd.Stderr = io.Discard
	require.NoError(t, cmd.Start())
	t.Cleanup(func() {
		_ = stdin.Close()
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})
	encoder, scanner := json.NewEncoder(stdin), bufio.NewScanner(stdout)
	scanner.Buffer(make([]byte, 4096), 1<<20)
	request := func(id int, method string, params any) map[string]any {
		t.Helper()
		require.NoError(t, encoder.Encode(map[string]any{"jsonrpc": "2.0", "id": id, "method": method, "params": params}))
		for scanner.Scan() {
			var reply map[string]any
			require.NoError(t, json.Unmarshal(scanner.Bytes(), &reply))
			if reply["id"] != float64(id) {
				continue
			}
			require.NotContains(t, reply, "error")
			return reply["result"].(map[string]any)
		}
		t.Fatalf("no MCP response for %s: %v", method, scanner.Err())
		return nil
	}
	init := request(1, "initialize", map[string]any{"protocolVersion": "2025-06-18", "capabilities": map[string]any{}, "clientInfo": map[string]string{"name": "independent-wire-test", "version": "1.0.0"}})
	require.Equal(t, "2025-06-18", init["protocolVersion"])
	require.NoError(t, encoder.Encode(map[string]any{"jsonrpc": "2.0", "method": "notifications/initialized"}))
	listed := request(2, "tools/list", map[string]any{})
	var names []string
	for _, tool := range listed["tools"].([]any) {
		names = append(names, tool.(map[string]any)["name"].(string))
	}
	require.ElementsMatch(t, []string{"rooms_list", "messages_read"}, names)
	result := request(3, "tools/call", map[string]any{"name": "messages_read", "arguments": map[string]string{"room_id": allowed}})
	require.NotEqual(t, true, result["isError"])
	wire, err := json.Marshal(result["structuredContent"])
	require.NoError(t, err)
	var page agentmcp.MessagesOutput
	require.NoError(t, json.Unmarshal(wire, &page))
	require.Len(t, page.Messages, 2)
	require.Equal(t, "answer from MCP", page.Messages[0].Text)
}

// Real Gateway routes, Auth/Chat services and PostgreSQL repositories use the
// normal integration fixtures. Only the accounts and messages are synthetic.
func TestMCPGatewayAPI_StdioMembershipAndRetry(t *testing.T) {
	authConn, _ := startAuth(t)
	chatConn, _ := startChat(t, authConn)
	gateway := startGateway(t, authConn, 1000, chatConn)
	api := gateway.URL + "/api/v1"
	var ids []string
	var creds []tokens
	for _, name := range []string{"mcpagent", "mcptestpeer", "mcptestoutsider"} {
		code, body := call(t, http.MethodPost, api+"/auth/register", "", fmt.Sprintf(`{"email":"%s@example.com","username":"%s","password":"%s"}`, name, name, testPassword))
		require.Equal(t, http.StatusCreated, code, body)
		ids = append(ids, body["user_id"].(string))
		creds = append(creds, login(t, api+"/auth", name+"@example.com"))
	}
	direct := func(token, peer string) string {
		t.Helper()
		code, body := call(t, http.MethodPost, api+"/rooms/direct", token, `{"peer_user_id":"`+peer+`"}`)
		require.Equal(t, http.StatusOK, code, body)
		return body["room_id"].(string)
	}
	allowed := direct(creds[0].access, ids[1])
	blocked := direct(creds[0].access, ids[2])
	outside := direct(creds[1].access, ids[2])
	endpoint := func(room string) string { return api + "/rooms/" + room + "/messages" }
	code, source := call(t, http.MethodPost, endpoint(allowed), creds[1].access, `{"client_message_id":"`+uuid.NewString()+`","text":"synthetic question"}`)
	require.Equal(t, http.StatusOK, code, source)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	client := mcp.NewClient(&mcp.Implementation{Name: "gateway-acceptance", Version: "1.0.0"}, nil)
	// Grant the outside room locally on purpose: Gateway membership must still deny it.
	session, err := client.Connect(ctx, &mcp.CommandTransport{Command: mcpGatewayCommand(ctx, gateway.URL, allowed+","+outside, true)}, nil)
	require.NoError(t, err)
	defer func() { _ = session.Close() }()
	tools, err := session.ListTools(ctx, nil)
	require.NoError(t, err)
	require.Len(t, tools.Tools, 3)
	rooms := mcpGatewayTool[agentmcp.RoomsOutput](ctx, t, session, "rooms_list", map[string]any{})
	require.Len(t, rooms.Rooms, 1)
	require.Equal(t, allowed, rooms.Rooms[0].ID)
	page := mcpGatewayTool[agentmcp.MessagesOutput](ctx, t, session, "messages_read", map[string]any{"room_id": allowed})
	require.Len(t, page.Messages, 1)
	require.Equal(t, ids[1], page.Messages[0].SenderID)
	require.Equal(t, "mcptestpeer", page.Messages[0].SenderUsername)
	require.Equal(t, "synthetic question", page.Messages[0].Text)
	mcpGatewayDenied(ctx, t, session, "messages_read", map[string]any{"room_id": blocked}, "local policy")
	mcpGatewayDenied(ctx, t, session, "messages_read", map[string]any{"room_id": outside}, "404")
	args := func(room, text string) map[string]any {
		return map[string]any{"room_id": room, "text": text, "idempotency_key": "synthetic-mcp-answer"}
	}
	mcpGatewayDenied(ctx, t, session, "message_send", args(blocked, "blocked"), "local policy")
	mcpGatewayDenied(ctx, t, session, "message_send", args(outside, "outside"), "404")
	first := mcpGatewayTool[agentmcp.SendOutput](ctx, t, session, "message_send", args(strings.ToUpper(allowed), "answer from MCP"))
	retry := mcpGatewayTool[agentmcp.SendOutput](ctx, t, session, "message_send", args("urn:uuid:"+allowed, "answer from MCP"))
	require.Equal(t, first, retry)
	require.Equal(t, ids[0], first.Message.SenderID)
	mcpGatewayDenied(ctx, t, session, "message_send", args(allowed, "different text"), "409")
	// Independent peer-side read proves one stored answer and no forbidden sends.
	code, history := call(t, http.MethodGet, endpoint(allowed), creds[1].access, "")
	require.Equal(t, http.StatusOK, code, history)
	require.Len(t, history["messages"], 2)
	stored := history["messages"].([]any)[0].(map[string]any)
	require.Equal(t, first.Message.ID, stored["message_id"])
	require.Equal(t, "answer from MCP", stored["text"])
	for _, room := range []string{blocked, outside} {
		code, history = call(t, http.MethodGet, endpoint(room), creds[2].access, "")
		require.Equal(t, http.StatusOK, code, history)
		require.Empty(t, history["messages"])
	}
	mcpGatewayReadOnlyWire(ctx, t, gateway.URL, allowed)
}
