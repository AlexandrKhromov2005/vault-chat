package agentconnector

import (
	"regexp"

	"github.com/google/uuid"
)

var validUsername = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_-]{0,31}$`)

// Mentioned reports whether text contains the exact username as a mention.
func Mentioned(text, username string) bool {
	if !validUsername.MatchString(username) {
		return false
	}
	pattern := regexp.MustCompile(`(?i)(^|[^a-z0-9_@-])@` + regexp.QuoteMeta(username) + `($|[^a-z0-9_-])`)
	return pattern.MatchString(text)
}

// ResponseClientID makes Chat retries of one agent response idempotent.
func ResponseClientID(agentID, messageID string) string {
	return uuid.NewSHA1(uuid.NameSpaceOID, []byte("vault-agent-response-v1\x00"+agentID+"\x00"+messageID)).String()
}
