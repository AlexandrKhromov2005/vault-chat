package repository

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"unicode"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/domain"
)

const searchStatementTimeout = "1500ms"

// ErrInvalidSearchQuery rejects repository-level prefix input without a lexeme.
var ErrInvalidSearchQuery = errors.New("chat: invalid search query")

// BuildPrefixTSQuery quotes each whitespace-separated term as a tsquery lexeme,
// marks it as a prefix and joins all terms with AND. Caller input never becomes
// raw tsquery syntax.
func BuildPrefixTSQuery(query string) (string, error) {
	terms := strings.Fields(query)
	if len(terms) == 0 || len(terms) > 8 {
		return "", ErrInvalidSearchQuery
	}
	parts := make([]string, 0, len(terms))
	for _, term := range terms {
		hasLexeme := false
		for _, r := range term {
			if unicode.IsLetter(r) || unicode.IsDigit(r) {
				hasLexeme = true
				break
			}
		}
		if !hasLexeme {
			return "", ErrInvalidSearchQuery
		}
		quoted := strings.ReplaceAll(term, "'", "''")
		parts = append(parts, "'"+quoted+"':*")
	}
	return strings.Join(parts, " & "), nil
}

// SearchMessages reads one newest-first page from a plain room. Membership,
// encryption mode and the page share one repeatable-read snapshot; membership
// and mode are checked before any message text is searched.
func (r *RoomRepository) SearchMessages(ctx context.Context, roomID, actorID, query string, mode domain.SearchMatchMode, before int64, limit int) ([]*domain.Message, error) {
	var tsquery string
	switch mode {
	case domain.SearchPrefix:
		var err error
		tsquery, err = BuildPrefixTSQuery(query)
		if err != nil {
			return nil, err
		}
	case domain.SearchPhrase:
	default:
		return nil, domain.ErrInvalidSearchMode
	}

	tx, err := r.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return nil, fmt.Errorf("begin message search: %w", searchContextError(ctx, err))
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `SELECT set_config('statement_timeout', $1, true)`, searchStatementTimeout); err != nil {
		return nil, fmt.Errorf("bound message search: %w", searchContextError(ctx, err))
	}

	var encryptionMode string
	err = tx.QueryRow(ctx, `SELECT r.encryption_mode FROM rooms r
 JOIN room_members rm ON rm.room_id=r.id AND rm.user_id=$2::uuid
 WHERE r.id=$1::uuid`, roomID, actorID).Scan(&encryptionMode)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, domain.ErrNotFound
		}
		return nil, fmt.Errorf("authorize message search: %w", searchContextError(ctx, err))
	}
	if domain.EncryptionMode(encryptionMode) != domain.Plain {
		return nil, domain.ErrEncryptedSearchUnsupported
	}

	// A tombstone has no text to match, but is excluded outright as well.
	pageQuery := `SELECT ` + messageColumns + ` FROM messages
 WHERE room_id=$1::uuid AND ($2::bigint=0 OR sequence<$2) AND deleted_at IS NULL
 AND to_tsvector('simple', text) @@ `
	var rows pgx.Rows
	if mode == domain.SearchPhrase {
		rows, err = tx.Query(ctx, pageQuery+`phraseto_tsquery('simple', $3)
 ORDER BY sequence DESC LIMIT $4`, roomID, before, query, limit)
	} else {
		rows, err = tx.Query(ctx, pageQuery+`to_tsquery('simple', $3)
 ORDER BY sequence DESC LIMIT $4`, roomID, before, tsquery, limit)
	}
	if err != nil {
		return nil, fmt.Errorf("query message search: %w", searchContextError(ctx, err))
	}
	defer rows.Close()
	messages := make([]*domain.Message, 0)
	for rows.Next() {
		message, err := scanMessage(rows)
		if err != nil {
			return nil, fmt.Errorf("scan message search: %w", searchContextError(ctx, err))
		}
		messages = append(messages, message)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read message search: %w", searchContextError(ctx, err))
	}
	return messages, nil
}

func searchContextError(ctx context.Context, err error) error {
	if ctxErr := ctx.Err(); ctxErr != nil {
		return ctxErr
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "57014" {
		return context.DeadlineExceeded
	}
	return err
}
