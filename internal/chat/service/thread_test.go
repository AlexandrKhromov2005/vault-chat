package service_test

import (
	"context"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/domain"
	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/service"
	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/service/mocks"
	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/validator"
)

type replyCall struct {
	room, actor, client, root, text string
	ids                             []string
}

type repliesCall struct {
	room, actor, root string
	position          int64
	after             bool
	limit             int
}

// threadRepository adds thread storage (ADR 0017) and reaction reads to the
// generated repository mock.
type threadRepository struct {
	*mocks.MockMessageRepository
	sends     []replyCall
	reads     []repliesCall
	root      *domain.Message
	rows      []*domain.Message
	reactions map[string]*domain.MessageReactions
	err       error
}

func (r *threadRepository) SendReply(_ context.Context, room, actor, client, root, text string, ids []string) (*domain.Message, error) {
	r.sends = append(r.sends, replyCall{room: room, actor: actor, client: client, root: root, text: text, ids: ids})
	if r.err != nil {
		return nil, r.err
	}
	return &domain.Message{ID: uuid.NewString(), RoomID: room, SenderID: actor, ClientID: client, ThreadRootID: root, Text: text, AttachmentIDs: ids}, nil
}

func (r *threadRepository) ListReplies(_ context.Context, room, actor, root string, before int64, limit int) (*domain.Message, []*domain.Message, error) {
	r.reads = append(r.reads, repliesCall{room: room, actor: actor, root: root, position: before, limit: limit})
	return r.root, r.rows, r.err
}

func (r *threadRepository) ListRepliesAfter(_ context.Context, room, actor, root string, after int64, limit int) (*domain.Message, []*domain.Message, error) {
	r.reads = append(r.reads, repliesCall{room: room, actor: actor, root: root, position: after, after: true, limit: limit})
	return r.root, r.rows, r.err
}

func (r *threadRepository) SetReaction(context.Context, string, string, string, domain.Reaction, bool) (*domain.MessageReactions, error) {
	panic("not used by threads")
}

func (r *threadRepository) MessageReactions(_ context.Context, _, _ string, _ []string) (map[string]*domain.MessageReactions, error) {
	return r.reactions, nil
}

type checkCall struct{ actor, room, file string }

// recordingChecker records the attachment checks a reply makes through Media.
type recordingChecker struct {
	calls []checkCall
	err   error
}

func (c *recordingChecker) CheckAttachment(_ context.Context, actor, room, file string) error {
	c.calls = append(c.calls, checkCall{actor, room, file})
	return c.err
}

func TestSendReply_CanonicalizesAndValidatesBeforeStorage(t *testing.T) {
	repo := &threadRepository{MockMessageRepository: mocks.NewMockMessageRepository(t)}
	svc := service.NewMessageService(repo)
	ctx := context.Background()
	actor, room, client, root := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	got, err := svc.SendReply(ctx, strings.ToUpper(actor.String()), "{"+room.String()+"}", client.URN(), root.URN(), " reply\n", nil)
	require.NoError(t, err)
	require.Equal(t, root.String(), got.ThreadRootID)
	require.Equal(t, []replyCall{{room: room.String(), actor: actor.String(), client: client.String(), root: root.String(), text: " reply\n"}}, repo.sends)

	for name, args := range map[string][4]string{
		"actor":   {"bad", room.String(), client.String(), root.String()},
		"room":    {actor.String(), "bad", client.String(), root.String()},
		"client":  {actor.String(), room.String(), "00000000-0000-0000-0000-000000000000", root.String()},
		"root":    {actor.String(), room.String(), client.String(), "00000000-0000-0000-0000-000000000000"},
		"no root": {actor.String(), room.String(), client.String(), ""},
	} {
		_, err := svc.SendReply(ctx, args[0], args[1], args[2], args[3], "x", nil)
		require.ErrorIs(t, err, validator.ErrInvalidID, name)
	}
	// Without attachments a reply needs visible text, as any message.
	for _, text := range []string{"", " \n\t", "a\x00b", "\xff", strings.Repeat("я", 4097)} {
		_, err := svc.SendReply(ctx, actor.String(), room.String(), client.String(), root.String(), text, nil)
		require.ErrorIs(t, err, validator.ErrInvalidText, "%q", text)
	}
	file := uuid.New()
	for name, ids := range map[string][]string{
		"too many":  {uuid.NewString(), uuid.NewString(), uuid.NewString(), uuid.NewString(), uuid.NewString(), uuid.NewString()},
		"duplicate": {file.String(), strings.ToUpper(file.String())},
		"invalid":   {"bad"},
	} {
		_, err := svc.SendReply(ctx, actor.String(), room.String(), client.String(), root.String(), "x", ids)
		require.ErrorIs(t, err, service.ErrInvalidAttachment, name)
	}
	// Files need Media to verify them.
	_, err = svc.SendReply(ctx, actor.String(), room.String(), client.String(), root.String(), "x", []string{file.String()})
	require.ErrorIs(t, err, service.ErrMediaUnavailable)
	require.Len(t, repo.sends, 1, "invalid input never reaches storage")

	repo.err = domain.ErrThreadRootIsReply
	_, err = svc.SendReply(ctx, actor.String(), room.String(), client.String(), root.String(), "x", nil)
	require.ErrorIs(t, err, domain.ErrThreadRootIsReply)
}

func TestSendReply_VerifiesAttachmentsThroughMedia(t *testing.T) {
	repo := &threadRepository{MockMessageRepository: mocks.NewMockMessageRepository(t)}
	check := &recordingChecker{}
	svc := service.NewMessageService(repo, service.WithAttachmentChecker(check))
	ctx := context.Background()
	actor, room, client, root, file := uuid.NewString(), uuid.NewString(), uuid.NewString(), uuid.NewString(), uuid.New()
	// A caption may be empty when files are attached.
	got, err := svc.SendReply(ctx, actor, room, client, root, "", []string{file.URN()})
	require.NoError(t, err)
	require.Equal(t, []string{file.String()}, got.AttachmentIDs)
	require.Equal(t, []checkCall{{actor, room, file.String()}}, check.calls)
	require.Equal(t, []replyCall{{room: room, actor: actor, client: client, root: root, ids: []string{file.String()}}}, repo.sends)

	_, err = svc.SendReply(ctx, actor, room, client, root, " ", []string{file.String()})
	require.ErrorIs(t, err, validator.ErrInvalidText, "a caption must still be valid text")
	check.err = service.ErrInvalidAttachment
	_, err = svc.SendReply(ctx, actor, room, client, root, "x", []string{file.String()})
	require.ErrorIs(t, err, service.ErrInvalidAttachment)
	require.Len(t, repo.sends, 1, "a refused file never reaches storage")
}

func TestThreadReplies_PagesBothWaysWithTheRoot(t *testing.T) {
	root := &domain.Message{ID: uuid.NewString(), Sequence: 2, ReplyCount: 3, LastReplySequence: 9}
	rows := []*domain.Message{{ID: uuid.NewString(), Sequence: 9}, {ID: uuid.NewString(), Sequence: 7}, {ID: uuid.NewString(), Sequence: 5}}
	repo := &threadRepository{MockMessageRepository: mocks.NewMockMessageRepository(t), root: root, rows: rows,
		reactions: map[string]*domain.MessageReactions{
			root.ID:    {MessageID: root.ID, Version: 2, Counts: []domain.ReactionCount{{Reaction: domain.Heart, Count: 1, Me: true}}},
			rows[0].ID: {MessageID: rows[0].ID, Version: 1, Counts: []domain.ReactionCount{{Reaction: domain.Fire, Count: 2}}},
		}}
	svc := service.NewMessageService(repo)
	ctx := context.Background()
	actor, room := uuid.New(), uuid.New()

	page, err := svc.ThreadReplies(ctx, actor.String(), room.String(), strings.ToUpper(root.ID), "", "", 2)
	require.NoError(t, err)
	require.Equal(t, root, page.Root)
	require.Equal(t, rows[:2], page.Messages)
	require.Equal(t, "7", page.NextCursor)
	require.Equal(t, int64(2), page.Root.ReactionsVersion, "the root carries its reactions")
	require.Equal(t, int64(1), page.Messages[0].ReactionsVersion, "replies carry their reactions")

	repo.rows = rows[2:]
	page, err = svc.ThreadReplies(ctx, actor.String(), room.String(), root.ID, "7", "", 2)
	require.NoError(t, err)
	require.Len(t, page.Messages, 1)
	require.Empty(t, page.NextCursor)
	repo.rows = nil
	page, err = svc.ThreadReplies(ctx, actor.String(), room.String(), root.ID, "", "0", 0)
	require.NoError(t, err)
	require.Empty(t, page.Messages)
	require.Equal(t, root, page.Root, "an empty thread still answers its root")
	require.Equal(t, []repliesCall{
		{room: room.String(), actor: actor.String(), root: root.ID, position: 0, limit: 3},
		{room: room.String(), actor: actor.String(), root: root.ID, position: 7, limit: 3},
		{room: room.String(), actor: actor.String(), root: root.ID, position: 0, after: true, limit: 51},
	}, repo.reads)

	for _, tc := range []struct {
		actor, room, root, cursor, after string
		limit                            int
		err                              error
	}{
		{"bad", room.String(), root.ID, "", "", 0, validator.ErrInvalidID},
		{actor.String(), "bad", root.ID, "", "", 0, validator.ErrInvalidID},
		{actor.String(), room.String(), "", "", "", 0, validator.ErrInvalidID},
		{actor.String(), room.String(), root.ID, "01", "", 0, validator.ErrInvalidCursor},
		{actor.String(), room.String(), root.ID, "", "-1", 0, validator.ErrInvalidCatchUp},
		{actor.String(), room.String(), root.ID, "5", "0", 0, service.ErrCatchUpWithCursor},
		{actor.String(), room.String(), root.ID, "", "", 101, service.ErrInvalidLimit},
		{actor.String(), room.String(), root.ID, "", "", -1, service.ErrInvalidLimit},
	} {
		_, err := svc.ThreadReplies(ctx, tc.actor, tc.room, tc.root, tc.cursor, tc.after, tc.limit)
		require.ErrorIs(t, err, tc.err, "%+v", tc)
	}
	require.Len(t, repo.reads, 3, "invalid input never reaches storage")

	repo.err = domain.ErrEncryptedThreadsUnsupported
	_, err = svc.ThreadReplies(ctx, actor.String(), room.String(), root.ID, "", "", 0)
	require.ErrorIs(t, err, domain.ErrEncryptedThreadsUnsupported)
}

func TestThreads_UnavailableWithoutThreadStorage(t *testing.T) {
	svc := service.NewMessageService(mocks.NewMockMessageRepository(t))
	ctx := context.Background()
	actor, room, client, root := uuid.NewString(), uuid.NewString(), uuid.NewString(), uuid.NewString()
	_, err := svc.SendReply(ctx, actor, room, client, root, "x", nil)
	require.ErrorIs(t, err, service.ErrThreadsUnavailable)
	_, err = svc.ThreadReplies(ctx, actor, room, root, "", "", 0)
	require.ErrorIs(t, err, service.ErrThreadsUnavailable)
}
