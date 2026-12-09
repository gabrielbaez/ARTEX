-- Private chats (fork migration series 9001+, epic gabrielbaez/ARTEX#1, phase P6b).
--
-- A chat belongs to the person who created it. conversations.created_by_user_id is that
-- person; a chat from before this migration, one an agent trigger created, or one whose
-- owner was deleted has none. It is never guessed: such
-- a chat is "unowned", seen and managed by admins only (docs/ROLES.md).
--
-- conversation_activities.sender_user_id says who sent each human message of a chat. Agent
-- steps and rows from before this migration have none.
--
-- chat_view_marks backs the audit event chat.viewed: an admin who opens a chat they do not
-- own is written to the identity audit log once per session and chat. The row is inserted
-- (ON CONFLICT DO NOTHING) in the same transaction as the event, so parallel reads of one
-- chat in one session write one event, and a read whose event could not be written leaves no
-- mark. A mark goes with its session or its chat.
--
-- A user is disabled, not deleted; if one is deleted anyway the references become NULL and
-- the chat stays (an admin sees it as unowned).
--
-- intercept_pending.from_chat remembers that an approval request came from a chat, because
-- deleting the chat sets conversation_id to NULL and the request outlives it. Its transcript
-- fields (the message, the context, the judge's input and output) stay the chat's: the server
-- shows them to nobody but admins once the chat is gone. Rows from before this migration are
-- marked when they name a chat, or name neither a chat nor a task (a chat that was deleted
-- before this migration). A deleted chat's request that also names a task cannot be told apart
-- from a task request and stays unmarked.
--
-- The two columns are also created by schema.sql, which runs before any migration and before
-- users exists; this file adds the references. Idempotent: ADD COLUMN IF NOT EXISTS, each
-- named constraint is dropped and added again, CREATE ... IF NOT EXISTS.

ALTER TABLE conversations ADD COLUMN IF NOT EXISTS created_by_user_id BIGINT;
ALTER TABLE conversations DROP CONSTRAINT IF EXISTS conversations_created_by_user_id_fkey;
ALTER TABLE conversations ADD CONSTRAINT conversations_created_by_user_id_fkey
    FOREIGN KEY (created_by_user_id) REFERENCES users(id) ON DELETE SET NULL;
CREATE INDEX IF NOT EXISTS idx_conversations_owner ON conversations(created_by_user_id);

ALTER TABLE conversation_activities ADD COLUMN IF NOT EXISTS sender_user_id BIGINT;
ALTER TABLE conversation_activities DROP CONSTRAINT IF EXISTS conversation_activities_sender_user_id_fkey;
ALTER TABLE conversation_activities ADD CONSTRAINT conversation_activities_sender_user_id_fkey
    FOREIGN KEY (sender_user_id) REFERENCES users(id) ON DELETE SET NULL;
-- Deleting a user finds the rows that name them without reading the whole table.
CREATE INDEX IF NOT EXISTS idx_conv_act_sender ON conversation_activities(sender_user_id)
    WHERE sender_user_id IS NOT NULL;

ALTER TABLE intercept_pending ADD COLUMN IF NOT EXISTS from_chat BOOLEAN NOT NULL DEFAULT false;
UPDATE intercept_pending SET from_chat = true
    WHERE NOT from_chat AND (conversation_id IS NOT NULL OR task_id IS NULL);

CREATE TABLE IF NOT EXISTS chat_view_marks (
    session_id      TEXT   NOT NULL REFERENCES user_sessions(id) ON DELETE CASCADE,
    conversation_id BIGINT NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
    at              TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (session_id, conversation_id)
);
CREATE INDEX IF NOT EXISTS idx_chat_view_marks_conversation ON chat_view_marks(conversation_id);
