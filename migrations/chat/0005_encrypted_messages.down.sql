DROP TRIGGER IF EXISTS messages_encryption_validation ON messages;
DROP FUNCTION IF EXISTS validate_message_encryption();
ALTER TABLE messages DROP COLUMN IF EXISTS encrypted_envelope;
