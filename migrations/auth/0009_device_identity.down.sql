DROP TABLE IF EXISTS device_enrollment_challenges;
DROP TRIGGER IF EXISTS devices_keep_identity ON devices;
DROP FUNCTION IF EXISTS devices_keep_identity();
DROP TABLE IF EXISTS devices;
