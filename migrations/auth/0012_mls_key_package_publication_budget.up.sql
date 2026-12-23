-- Rolling 24-hour publication budget indexes (ADR 0012; #199).
CREATE INDEX mls_key_packages_user_published_at
    ON mls_key_packages (user_id, published_at);
CREATE INDEX mls_key_packages_device_published_at
    ON mls_key_packages (user_id, device_id, published_at);
