INSERT INTO users (username, password) VALUES ('admin', '$argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHQ$RdescudvJCsgt3ub');
INSERT INTO countries (code, name) VALUES ('PT', 'PT');
INSERT INTO users (username, city) VALUES ('lisboa', 'lisboa');
-- Two equal values, or a weak word, in a column that is not the password.
INSERT INTO users (username, nickname, password) VALUES ('ana', 'ana', '$2y$10$abcdefghijklmnopqrstuv');
INSERT INTO members (login, city, town, password_hash) VALUES ('ana', 'Porto', 'Porto', '$2y$abc');
INSERT INTO user_settings (user_id, password_policy, theme, default_theme) VALUES (1, 'strong', 'dark', 'dark');
INSERT INTO users (name, password, hint) VALUES ('ana', '$2y$10$abcdefghijklmnopqrstuv', 'password123');
