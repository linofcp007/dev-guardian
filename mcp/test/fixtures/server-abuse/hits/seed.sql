CREATE TABLE users (id INT, username TEXT, password TEXT);
INSERT INTO users (id, username, password) VALUES (1, 'admin', 'admin'); -- BUG: server-seeded-weak-password-sql -- same as the name
INSERT INTO `app_users` (`login`, `password`) VALUES ('ana', 'password123'); -- BUG: server-seeded-weak-password-sql -- top of every list
INSERT INTO accounts (password, login) VALUES ('changeme', 'ana'); -- BUG: server-seeded-weak-password-sql -- the first column
INSERT INTO users (id, email, name, password) VALUES (1, 'ana@example.com', NOW(), 'qwerty1'); -- BUG: server-seeded-weak-password-sql -- the fourth
INSERT INTO users (id, email, name, city, user_password, active) VALUES (1, 'ana@example.com', 'robin', 'Porto', 'robin', 1); -- BUG: server-seeded-weak-password-sql -- the fifth, the name again
