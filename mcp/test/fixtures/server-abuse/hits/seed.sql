CREATE TABLE users (id INT, username TEXT, password TEXT);
INSERT INTO users (id, username, password) VALUES (1, 'admin', 'admin'); -- BUG: server-seeded-weak-password-sql -- same as the name
INSERT INTO `app_users` (`login`, `password`) VALUES ('ana', 'password123'); -- BUG: server-seeded-weak-password-sql -- top of every list
