-- Only the isolated Compose database runs this on first initialization.
\getenv api_password API_DB_PASSWORD
CREATE ROLE raventrace LOGIN PASSWORD :'api_password';
ALTER DATABASE raventrace OWNER TO raventrace;
