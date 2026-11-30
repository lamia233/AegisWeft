# Deployment guide (not production-ready)

`docker-compose.yml` builds the API and a static UI for local container use (bound to 127.0.0.1). It was written but
not executed on the development PC (Docker not installed).

Before any non-local deployment: set `AEGIS_ENV=production` and a strong `AEGIS_SECRET_KEY`; use PostgreSQL; put the
API behind a TLS reverse proxy; replace the in-process rate limiter with Redis; restrict CORS; back up the database;
keep Cowrie sensors on isolated networks. Public exposure requires a separate security review.
