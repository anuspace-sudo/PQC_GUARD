# Copilot instructions

- Keep changes modular and consistent with the existing backend/frontend
  boundaries.
- Keep API handlers thin; put business logic in services.
- Read database credentials and service configuration from environment
  variables. Never commit secrets.
- Use Alembic for database schema changes. Never use `Base.metadata.create_all`
  during application startup.
- Keep PostgreSQL and Redis on the private Compose network; do not publish
  their ports.
- Treat Redis as an ephemeral cache. Never cache sensitive data or
  authorization decisions.
- Add focused tests for behavior introduced or fixed.
- Do not implement scanning, CBOM generation, vulnerability assessment, graph
  analysis, digital twins, simulation, migration, identity, or RBAC until the
  corresponding phase is approved.
