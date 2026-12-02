---
name: pos-gateway
description: Use when editing the POS Harmoni gateway repo, adding or changing Spring Cloud Gateway routes, CORS, JWT/header propagation, identity headers, or debugging client requests into authentication, menu, order, customer, AI, or MCP services.
---

# POS Gateway

## Role

Single entry point for POS Harmoni clients. Routes `/api/v1/**` and selected `/internal/**` paths to
backend services, handles CORS, parses bearer JWTs, and forwards caller identity/scope headers.
The gateway owns no business data and must not contain business rules.

Pair with `pos-platform` when a change crosses service boundaries.

## Key files

- `src/main/resources/application.yml` — route table, management endpoints, gateway settings.
- `src/main/resources/application-dev.yml` / `application.yml.example` — environment examples.
- `src/main/java/com/harmoni/gateway/config/Security.java` — JWT parsing, `HeaderAddingRequestWrapper`, CORS.
- `README.md` — current route map and security notes.

## Build and run

```bash
./mvnw test
./mvnw spring-boot:run -Dspring-boot.run.profiles=dev
curl http://localhost:8080/actuator/health
```

## Workflows

### Add or change a route

1. Add the path predicate and downstream URI in `application.yml`.
2. Keep the route id and path grouping consistent with the existing naming.
3. Confirm the owning service exposes that exact path.
4. Check whether clients use the path through the gateway and update their docs/config if needed.
5. Verify an unauthenticated and authenticated request as appropriate.

### Change identity propagation

1. Inspect `Security.java` and the `HeaderAddingRequestWrapper`.
2. Keep header names stable: `X-Username`, `X-User-Id`, `X-Roles`, `X-Permissions`, `X-Scopes`.
3. Update affected downstream READMEs/tests if the contract changes.
4. Never log or expose tokens or secrets.

## Invariants

- Gateway is Spring Cloud Gateway **WebMVC**, not the reactive gateway.
- No database, no repositories, no domain services.
- Route paths are external contracts; changing them requires client and service coordination.
- Downstream services enforce RBAC and data scope; the gateway forwards the identity.
- CORS and exposed headers are security-sensitive.

## Pitfalls

- `application.yml` contains sensitive configuration. Never copy secrets into skills, docs, or logs.
- A route may exist in code but be missing from config, or vice versa.
- Do not add fallback business behavior in the gateway.
- Validate the route against the actual controller path, not the client's intended URL.

## Verification

- `./mvnw test`
- Start the gateway and call `/actuator/health`.
- Exercise one route per affected downstream service with a real or test token.
- Check that downstream receives the expected identity headers.
