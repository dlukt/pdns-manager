# PDNS Manager 1.0 roadmap and project assessment

Assessment as of December 26, 2026, based on [GitHub default branch commit `d7e56b6`](https://github.com/dlukt/pdns-manager/commit/d7e56b6ed258174e2cf5c151549d827436571d9e). The plan accounts for the development environment and the updated PowerDNS configuration. GitHub listed two closed issues at the time of the assessment. [Issues](https://github.com/dlukt/pdns-manager/issues)

## Proposed scope for 1.0

PDNS Manager is an internal web application for a small DNS team. An administrator sets up the application and its users. Operators find zones and maintain DNS records. The application records DNS changes in an audit log. The reference deployment uses one app instance behind an HTTPS reverse proxy, PostgreSQL, SMTP, and a configured PowerDNS Authoritative API endpoint. Required integration coverage includes PowerDNS 5.1 with the PostgreSQL backend and Native zones.

Version 1.0 proposes two roles, Admin and Operator, with access to the same set of zones. Admins manage users, connection settings, and zones. Operators search for and maintain records. M2 determines whether primary and secondary zones are ready for release. Multi-tenancy, per-zone permissions, multiple independent PowerDNS endpoints, DNSSEC management, and zone import are possible additions after 1.0.

## Current implementation

| Area | Implemented | Remaining work |
|---|---|---|
| Accounts and profile | Registration, email verification, login, logout, and password reset. Users can change their name, password, and email address. | Admin setup, user management, roles, session hardening, and complete email workflows. Account deletion currently exists as a service method. [Auth service](https://github.com/dlukt/pdns-manager/blob/d7e56b6/auth/auth.go) · [Routes](https://github.com/dlukt/pdns-manager/blob/d7e56b6/web/web.go#L157) |
| PowerDNS connection | Startup configuration through flags and environment variables. The UI stores the URL and API key together in PostgreSQL and applies them at runtime. Stored values take precedence on restart. | Restrict access to settings, define how secrets are managed, verify connections safely, and present clear errors. [Startup](https://github.com/dlukt/pdns-manager/blob/d7e56b6/cmd/start.go#L33) · [Settings](https://github.com/dlukt/pdns-manager/blob/d7e56b6/web/web.go#L1495) |
| Zones and search | Select a server, list zones, create zones, and delete zones. Search queries the selected server. | Fully provision Native zones, verify the available zone types, clarify partial matching, and link results to their zones. Editing settings on existing zones still needs a UI. [Zone creation](https://github.com/dlukt/pdns-manager/blob/d7e56b6/web/web.go#L1184) · [Search](https://github.com/dlukt/pdns-manager/blob/d7e56b6/web/web.go#L482) |
| Records | View RRsets, add and edit records, and delete individual records or entire RRsets. TTL and basic validation by record type are available. | Merge RRset changes reliably, preserve TTL when editing individual records, strengthen name and value validation, and protect the SOA and apex NS records. [Record handlers](https://github.com/dlukt/pdns-manager/blob/d7e56b6/web/web.go#L634) |
| Development and operations | Go binary with embedded templates and CSS. README, Makefile, and a development Compose stack for PostgreSQL, PowerDNS, and Mailpit. Tests cover the HTTP client, handlers, and profile workflows. | CI, automated integration tests, versioned app migrations, production packaging, and documented upgrade and recovery procedures. [README](https://github.com/dlukt/pdns-manager/blob/d7e56b6/README.md) · [Development Compose file](https://github.com/dlukt/pdns-manager/blob/d7e56b6/docker-compose.dev.yml) · [Installation issue #31](https://github.com/dlukt/pdns-manager/issues/31) |

### Verified on the assessed commit

- The Go build, `go vet ./...`, coverage tests, `go test -race -count=1 ./...`, and Compose configuration validation all passed. Statement coverage was 55.3% for `pdns` and 42.2% for `web`. `npm ci` and the CSS build also passed in the test checkout. Rebuilding changed the committed stylesheet.
- An isolated test with PowerDNS 5.1.8 (`gpgsql`) and PostgreSQL 18.7 verified registration, manual email confirmation and password reset through the log mailer, login, immediate activation of server settings, Native zone creation and deletion, and record creation, editing, and deletion. The test also verified A record changes with `dig`. SMTP delivery through Mailpit, browser behavior, and primary/secondary transfers remain to be verified.
- PowerDNS rejected `unnormalized.test` during zone creation. Creating `audit.test.` generated an SOA record. The apex NS records were missing. The UI search found the test A records with `*web*`. Queries for `web` and `web.audit.test.` returned no results in the test setup. [PowerDNS zones API](https://doc.powerdns.com/authoritative/http-api/zone.html) · [PowerDNS search API](https://doc.powerdns.com/authoritative/http-api/search.html)
- `govulncheck ./...` reported a finding for `golang.org/x/text@v0.40.0` on the assessed commit. The advisory lists `v0.41.0` as the first fixed version. [GO-2026-6629](https://pkg.go.dev/vuln/GO-2026-6629)

## Milestones and tasks

M1 and M2 provide the functionality covered by the system tests in M3. M4 depends on acceptance of M1 through M3. Task IDs can be used as references in individual issues.

### M1 · Secure access, accounts, and secrets

The current middleware checks whether a session exists on DNS and settings routes. Anyone who registers and verifies their email can use the same DNS and settings functions as existing users. The settings form exposes the stored API key in its HTML. [Login middleware](https://github.com/dlukt/pdns-manager/blob/d7e56b6/web/web.go#L190) · [Server settings form](https://github.com/dlukt/pdns-manager/blob/d7e56b6/web/templates/settings/server.html#L15)

- [ ] **M1-01 · Admin setup and roles.** Create the initial admin through the CLI during setup. Let admins invite and deactivate operators. Disable public registration by default and enforce role checks on every protected route. Migrate existing accounts without automatically granting admin privileges.
- [ ] **M1-02 · PowerDNS configuration and API key.** Restrict changes to approved endpoints to admins. Make the API key write-only in the UI and show whether a key is configured. Define secret sources and their precedence, migrate the existing key, and document key rotation. Retain the active configuration if URL validation or the connection check fails. Apply URL and key changes together. Test restrictions on internal destinations and redirects.
- [ ] **M1-03 · Sessions and forms.** Add session expiration and revocation, secure cookie attributes for HTTPS, logout via POST, and CSRF protection for browser-based changes. Invalidate existing sessions when an account is deactivated or its password is reset.
- [ ] **M1-04 · Account email and recovery.** Build clickable links from a configured public base URL. Reject expired or used tokens, allow users to resend verification emails, and make delivery failures recoverable. Apply consistent password rules, rate-limit login and reset requests, and use neutral reset responses. Apply an email address change after verifying the new address.
- [ ] **M1-05 · Update Go dependencies.** Fix the reported finding, update the Go toolchain requirements as needed, and rerun tests and `govulncheck`.

**Acceptance criteria.** Operators can maintain DNS records. Direct requests to admin routes from operator sessions are denied. Initial admin setup is reproducible. Settings responses keep the API key private. Tests cover session expiry, account deactivation, CSRF, email verification, and password reset.

### M2 · Make core DNS workflows reliable

- [ ] **M2-01 · Zone creation and zone types.** Canonicalize zone names and provide clear validation errors. Accept nameservers when creating Native zones or use documented defaults. Verify SOA and apex NS records through both the API and DNS. Include primary and secondary zones in 1.0 only after testing setup and transfers on the target stack. Expose the supported zone types in the UI. [Zones API](https://doc.powerdns.com/authoritative/http-api/zone.html)
- [ ] **M2-02 · RRset operations and validation.** Cover zone apex names, wildcards, fully qualified names, out-of-zone names, and reverse zones. Treat TTL as an RRset property and preserve it when adding a record to an existing set. Detect duplicate values regardless of order and verify the JSON sent to PowerDNS for each operation. Protect the SOA and last apex NS record from accidental deletion. Test core cases for A, AAAA, CNAME, MX, TXT, NS, PTR, and SRV against a real PowerDNS instance. [RRset API](https://doc.powerdns.com/authoritative/http-api/zone.html#rrset)
- [ ] **M2-03 · Concurrent changes.** Coordinate writes through the app per zone. Detect stale form submissions and report conflicts before they overwrite newer changes. Test two concurrent edits through the app and document what happens when records are changed directly outside the app.
- [ ] **M2-04 · Search and navigation.** Treat plain input as a partial search, preserve explicit wildcard syntax, enforce a result limit, and use the zone ID returned by the API to link each result to its zone. Show useful feedback when the API fails. [Search API](https://doc.powerdns.com/authoritative/http-api/search.html)
- [ ] **M2-05 · Audit logging and deletions.** Record the timestamp, user, target, action, and outcome for DNS and configuration changes. Exclude secrets from audit entries. Clearly identify the zone or RRset in deletion confirmations. Test API failures and timeouts.

**Acceptance criteria.** Users can fully provision a Native zone through the UI and find and maintain its records. `dig` confirms the expected DNS answers. Concurrent edits through the app preserve changes or report a conflict. The audit log identifies who performed a deletion.

### M3 · Reproduce builds and run system tests

- [ ] **M3-01 · CI and build assets.** Choose one Node package manager and its lockfile for the build. Document Go and Node versions. Run the build, CSS generation, `go test -race`, `go vet`, and vulnerability scanning in CI. Produce the release artifact through CI.
- [ ] **M3-02 · End-to-end tests.** Use the existing development stack as the reference. Exercise the real application routes against PostgreSQL, PowerDNS, and Mailpit. Cover initial admin setup, roles, email links, persisted settings after restart, search, and DNS writes. Verify DNS independently with `dig` and add at least one browser smoke test for the main forms.
- [ ] **M3-03 · App migrations, backup, and restore.** Add versioned migrations and document the process for new and existing installations. Rehearse backing up and restoring both application and PowerDNS data and recovering from a failed upgrade in the test environment.

**Acceptance criteria.** A fresh checkout builds reproducibly. CI verifies the supported services, and the tested upgrade path preserves users, settings, and DNS data.

### M4 · Ship a production-ready 1.0

- [ ] **M4-01 · Installation and operations.** Provide a versioned OCI image and a minimal production deployment example. Add a configurable listen address, health and readiness checks, HTTP timeouts, graceful shutdown, and useful logs. Document the HTTPS proxy, SMTP, network access to PowerDNS, secret sources, upgrades, and restoration.
- [ ] **M4-02 · Release candidate and sign-off.** Follow the operations guide on a fresh staging deployment with test zones. Verify initial setup, restart and recovery, role enforcement, DNS workflows, and restoration. Then publish `v1.0.0` with the image, release notes, supported versions, and installation instructions.

**Acceptance criteria.** A second person can follow the guide to install the published package, provision and maintain a test zone, upgrade the application, and restore its data from a backup.
