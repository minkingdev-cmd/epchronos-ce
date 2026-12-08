# EPChronos Community Edition

**Professional Calendar Infrastructure for Modern Applications**

EPChronos Community Edition (CE) is an open-source, self-hosted, multi-tenant calendar server built in Rust and derived from [Stalwart](https://github.com/stalwartlabs/stalwart).

EPChronos CE aims to provide a focused, reliable, secure, and standards-based foundation for calendar management, time availability, recurring events, resource scheduling, and event-driven notifications.

Designed as an independent calendar infrastructure service, EPChronos CE enables applications and organizations to build sophisticated scheduling experiences without implementing complex calendar engines from scratch.

## Vision

Time is a fundamental resource in every organization.

EPChronos CE provides the infrastructure required to manage time accurately, securely, and consistently across individuals, teams, organizations, and applications.

Its mission is to deliver a professional calendar platform that is:

- Open and transparent.
- Secure and multi-tenant by design.
- Standards-based and interoperable.
- Reliable and scalable.
- Independent of application-specific business logic.
- Accessible through well-defined public interfaces.

## Core Capabilities

### Calendar Management

- Personal calendars.
- Shared calendars.
- Organization and group calendars.
- Resource calendars.
- Multiple calendars per account.
- Calendar subscriptions.
- Calendar visibility and access control.
- Calendar aggregation.
- Calendar preferences and default settings.

### Event Management

- Single and recurring events.
- All-day events.
- Event participants and resources.
- Event locations and descriptions.
- Event status and availability.
- Timezone-aware scheduling.
- Recurrence rules and exceptions.
- Individual occurrence modifications.
- Recurring series modifications.
- Event cancellation and rescheduling.
- External event identifiers and metadata.
- Calendar event synchronization.

### Availability and Conflict Detection

- Free/busy queries.
- Availability analysis.
- Working-hour management.
- Time interval calculations.
- Recurring event expansion.
- Cross-calendar conflict detection.
- Batch conflict evaluation.
- Resource availability queries.
- Configurable scheduling constraints.
- Explicit handling of incomplete or uncertain availability information.

### Standard Task Support

EPChronos CE aims to preserve and expose the standard calendar task capabilities available through its upstream calendar foundations.

These include:

- iCalendar VTODO.
- JSCalendar Task representations.
- Task status and completion information.
- Task deadlines.
- Standard task relationships.
- Recurring tasks.
- Task reminders.

Application-specific goal management, advanced planning, and business task automation are outside the scope of the Community Edition.

### Multi-Tenancy

EPChronos CE is designed to support independently managed tenants within a shared platform.

Planned capabilities include:

- Tenant lifecycle management.
- Tenant-scoped resources.
- Multi-tenant user memberships.
- Tenant administration.
- Organization and group management.
- Tenant-level configuration.
- Resource quotas.
- Strict cross-tenant access isolation.
- Tenant-scoped audit records.

The multi-tenancy implementation is independently developed using legally reusable open-source components.

### Authentication

EPChronos CE authenticates users and services through any standards-compliant OAuth 2.0 / OpenID Connect provider configured by the operator. One deployment trusts one issuer; an optional tenant claim maps each token to a tenant domain configured in CE.

Authentication establishes user and service identity, while all business authorization remains under the control of EPChronos CE.

The authentication architecture includes:

- External access token validation.
- Trusted issuer verification.
- Audience and expiration validation.
- Stable external identity mapping.
- Local account management.
- User and service authentication.
- Account lifecycle enforcement.

EPChronos CE does not depend on external business authorization decisions.

### Authorization

EPChronos CE maintains its own authorization infrastructure.

The authorization model combines:

- Tenant isolation.
- Role-based access control (RBAC).
- Resource-level access control lists (ACLs).
- Organization and group membership.
- Service account permissions.
- Least-privilege access.
- Security and administrative audit records.

Authorization is enforced consistently across supported APIs, protocols, background jobs, and resource operations.

### Reminders and Notifications

- Event-based reminders.
- Absolute and relative reminder times.
- Multiple reminders per event.
- Calendar-level default reminders.
- User-specific reminder preferences.
- Persistent reminder scheduling.
- Reminder cancellation and rescheduling.
- Reliable background execution.
- Failure recovery and retry mechanisms.
- Standard business event publication.

EPChronos CE focuses on determining when calendar-related events and reminders should be triggered.

External message delivery systems can consume these events through documented integration interfaces.

### Batch Operations

EPChronos CE is designed to support efficient large-scale calendar operations.

Planned capabilities include:

- Batch event creation.
- Batch event updates.
- Batch event cancellation.
- Batch conflict detection.
- Operation validation and dry runs.
- Idempotent requests.
- Revision-aware updates.
- Concurrency-safe mutations.
- Explicit operation results.
- Reliable import and synchronization primitives.

### Standards and APIs

EPChronos CE builds upon established calendar standards and protocols, including:

- iCalendar.
- CalDAV.
- JSCalendar.
- JMAP calendar capabilities.
- OAuth 2.0.
- OpenID Connect.

Documented business APIs and event interfaces enable independent applications to integrate with EPChronos CE without depending on its internal implementation or storage model.

## Architecture

EPChronos CE follows a modular, API-first architecture.

| Domain | Responsibility |
|---|---|
| Identity | External authentication and local identity mapping |
| Tenancy | Tenant management and isolation |
| Authorization | Roles, permissions, and resource access |
| Calendar | Calendar and event management |
| Recurrence | Recurring events and occurrence processing |
| Availability | Free/busy and time conflict evaluation |
| Standard Tasks | Calendar-native task representations |
| Reminders | Persistent reminder scheduling |
| Events | Business event publication |
| Storage | Durable persistence and consistency |
| API | Standards-based and documented service interfaces |
| Administration | Configuration, monitoring, and audit |

All core calendar capabilities are designed to operate independently of external commercial extensions.

## Design Principles

### Calendar-Native

Calendar events, recurring occurrences, availability, and reminders are first-class domain concepts.

Calendar semantics are not simulated using generic background execution tasks.

### Independent Authorization

Authentication is delegated to an operator-configured OAuth 2.0 / OpenID Connect provider.

Tenant management, authorization, membership, and resource permissions remain under the control of EPChronos CE.

### Standards First

Established calendar standards and proven upstream implementations are preferred over custom protocols and unnecessary reinvention.

### Security by Design

Tenant isolation, resource authorization, input validation, and least-privilege access are foundational requirements.

### API First

Core capabilities are exposed through documented interfaces rather than being restricted to a particular user interface.

### Reliability

Calendar mutations, reminders, background jobs, and event publication must provide explicit consistency and recovery guarantees.

### Independent Operation

EPChronos CE is a standalone calendar infrastructure service.

It does not require EPChronos Enterprise Edition, an AI agent platform, or an application-specific business service to perform its core functions.

### Upstream Reuse

EPChronos CE prioritizes the reuse of mature Stalwart calendar infrastructure.

Existing calendar algorithms, protocol implementations, storage mechanisms, and background execution capabilities are preserved wherever practical.

New implementations are introduced only where confirmed product requirements cannot be satisfied by existing capabilities.

## Scope

EPChronos CE is intentionally focused on professional calendar infrastructure.

Its responsibilities include:

- Calendar and event management.
- Standard calendar task support.
- Multi-tenant identity and authorization.
- Calendar availability and conflict detection.
- Recurrence and occurrence processing.
- Reminder scheduling.
- General-purpose calendar APIs and event interfaces.

Application-specific planning, advanced business task management, educational integrations, and intelligent agent orchestration are outside the Community Edition's scope.

## Project Status

EPChronos CE is currently under development.

The project begins with Stalwart's established open-source calendar infrastructure and is progressively evolving into an independent, calendar-focused platform.

The capabilities described in this document represent the intended product scope and development roadmap. They should not be interpreted as a declaration that every feature has already been implemented, released, or production-validated.

What v0.1 actually implements, and how each part is verified, is defined by the calendar contract: [docs/contracts/calendar-v0.1.md](docs/contracts/calendar-v0.1.md) (section 15 lists the acceptance status, accepted limitations and evidence gaps). In particular, v0.1 performs no write-time conflict detection itself: it provides availability queries and conditional writes on which an integrating client builds its conflict policy (contract sections 7 and 9). v0.1 supports single-node deployments only.

## Development Roadmap

- [ ] Establish and verify the upstream baseline.
- [ ] Complete source and dependency license review.
- [ ] Establish a dedicated calendar product profile.
- [ ] Establish independent build and regression test infrastructure.
- [ ] Integrate standard OAuth 2.0 / OpenID Connect authentication.
- [ ] Implement autonomous multi-tenancy.
- [ ] Extend tenant-aware authorization and resource ACLs.
- [ ] Validate inherited calendar capabilities.
- [ ] Validate standard VTODO and JSCalendar task support.
- [ ] Extend availability and conflict detection.
- [ ] Implement general-purpose batch calendar operations.
- [ ] Establish reliable reminder and event delivery interfaces.
- [ ] Publish versioned API contracts.
- [ ] Complete security, performance, and recovery validation.
- [ ] Release the first stable Community Edition.

## Relationship with EPChronos Enterprise Edition

EPChronos Community Edition provides the open-source calendar infrastructure foundation.

EPChronos Enterprise Edition is a separately developed business application that can consume EPChronos CE through documented public APIs and event interfaces.

The Community Edition remains independently buildable, deployable, and usable without the Enterprise Edition.

The two programs maintain separate source code, dependencies, build processes, release lifecycles, and licensing boundaries.

## Upstream Project

EPChronos CE is derived from [Stalwart](https://github.com/stalwartlabs/stalwart).

The project acknowledges the work of Stalwart Labs and its contributors, whose calendar, protocol, storage, and infrastructure implementations form the foundation of EPChronos CE.

Upstream attribution, copyright notices, and applicable license requirements are preserved.

## Contributing

Contributions that improve calendar functionality, security, interoperability, reliability, performance, documentation, and test coverage are welcome.

Project-specific contribution guidelines will be established as development progresses.

Contributions must respect applicable licensing requirements and must not incorporate third-party proprietary code without authorization.

Contributions to EPChronos CE are independent of contributions to the upstream Stalwart project.

## License

EPChronos CE is developed under the GNU Affero General Public License, version 3 (AGPL-3.0), for its applicable open-source components and modifications.

The upstream repository contains components governed by different licensing terms. All applicable copyright notices, SPDX identifiers, and license requirements must be respected.

Stalwart proprietary Enterprise components are not included in the intended EPChronos CE Community build and distribution unless separately authorized.

EPChronos CE's independently developed multi-tenancy and calendar extensions do not rely on unauthorized use of Stalwart proprietary Enterprise implementations.

Corresponding source code for distributed and deployed modified AGPL-covered versions will be made available in accordance with the applicable license requirements.

See the repository's license files for further information.

## Acknowledgements

- [Stalwart](https://github.com/stalwartlabs/stalwart)
- The Rust open-source ecosystem.
- The developers and contributors behind open calendar standards and interoperable scheduling infrastructure.

---

**EPChronos Community Edition — Open infrastructure for managing time.**
