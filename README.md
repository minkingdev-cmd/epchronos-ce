# EPChronos

**Time, organized. Plans, realized.**

EPChronos is an open-source, self-hosted Calendar, Planning, and Task Management platform built in Rust and derived from Stalwart's mature calendar and groupware architecture.

Designed as an independent, API-first business service, EPChronos aims to unify calendar management, long-term goals, short-term planning, task execution, and event-driven automation within a cohesive, multi-tenant platform.

## Core Capabilities

EPChronos is designed to provide:

- **Calendar Management** — Personal and shared calendars, recurring events, occurrence-level exceptions, timezone management, availability analysis, and conflict detection.
- **Planning and Goal Management** — Long-term goals, short-term plans, milestones, task decomposition, and progress tracking.
- **Task Management** — To-do lists, subtasks, priorities, dependencies, deadlines, completion tracking, and calendar-based time allocation.
- **Intelligent Scheduling** — Conflict-aware scheduling, priority-based planning, availability analysis, and integration with external timetabling systems.
- **Task Automation** — Automatic task generation based on calendar events, recurring plans, configurable rules, and business events.
- **Event-Driven Notifications** — Scheduled reminders, deadline notifications, calendar change events, and reliable integration with external messaging systems.
- **Multi-Tenant Architecture** — Independent tenants, organizations, groups, users, roles, permissions, and resource-level access control.
- **Federated Authentication** — Integration with external identity providers through standard authentication protocols, while maintaining autonomous authorization and resource management.
- **Open Integration** — API-first architecture with support for standard calendar protocols, webhooks, and Model Context Protocol (MCP) integration.

## Design Principles

- **Independent and Cohesive** — Operate as a standalone business service with complete ownership of its domain, data, and authorization.
- **Calendar-Native** — Treat events, recurring schedules, tasks, and plans as distinct but interconnected business entities.
- **Security by Design** — Enforce tenant isolation, least-privilege access, and consistent resource authorization.
- **Automation-Ready** — Enable reliable, deterministic automation without requiring AI for routine operations.
- **AI-Ready** — Provide structured capabilities that intelligent agents can consume through standard interfaces.
- **Extensible and Interoperable** — Integrate with existing identity providers, timetabling systems, messaging platforms, and intelligent agents without unnecessary infrastructure duplication.
- **Performance and Reliability** — Leverage Rust and proven calendar infrastructure to support efficient, scalable, and reliable operations.

## Vision

EPChronos bridges the gap between managing time and accomplishing goals.

Rather than treating calendars, plans, and tasks as isolated tools, EPChronos aims to connect them into a unified lifecycle: from intention and planning to scheduling, execution, progress tracking, and feedback.

It is designed to serve individuals, educational institutions, teams, enterprises, and intelligent agent ecosystems.

## Project Status

EPChronos is under active development. The capabilities described above represent its intended architecture and development roadmap.

## Acknowledgements

EPChronos is derived from [Stalwart](https://github.com/stalwartlabs/stalwart) and builds upon its open-source calendar, groupware, and infrastructure foundations.

All applicable upstream copyright notices and licensing obligations are retained.

## License

GNU Affero General Public License v3.0 (AGPL-3.0), subject to the applicable licensing terms of upstream components.
