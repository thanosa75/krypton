<img src="press-kit/logos/krypton-app-icon.svg" alt="" width="96" height="96">

# Krypton

Krypton is a planned password vault for a home, an office or any other group. Passwords sync between the members' own devices,
directly or through a relay that carries only encrypted data. The first release is for Mac (Apple Silicon) and Windows. iPhone and iPad follow.

**Status: in design.** The plan is a draft, the screen design is approved, and no application code exists yet. A Go module for the sync packages exists. Its package `peer` creates, stores and loads the keys of a device, makes joining codes and invitations, creates groups, keeps the relay list and the signed list of members and devices, and opens encrypted sessions between two known devices, which need the group key on both sides, exchange the member list and compare their clocks; no joining yet. The package `replica` has no code yet. No release date is set.

## Contents

| Folder | Content |
|---|---|
| [doc](doc/README.md) | Plan, requirements, decisions, screens, walkthrough, open gaps, diagrams and user stories |
| [press-kit](press-kit/README.md) | Logos, app icons, colours, rules for using the logo and facts for the press |
| [site](site/index.html) | One-page landing page, not published |
| [sync](#go-module) | Go module with the packages `peer` (keys of a device, joining codes, invitations, creation of a group, relay list, signed list of members and devices, and encrypted sessions between two known devices, which need the group key on both sides, exchange the member list and compare their clocks; no joining yet) and `replica` (no code yet) |
| `dev` | Checks that run before each push and in CI |

Start with these documents:

- [Plan](doc/README.md): scope, architecture, security design, phases and risks.
- [Walkthrough](doc/WALKTHROUGH.md): what happens when a group is created, a person joins, devices sync and a member leaves.
- [Decisions](doc/DECISIONS.md): what is settled, what is assumed, and the actions for the owner.
- [Security bulletin](doc/SECURITY-BULLETIN.md): security design, protocols, limits and questions for an external reviewer.
- [User stories](doc/stories/README.md): 132 stories for the first release, with their dependencies.

The stories are tracked as [issues](https://github.com/thanosa75/krypton/issues) on the [project board](https://github.com/users/thanosa75/projects/1).

## Planned features

- Several separate groups in one app, each with its own members, vaults, master password, recovery kit and backup.
- Full use offline, with sync between devices on the same or on different networks. No account is needed.
- Both values kept when two people change the same password at the same time.
- Time-based one-time codes stored with a password.
- Replacement of the keys when a person is removed, with a list of the passwords that person could read.
- Hybrid post-quantum key exchange (X25519 with ML-KEM-768) and post-quantum signatures (ML-DSA-65).

[REQUIREMENTS.md](doc/REQUIREMENTS.md) has the complete list and the items outside both releases.

## Landing page

The page is static HTML and CSS. It has no build step and no scripts, and it loads nothing from other sites. To view it, run this command in this folder
and open <http://localhost:8000>:

```sh
python3 -m http.server 8000 --bind 127.0.0.1 --directory site
```

Before the page is published, the name Krypton must be checked for trademarks, app stores and domains ([DECISIONS.md](doc/DECISIONS.md), section 2, action 3).

## Go module

The directory `sync/` holds the Go module `github.com/thanosa75/krypton/sync`. Other programs can use it without the app.

| Package | Purpose | State |
|---|---|---|
| `peer` | Device identity, joining and encrypted sessions between devices | Error type, settings, relay list (built-in copy, refresh, another address for each group), keys of a device, creation of a group, joining code, invitation and signed member list; encrypted sessions between two known devices, which need the group key on both sides, exchange the member list and compare their clocks; no joining yet |
| `replica` | Sync of signed records among enrolled devices | Only the package description |

Import a package by its path, for example `github.com/thanosa75/krypton/sync/peer`. No version is published yet (KR-064).
Go 1.27.5 or later is needed.

Run `make ci` in the root of the repository to run its checks: tidy `go.mod`, format, vet, lint, known vulnerabilities, forbidden dependencies, builds without C for macOS and Windows, and tests with the race detector and at least 80% coverage.

## Contributing

[AGENTS.md](AGENTS.md) holds the working rules, for people and coding agents. Run `make hooks` once in each clone to install the push gate.
`make ci` runs every check of a pull request. Changes are listed in the [changelog](CHANGELOG.md).

## Licence

[BSD 3-Clause](LICENSE). The Figtree font in `site/fonts` has its own licence, the [SIL Open Font License 1.1](site/fonts/OFL.txt).
