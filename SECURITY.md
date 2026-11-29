# Security policy

Fail2ban-UI bans addresses, changes firewall state, and edits the Fail2ban configuration on the hosts it manages. A security problem in it can therefore affect every managed host. Reports about such problems get priority over all other work.

## Supported versions

Security fixes go into the latest [release](https://github.com/swissmakers/fail2ban-ui/releases). Older releases do not get fixes, so update to the latest release before you report a problem.

## Report a vulnerability

Do not open a public issue or pull request for a security problem.

1. Open [Report a vulnerability](https://github.com/swissmakers/fail2ban-ui/security/advisories/new) on GitHub. The report is only visible to you and the maintainers.
2. If you cannot use GitHub, contact Swissmakers GmbH through [swissmakers.ch](https://swissmakers.ch) and ask for a security contact. Do not put the details into the first message.

A report that is quick to confirm contains:

* The Fail2ban-UI version, shown in the page footer, and the deployment type (container or systemd)
* The connector type that is affected: local, SSH, or agent
* Whether OIDC is enabled
* The steps to reproduce the problem
* What an attacker gains, and which access the attacker needs first
* Log lines or requests that show the problem, with secrets and real addresses removed

## What happens next

* You get a confirmation within five working days.
* We tell you whether we can reproduce the problem and how we plan to fix it.
* The fix ships in a new release. After the release, we publish a security advisory that describes the problem and the fixed version.
* We name you in the advisory if you want that.

Keep the details private until the fixed release is available.

## Scope

In scope:

* The Fail2ban-UI server, its API, and the web UI
* The ban and unban callback and the handling of the callback secret
* The local, SSH, and agent connectors, including [fail2ban-ui-agent](https://github.com/swissmakers/fail2ban-ui-agent). Name the agent in the report if the problem is there.
* The firewall integrations (MikroTik, pfSense, OPNsense, UniFi Network)
* The container image and the deployment files in this repository

Not a vulnerability in Fail2ban-UI:

* Without OIDC, the UI has no login, and everyone who can reach it is an administrator. This is documented behavior. Restrict access as described in the [security guidance](docs/security.md).
* Problems in Fail2ban itself. Report them to the [Fail2ban project](https://github.com/fail2ban/fail2ban).
* A scanner finding in a dependency without a way to exploit it in Fail2ban-UI. Open a normal issue for it, and we update the dependency.

## Hardening

For the recommended deployment posture, the authentication model, and the SELinux setup, see the [security guidance](docs/security.md).
