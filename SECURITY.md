# Security policy

## Reporting a vulnerability

Please do not open a public issue. Use **Report a vulnerability** in the
repository's *Security* tab, which opens a private discussion with the
maintainers. Include the kernel version, your configuration, and steps to
reproduce the problem.

Examples of vulnerabilities:

- Running a program that a rule should block, in a way that is not a
  [known gap](docs/threat-model.md#known-gaps)
- An unprivileged user stopping the agent, or making it block harmless programs
- Forging or hiding events

The known gaps are public, so please discuss those in normal issues.

This is a volunteer project. We aim to answer within a week, and will credit you
in the release notes unless you prefer otherwise.

## Supported versions

Only the latest release receives security fixes.
