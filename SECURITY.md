# Security policy

Azee-DLP is an experimental security platform. It is not a certified endpoint
enforcement product. Review [coverage and limitations](docs/CHANNEL-ADAPTERS.md)
before deployment. Use synthetic data in a separate test environment first.

## Reporting a vulnerability

Use GitHub's **Report a vulnerability** option on the repository's Security tab
when private vulnerability reporting is enabled. If unavailable, request a private
reporting channel from the maintainer without including exploit details or data
in a public issue. No response-time commitment is currently offered.

Include the affected version or commit, reproduction steps using synthetic data,
expected behavior, observed behavior, and potential impact. Never attach real
customer documents, endpoint enrollment packages, credentials, databases or
unencrypted incident evidence.

## Deployment boundaries

- Keep the management API private and use trusted HTTPS for remote endpoints.
- Configure inspection scope explicitly. Folder observations do not prevent copies.
- Enforce policy only after validating supported channels with representative data.
- Personalized endpoint downloads contain credentials. Do not attach them to issues
  or publish them as releases.
- Preserve encryption keys with protected backups. Key rotation is not automatic.
- Windows binaries are unsigned. Local administrators can alter endpoint controls.
- Large-fleet capacity and live Microsoft 365 behavior require separate validation.

## Supported versions

Development is currently on the 0.1 series. There is no long-term support branch,
independent security certification or production support guarantee.
