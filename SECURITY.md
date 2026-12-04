# Security Policy

## Reporting a vulnerability

Please **do not open a public issue** for security problems in the tool itself. Use GitHub's
[private vulnerability reporting](https://github.com/OsamaWehbi/vuln-review-bench/security/advisories/new) on this
repository. You can expect an acknowledgement within 72 hours.

## About the vulnerable code

The cases contain intentionally vulnerable code. It is stored as text inside the case files, is never imported or
executed by the tool, and belongs to made-up applications. Do not copy it into real projects.

`vrb review` sends each diff to the endpoint you choose and reads the API key from an environment variable you name.

## Supported versions

Only the latest release receives security fixes during the 0.x series.
