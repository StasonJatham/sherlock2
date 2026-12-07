## Change

Describe what this PR changes and why.

## Rule details

For rule changes, follow [the contribution guide](../CONTRIBUTING.md) and include the items below.

- Site name and public profile URL template
- Detection method and the HTTP status, redirect, or marker observed
- Example of a public profile that should match
- Example of an absent username that should return missing

## Verification

- [ ] I checked for an existing rule by site name and profile URL.
- [ ] I verified a matching and an absent username with `--print-all --no-cache`.
- [ ] I ran `cargo test --locked`.

Mark rule-specific checks as N/A for other changes.
