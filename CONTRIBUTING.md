# Contributing to Sherlock

## Add a site rule

Check [the bundled catalog](data/sites.json), [community rules](data/community.json), and the synced catalog for an existing profile URL. Run `sherlock2 --sync-rules` and `sherlock2 --list-sites` to see current site names. If a rule is maintained upstream, submit a fix there so the next sync can pick it up.

Add a unique, readable site name to [data/community.json](data/community.json). Use a public HTTP(S) profile URL and put `{}` where the username belongs. If the site has a separate public profile endpoint, set `urlProbe` to that template and keep `url` as the human-facing profile. For example, a site that returns HTTP 404 for a missing profile can use this rule.

```json
{
  "Example": {
    "url": "https://example.test/users/{}",
    "urlMain": "https://example.test",
    "errorType": "status_code",
    "request_method": "GET"
  }
}
```

Choose the detection that matches the site's behavior.

| `errorType` | Use when |
| --- | --- |
| `status_code` | Existing profiles return success and missing profiles return 404 or 410. Use `errorCode` for another verified missing status |
| `message` | Status alone is ambiguous. Set `errorMsg` to a stable missing-profile string, `presenceMsg` to a stable existing-profile string, or both |
| `response_url` | Missing profiles redirect and existing profiles respond directly |

Set `regexCheck` when the service restricts usernames and `isNSFW` for adult sites. Use stable evidence specific to the profile. Login walls, web application challenges, and generic success pages are unsuitable as evidence of a match.

Verify a known public profile and a username you confirmed is absent. Replace the sample values with your own checks.

```sh
cargo run --locked -- existing_username absent_username --local --site 'Example' --print-all --no-cache
cargo test --locked
```

Open a pull request using the [PR template](.github/pull_request_template.md). Include the evidence for both checks and describe any site-specific behavior.
