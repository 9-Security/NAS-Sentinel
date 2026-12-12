<!-- Thanks for contributing! See CONTRIBUTING.md. English or Traditional Chinese are both fine. -->
<!-- Security fixes for undisclosed vulnerabilities: coordinate privately first (SECURITY.md). -->

## Summary

<!-- What does this change and why? -->

Fixes #

## How it was tested

<!-- Commands you ran, platforms you tried (Windows / macOS / Linux / Docker / real DSM), screenshots for UI changes. -->

## Checklist

- [ ] One issue per branch / pull request
- [ ] `python3 -m unittest discover -s tests -t .` passes locally
- [ ] `ruff check .` passes (ruff 0.16.9, py38 target)
- [ ] Tests added or updated for behaviour changes
- [ ] `CHANGELOG.md` updated under `## [Unreleased]` (user-visible changes only)
- [ ] English and Traditional Chinese docs updated together (if docs changed)

### If relevant

- [ ] NAS-side scripts stay read-only and Python 3.8 compatible
- [ ] No new third-party dependencies
- [ ] New UI text has `zh-TW`, `en` and `jp` keys in `I18N`; no inline handlers or inline scripts (CSP)
- [ ] Security defaults unchanged (loopback bind, Bearer auth, request guard, security headers), or the change is covered by tests and `SECURITY.md`
- [ ] Windows launcher changes tested with spaces / parentheses / non-ASCII paths
- [ ] No private config, tokens, keys or live baselines committed
