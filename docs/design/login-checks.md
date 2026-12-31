# Design: login checks for web apps

- Status: Accepted, with one change. See the [guide](../login-checks.md).
- Date: 2026-12-31

## Summary

The validators check a password when someone chooses it. A password that was fine then can appear in a breach later. Login is the only other time an app has the plain password, so it is the time to check again.

**Recommendation:** add one small function that says whether a password is breached, not breached, or could not be checked. Then document tested recipes for Django, Flask and FastAPI. **Do not build the middleware the roadmap describes**, because middleware runs in the wrong place.

**Changed while building:** the recipes refuse the login and email a link, instead of logging the person in and limiting the session with a flag. An attacker with the stolen password then gets no session at all, and there is no middleware that could miss a page. The sections below describe the original proposal.

## Why not middleware

Middleware sees requests, not logins. It would have to guess which field holds the password, and it runs before the app knows whether the password is correct.

- **It checks failed logins too.** That sends more lookups, and could tell a stranger that a guessed password is breached.
- **It can break the app.** In a test with FastAPI 0.170 and Starlette 1.11, middleware that read the login form left nothing for the login route. A correct login failed with error 422.
- **Django already has one.** [pwned-passwords-django](https://github.com/ubernostrum/pwned-passwords-django) checks password fields in every POST request.

Signals don't help either. Django's `user_logged_in` signal does not include the password.

## What exists today

| Tool | Checks at login? |
|---|---|
| `pwned` validators | Not suitable. They raise an error if the lookup fails, or with `fail_open=True` treat a failed lookup like a safe password |
| pwned-passwords-django | Its middleware marks the request, before the login is known to be correct |
| Flask-Security 5.9 | No. Its breached-password setting is part of its check on new passwords |
| [Auth0](https://auth0.com/docs/secure/attack-protection/breached-password-detection) | Yes. It can email the user, or block the login until the password is changed |

## Proposed function

```python
status = password_status(password, client=client)              # sync
status = await async_password_status(password, client=client)  # async
```

| Result | Meaning | What the app should do |
|---|---|---|
| `NOT_FOUND` | Not in the breach data | Continue |
| `BREACHED` | Found at least `threshold` times | Warn, or require a new password |
| `UNKNOWN` | The lookup failed | Let the person in, and log it |

- **A failed lookup never stops a login.** Server errors, timeouts and unreadable files all give `UNKNOWN`. Wrong settings, such as a Bloom filter with a `threshold` above 1, still raise an error.
- **`client` is required**, so apps create it once and choose its time limit.
- **It accepts the same clients as the validators**: the public service, your own `pwned serve`, or an offline file.
- **It keeps and logs nothing.**

## Where each framework calls it

Always call it **after** the password is confirmed correct.

| Framework | Where | How a required change is enforced |
|---|---|---|
| Django | `form_valid` in a `LoginView` subclass | A session flag, and a middleware that redirects to the password page |
| Flask | The login route, after the password check | A session flag, and a `before_request` function |
| FastAPI | The login route, after the password check | The app's choice. The status goes in the login response, or the token allows only a password change |

A prototype of each gave these results:

| Test | Django 6.1 | Flask 3.1 | FastAPI 0.170 |
|---|---|---|---|
| Good password | Logged in | Logged in | Logged in |
| Wrong password | Refused, no lookup | Refused, no lookup | Refused, no lookup |
| Breached password | Logged in, sent to the password page | Same | Logged in, status in the response |
| Breach service failing | Logged in | Logged in | Logged in, status `unknown` |

The Django test also showed a trap: the password page accepted **another breached password** as the new one. The recipes must add the breach check there too.

## Warn, or require a change?

Warnings alone leave most people exposed. In a [Google study of nearly 670,000 users](https://www.usenix.org/conference/usenixsecurity19/presentation/thomas), 26% of warnings led to a new password.

NIST SP 800-63B-4 says verifiers "SHALL force a change if there is evidence that the authenticator has been compromised". It does not say whether finding a password in public breach data counts. It might have been someone else's password.

**A forced change has its own risk.** The person logging in may be an attacker with the stolen password. If they can set a new one straight away, they take over the account. A required change should therefore be confirmed through something else, such as an emailed link or a second factor.

## Speed

| Case | Added to a login |
|---|---|
| Public service, one trial | 0.02 to 0.09 seconds |
| Server refuses connections | 1.5 seconds (two retries) |
| Server does not answer | 10 seconds by default, 2 with `timeout=2` |

The recipes should set `timeout=2`. That limits each step of a request, so a very slow server can still take longer.

## Decisions for you

| Question | Recommendation | Why |
|---|---|---|
| Middleware, or a function with recipes? | A function with recipes | It runs only after a correct login, and adds no framework code to maintain in the package |
| What should the recipes do with a breached password? | Require a change, confirmed by email or a second factor. Show the warn-only version too | Most people ignore warnings, and confirmation keeps an attacker from taking over |
| What if the lookup fails? | Let the person in and log it | An outage should not lock everyone out |
| Where is the result kept? | Only in the session | A database column would be a list of the easiest accounts to attack |
| How are the recipes tested? | In Extended CI, with the real frameworks | The package itself gains no dependencies |

## Limits to document

- **People who stay logged in are not checked** until they next enter their password. API keys and single sign-on never pass through this check.
- **Other open sessions continue.** A session flag affects only the session that logged in.
- **Bloom filters give false alarms.** Someone affected would be told to change a good password. Build the filter with `--fpr 0.0001` or use an exact file.
- **This does not replace** limits on login attempts or a second factor.

## Order of work

1. Add `password_status` and `async_password_status`, with tests.
2. Write the three recipes, taking the tested code straight from the docs as the Linux guide does.

## What was not tested

- The email or second-factor confirmation. The prototypes let people change the password directly.
- FastAPI apps that limit a token to changing the password.
- Django's async login and Django REST framework.
- Speed under many logins at once.

## Sources

- [NIST SP 800-63B-4](https://pages.nist.gov/800-63-4/sp800-63b.html), section 3.1.1.2
- Thomas et al., [Protecting accounts from credential stuffing with password breach alerting](https://www.usenix.org/conference/usenixsecurity19/presentation/thomas), USENIX Security 2019
- [Auth0 breached password detection](https://auth0.com/docs/secure/attack-protection/breached-password-detection)
- The source code of [pwned-passwords-django](https://github.com/ubernostrum/pwned-passwords-django) 5.2.0 and [Flask-Security](https://github.com/pallets-eco/flask-security) 5.9.4
