# Checking Passwords at Login

A password that was safe when someone chose it can appear in a breach later. Login is the only other time your app has the plain password, so it is the time to check again.

`password_status` does the check. The recipes below use it in Django, Flask and FastAPI. Extended CI runs their code with the current release of each framework.

## The check

```python
from pwned import PasswordStatus, PwnedPasswordsClient, password_status

client = PwnedPasswordsClient(timeout=2)
status = password_status("the password", client=client)
```

| Result | Meaning | What to do |
|---|---|---|
| `NOT_FOUND` | Not in the breach data | Continue |
| `BREACHED` | Found at least `threshold` times (1 by default) | Require a new password, or warn |
| `UNKNOWN` | The lookup failed | Let the person in, and log it |

- **Call it only after you know the password is correct.** Otherwise it also looks up every wrong guess, and could tell a stranger that a guess is breached.
- **Compare the result with `is`**, as in `status is PasswordStatus.BREACHED`. Every result counts as true in a plain `if status:`.
- **Create the client once**, when the app starts. `timeout=2` limits how long an unresponsive server can delay a login. It applies to each step of a request, so a very slow server can take longer.
- **A failed lookup returns `UNKNOWN`** and never raises. Wrong settings, such as a Bloom filter with a `threshold` above 1, raise `ValueError`.
- **In async code**, use `async_password_status` with an `AsyncPwnedPasswordsClient`.
- **To keep checks on your own systems**, pass a client for your own `pwned serve` or an offline file. See [Checking passwords locally](python-api.md#checking-passwords-locally).

## Require a new password, or only warn?

**The recipes refuse the login and email a link for choosing a new password.** Most people ignore a warning: in a [Google study](https://www.usenix.org/conference/usenixsecurity19/presentation/thomas), 26% of warnings led to a new password.

**Don't let people set the new password straight after logging in.** The person logging in may be an attacker with the stolen password, and would take over the account. The emailed link keeps them out.

Before you turn this on:

- **Make sure people can get the email.** Anyone without a working address on file is locked out until you help them.
- **Limit login attempts.** Each login with a breached password sends an email, so someone who knows the password could send many.
- **Check that accounts have passwords you store.** A password from LDAP or single sign-on must be changed there.

Each recipe ends with a version that only warns.

## Django

Add the check to the login form. Django calls `confirm_login_allowed` after it has confirmed the password, and before it logs the person in.

```python title="Django: accounts/breach_check.py"
import logging

from django.contrib.admin.forms import AdminAuthenticationForm
from django.contrib.auth.forms import AuthenticationForm, PasswordResetForm
from django.core.exceptions import ValidationError

from pwned import PasswordStatus, PwnedPasswordsClient, password_status

logger = logging.getLogger(__name__)
client = PwnedPasswordsClient(timeout=2)


class BreachCheckMixin:
    """Refuse a correct but breached password, and email a link to choose a new one."""

    def confirm_login_allowed(self, user):
        super().confirm_login_allowed(user)
        status = password_status(self.cleaned_data["password"], client=client)
        if status is PasswordStatus.UNKNOWN:
            logger.warning("Could not check a password for breaches at login")
        if status is PasswordStatus.BREACHED:
            reset = PasswordResetForm({"email": user.email})
            if reset.is_valid():
                reset.save(request=self.request, use_https=self.request.is_secure())
            raise ValidationError(
                "This password appears in a list of breached passwords. We have emailed you "
                "a link to choose a new one. If it does not arrive, contact support.",
                code="password_breached",
            )


class LoginForm(BreachCheckMixin, AuthenticationForm):
    pass


class AdminLoginForm(BreachCheckMixin, AdminAuthenticationForm):
    pass


class BreachedPasswordValidator:
    """Refuse a breached password when someone chooses a new one."""

    def validate(self, password, user=None):
        if password_status(password, client=client) is PasswordStatus.BREACHED:
            raise ValidationError(self.get_help_text(), code="password_breached")

    def get_help_text(self):
        return "Your password can't be one that appears in a list of breached passwords."
```

Use both forms. The admin site has its own login page, which the first form does not cover.

```python title="Django: urls.py"
from django.contrib import admin
from django.contrib.auth.views import LoginView
from django.urls import include, path

from accounts.breach_check import AdminLoginForm, LoginForm

admin.site.login_form = AdminLoginForm

urlpatterns = [
    path("admin/", admin.site.urls),
    path("accounts/login/", LoginView.as_view(authentication_form=LoginForm), name="login"),
    path("accounts/", include("django.contrib.auth.urls")),
]
```

Add the validator to your settings, next to the ones you have. Without it, the reset page accepts another breached password.

```python title="Django: settings.py"
AUTH_PASSWORD_VALIDATORS = [
    {"NAME": "accounts.breach_check.BreachedPasswordValidator"},
]
```

- **The link comes from Django's own password reset**, so your email settings must work. Its address uses the request's host name, so set `ALLOWED_HOSTS`.
- **Other sessions end** when the password changes, as with any Django password change.
- **Other ways to log in need the check too**, such as an API that calls `authenticate()` itself.

To only warn, use this view for the login page, without `LoginForm`. It needs Django's messages framework.

```python title="Django: warn only"
from django.contrib import messages
from django.contrib.auth.views import LoginView

from accounts.breach_check import client
from pwned import PasswordStatus, password_status


class WarningLoginView(LoginView):
    def form_valid(self, form):
        response = super().form_valid(form)
        status = password_status(form.cleaned_data["password"], client=client)
        if status is PasswordStatus.BREACHED:
            messages.warning(
                self.request,
                "Your password appears in a list of breached passwords. Please change it.",
            )
        return response
```

## Flask

Flask has no accounts of its own, so this recipe uses functions from your app:

- `authenticate(username, password)` returns the user, or `None` if the password is wrong.
- `send_reset_link(user)` is your existing "forgot password" email. Its link must expire and work only once.

```python title="Flask: login.py"
import logging

from flask import Blueprint, flash, redirect, render_template, request, session

from myapp.accounts import authenticate, send_reset_link
from pwned import PasswordStatus, PwnedPasswordsClient, password_status

logger = logging.getLogger(__name__)
client = PwnedPasswordsClient(timeout=2)
auth = Blueprint("auth", __name__)


@auth.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET":
        return render_template("login.html")
    password = request.form["password"]
    user = authenticate(request.form["username"], password)
    if user is None:
        flash("Wrong username or password.")
        return render_template("login.html"), 401
    status = password_status(password, client=client)
    if status is PasswordStatus.UNKNOWN:
        logger.warning("Could not check a password for breaches at login")
    if status is PasswordStatus.BREACHED:
        send_reset_link(user)
        flash(
            "This password appears in a list of breached passwords. We have emailed you "
            "a link to choose a new one. If it does not arrive, contact support."
        )
        return render_template("login.html"), 403
    session.clear()
    session["user_id"] = user.id
    return redirect("/")


def is_new_password_allowed(password):
    return password_status(password, client=client) is not PasswordStatus.BREACHED
```

- **Call `is_new_password_allowed`** wherever people choose a password: signup, password change and password reset. Otherwise they can pick another breached one.
- **End other sessions when a password changes.** Flask does not do this for you.

To only warn, remove the `send_reset_link` call and the `return` below it, and move the message after `session.clear()`:

```python title="Flask: warn only"
    session.clear()
    session["user_id"] = user.id
    if status is PasswordStatus.BREACHED:
        flash("Your password appears in a list of breached passwords. Please change it.")
    return redirect("/")
```

## FastAPI

This recipe also uses your app's functions: `authenticate` and `send_reset_link` as [above](#flask) but async, and `create_token(user)`.

```python title="FastAPI: login.py"
import logging
from contextlib import asynccontextmanager
from typing import Annotated

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.security import OAuth2PasswordRequestForm

from myapp.accounts import authenticate, create_token, send_reset_link
from pwned import AsyncPwnedPasswordsClient, PasswordStatus, async_password_status

logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI):
    async with AsyncPwnedPasswordsClient(timeout=2) as client:
        app.state.pwned = client
        yield


app = FastAPI(lifespan=lifespan)


@app.post("/login")
async def login(request: Request, form: Annotated[OAuth2PasswordRequestForm, Depends()]):
    user = await authenticate(form.username, form.password)
    if user is None:
        raise HTTPException(401, {"code": "wrong_credentials"})
    status = await async_password_status(form.password, client=request.app.state.pwned)
    if status is PasswordStatus.UNKNOWN:
        logger.warning("Could not check a password for breaches at login")
    if status is PasswordStatus.BREACHED:
        await send_reset_link(user)
        raise HTTPException(403, {"code": "password_breached"})
    return {"access_token": create_token(user), "token_type": "bearer"}


async def is_new_password_allowed(password: str, client: AsyncPwnedPasswordsClient) -> bool:
    status = await async_password_status(password, client=client)
    return status is not PasswordStatus.BREACHED
```

- **Your front end** should show a message for `password_breached` that tells people to check their email.
- **Call `is_new_password_allowed`** wherever people choose a password.
- **Tokens you have already issued** keep working until they expire, unless your app cancels them when a password changes.

To only warn, remove the `BREACHED` block and return the status with the token:

```python title="FastAPI: warn only"
    return {
        "access_token": create_token(user),
        "token_type": "bearer",
        "password_status": status,
    }
```

## Why not middleware?

Middleware sees every request before the app knows whether the password is correct. It can also break the login: in a test with FastAPI, middleware that read the login form left nothing for the login route to read. See the [design](design/login-checks.md) for details.

## Limits

- **People who stay logged in are not checked** until they next enter their password. API keys and single sign-on are never checked.
- **Bloom filters give false alarms.** Someone affected must replace a good password. Build the filter with `--fpr 0.0001`, or use a compact index for exact answers.
- **A password in the breach data may have been someone else's.** It is still a password that attackers try.
- **Don't store the result in your database.** It would be a list of the easiest accounts to attack.
- **This does not replace** a limit on login attempts or a second factor.
- **Not tested:** Django's async login, Django REST framework, and many logins at once.
