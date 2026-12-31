"""Run the recipes in docs/login-checks.md with the real frameworks (make test-frameworks).

The recipes' code comes from the guide, so a mistake there fails here. Only the replies of the
breach service are faked.
"""

from __future__ import annotations

import asyncio
import hashlib
import importlib
import logging
import re
import sys
from collections.abc import Iterator
from pathlib import Path
from types import ModuleType, SimpleNamespace
from typing import Any

import httpx
import pytest
from pytest_httpx import HTTPXMock

pytestmark = pytest.mark.frameworks

GUIDE = Path(__file__).resolve().parents[2] / "docs" / "login-checks.md"
BLOCKS = dict(
    re.findall(r'^```python title="(.*?)"\n(.*?)^```$', GUIDE.read_text("utf-8"), re.M | re.S)
)
GOOD, BREACHED, ALSO_BREACHED, NEW = (
    "good-Kvx7-aa",
    "breached-Kvx7-bb",
    "breached-cc",
    "new-Kvx7-dd",
)
WARNING = "Could not check a password for breaches at login"


class Service:
    """The breach service. It answers for BREACHED and ALSO_BREACHED, and counts the lookups."""

    def __init__(self) -> None:
        self.lookups = 0
        self.down = False

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.lookups += 1
        if self.down:
            raise httpx.ReadTimeout("no answer")
        digests = [
            hashlib.sha1(password.encode()).hexdigest().upper()
            for password in (BREACHED, ALSO_BREACHED)
        ]
        prefix = request.url.path.removeprefix("/range/")
        lines = [f"{digest[5:]}:7" for digest in digests if digest.startswith(prefix)]
        return httpx.Response(200, text="\n".join([*lines, f"{'0' * 35}:0"]))


@pytest.fixture
def service(httpx_mock: HTTPXMock) -> Service:
    fake = Service()
    httpx_mock.add_callback(
        fake,
        url=re.compile(r"https://api\.pwnedpasswords\.com/range/.*"),
        is_optional=True,
        is_reusable=True,
    )
    return fake


def load(name: str, source: str) -> Any:
    module = ModuleType(name)
    exec(compile(source, f"{GUIDE.name}: {name}", "exec"), module.__dict__)  # noqa: S102
    return module


def replace_from_breached(source: str, last_line: str, replacement: str) -> str:
    """Swap the end of the login route for the guide's warn-only version."""
    start = source.index("    if status is PasswordStatus.BREACHED:\n")
    end = source.index(last_line, start) + len(last_line)
    return source[:start] + replacement + source[end:]


def test_every_recipe_is_tested() -> None:
    assert set(BLOCKS) == {
        "Django: accounts/breach_check.py",
        "Django: urls.py",
        "Django: settings.py",
        "Django: warn only",
        "Flask: login.py",
        "Flask: warn only",
        "FastAPI: login.py",
        "FastAPI: warn only",
    }


# Django


@pytest.fixture(scope="module")
def django_project(tmp_path_factory: pytest.TempPathFactory) -> Iterator[None]:
    django = importlib.import_module("django")
    root = tmp_path_factory.mktemp("django")
    (root / "accounts").mkdir()
    (root / "accounts" / "__init__.py").touch()
    (root / "accounts" / "breach_check.py").write_text(BLOCKS["Django: accounts/breach_check.py"])
    (root / "guide_urls.py").write_text(
        BLOCKS["Django: urls.py"]
        + "from django.http import HttpResponse\n"
        + "def home(request): return HttpResponse(f'user={request.user}')\n"
        + "urlpatterns += [path('', home)]\n"
        + BLOCKS["Django: warn only"]
        + "urlpatterns += [path('warn/', WarningLoginView.as_view())]\n"
    )
    settings = load("guide_settings", BLOCKS["Django: settings.py"])
    contrib = "django.contrib."
    importlib.import_module("django.conf").settings.configure(
        ALLOWED_HOSTS=["testserver"],
        AUTH_PASSWORD_VALIDATORS=settings.AUTH_PASSWORD_VALIDATORS,
        DATABASES={"default": {"ENGINE": "django.db.backends.sqlite3", "NAME": ":memory:"}},
        INSTALLED_APPS=[
            contrib + app for app in ("admin", "auth", "contenttypes", "sessions", "messages")
        ],
        LOGIN_REDIRECT_URL="/",
        MIDDLEWARE=[
            contrib + "sessions.middleware.SessionMiddleware",
            contrib + "auth.middleware.AuthenticationMiddleware",
            contrib + "messages.middleware.MessageMiddleware",
        ],
        PASSWORD_HASHERS=[contrib + "auth.hashers.MD5PasswordHasher"],
        ROOT_URLCONF="guide_urls",
        SECRET_KEY="test",
        TEMPLATES=[
            {
                "BACKEND": "django.template.backends.django.DjangoTemplates",
                "OPTIONS": {
                    "context_processors": [
                        "django.template.context_processors.request",
                        contrib + "auth.context_processors.auth",
                        contrib + "messages.context_processors.messages",
                    ],
                    "loaders": [
                        (
                            "django.template.loaders.locmem.Loader",
                            {"registration/login.html": "{{ form.errors }}"},
                        ),
                        "django.template.loaders.app_directories.Loader",
                    ],
                },
            }
        ],
    )
    sys.path.insert(0, str(root))
    django.setup()
    test_utils = importlib.import_module("django.test.utils")
    test_utils.setup_test_environment()
    importlib.import_module("django.core.management").call_command("migrate", verbosity=0)
    yield
    test_utils.teardown_test_environment()
    sys.path.remove(str(root))


@pytest.fixture
def users(django_project: None) -> Iterator[Any]:
    model = importlib.import_module("django.contrib.auth").get_user_model()
    model.objects.create_superuser("good", "good@example.com", GOOD)
    model.objects.create_superuser("bad", "bad@example.com", BREACHED)
    model.objects.create_superuser("no-email", "", BREACHED)
    importlib.import_module("django.core.mail").outbox.clear()
    yield model
    model.objects.all().delete()


def outbox() -> list[Any]:
    return list(importlib.import_module("django.core.mail").outbox)


def browser() -> Any:
    return importlib.import_module("django.test").Client()


def django_login(username: str, password: str, url: str = "/accounts/login/") -> tuple[Any, Any]:
    client = browser()
    return client, client.post(url, {"username": username, "password": password})


LOGIN_PAGES = ["/accounts/login/", "/admin/login/"]


@pytest.mark.parametrize("url", LOGIN_PAGES)
def test_django_logs_in_with_a_good_password(users: Any, service: Service, url: str) -> None:
    client, response = django_login("good", GOOD, url)
    assert response.status_code == 302
    assert client.get("/").content == b"user=good"
    assert (service.lookups, outbox()) == (1, [])


@pytest.mark.parametrize("url", LOGIN_PAGES)
def test_django_does_not_look_up_a_wrong_password(users: Any, service: Service, url: str) -> None:
    client, response = django_login("good", BREACHED, url)
    assert "breached" not in response.content.decode()
    assert client.get("/").content == b"user=AnonymousUser"
    assert (service.lookups, outbox()) == (0, [])


@pytest.mark.parametrize("url", LOGIN_PAGES)
def test_django_refuses_a_breached_password(users: Any, service: Service, url: str) -> None:
    client, response = django_login("bad", BREACHED, url)
    assert "We have emailed you" in response.content.decode()
    assert client.get("/").content == b"user=AnonymousUser"
    assert [message.to for message in outbox()] == [["bad@example.com"]]


def test_django_emailed_link_sets_a_new_password(users: Any, service: Service) -> None:
    other_session = browser()
    other_session.force_login(users.objects.get(username="bad"))
    django_login("bad", BREACHED)
    link = re.search(r"http://testserver(/\S+)", outbox()[0].body)
    assert link
    client = browser()
    form_url = client.get(link[1]).headers["Location"]

    for refused in (BREACHED, ALSO_BREACHED):
        response = client.post(form_url, {"new_password1": refused, "new_password2": refused})
        assert "list of breached passwords" in response.content.decode()
    assert other_session.get("/").content == b"user=bad"

    response = client.post(form_url, {"new_password1": NEW, "new_password2": NEW})
    assert response.status_code == 302
    assert django_login("bad", NEW)[0].get("/").content == b"user=bad"
    assert django_login("bad", BREACHED)[0].get("/").content == b"user=AnonymousUser"
    assert other_session.get("/").content == b"user=AnonymousUser"
    assert "/set-password/" not in browser().get(link[1]).headers.get("Location", "")


def test_django_without_an_email_address(users: Any, service: Service) -> None:
    client, response = django_login("no-email", BREACHED)
    assert "contact support" in response.content.decode()
    assert client.get("/").content == b"user=AnonymousUser"
    assert outbox() == []


@pytest.mark.parametrize("url", LOGIN_PAGES)
def test_django_when_the_service_is_down(
    users: Any, service: Service, url: str, caplog: pytest.LogCaptureFixture
) -> None:
    service.down = True
    client, _ = django_login("bad", BREACHED, url)
    assert client.get("/").content == b"user=bad"
    assert WARNING in caplog.messages


def test_django_warn_only(users: Any, service: Service) -> None:
    get_messages = importlib.import_module("django.contrib.messages").get_messages
    for username, password, warnings in (("bad", BREACHED, 1), ("good", GOOD, 0)):
        client, response = django_login(username, password, "/warn/")
        assert client.get("/").content == f"user={username}".encode()
        assert len(list(get_messages(response.wsgi_request))) == warnings


# Flask and FastAPI


class Accounts(ModuleType):
    """The app's own functions that the recipes import from ``myapp.accounts``."""

    def __init__(self, *, is_async: bool) -> None:
        super().__init__("myapp.accounts")
        self.reset_links: list[str] = []

        def authenticate(username: str, password: str) -> SimpleNamespace | None:
            if {"good": GOOD, "bad": BREACHED}.get(username) != password:
                return None
            return SimpleNamespace(id=username)

        def send_reset_link(user: SimpleNamespace) -> None:
            self.reset_links.append(user.id)

        async def async_authenticate(username: str, password: str) -> SimpleNamespace | None:
            return authenticate(username, password)

        async def async_send_reset_link(user: SimpleNamespace) -> None:
            send_reset_link(user)

        self.authenticate: Any = async_authenticate if is_async else authenticate
        self.send_reset_link: Any = async_send_reset_link if is_async else send_reset_link
        self.create_token = lambda user: f"token-{user.id}"


def install_accounts(monkeypatch: pytest.MonkeyPatch, *, is_async: bool) -> Accounts:
    accounts = Accounts(is_async=is_async)
    monkeypatch.setitem(sys.modules, "myapp", ModuleType("myapp"))
    monkeypatch.setitem(sys.modules, "myapp.accounts", accounts)
    return accounts


@pytest.fixture
def flask_accounts(monkeypatch: pytest.MonkeyPatch) -> Accounts:
    return install_accounts(monkeypatch, is_async=False)


@pytest.fixture
def fastapi_accounts(monkeypatch: pytest.MonkeyPatch) -> Accounts:
    return install_accounts(monkeypatch, is_async=True)


def flask_login(username: str, password: str, *, warn_only: bool = False) -> tuple[Any, str, int]:
    """Return the session's user, the page's messages, and the login's status code."""
    flask = importlib.import_module("flask")
    jinja2 = importlib.import_module("jinja2")
    source = BLOCKS["Flask: login.py"]
    if warn_only:
        source = replace_from_breached(
            source, '    return redirect("/")\n', BLOCKS["Flask: warn only"]
        )
    app = flask.Flask("guide")
    app.secret_key = "test"  # noqa: S105
    messages = "{{ get_flashed_messages() | join }}"
    app.jinja_loader = jinja2.DictLoader({"login.html": messages})
    app.register_blueprint(load("guide_flask", source).auth)
    app.add_url_rule("/", "home", lambda: flask.render_template_string(messages))
    client = app.test_client()
    assert client.get("/login").status_code == 200
    with client.session_transaction() as session:
        session["left_over"] = True
    response = client.post("/login", data={"username": username, "password": password})
    page = response.text if response.status_code != 302 else client.get("/").text
    with client.session_transaction() as session:
        assert ("user_id" in session) != ("left_over" in session)
        return session.get("user_id"), page, response.status_code


def test_flask(flask_accounts: Accounts, service: Service) -> None:
    assert flask_login("bad", GOOD) == (None, "Wrong username or password.", 401)
    assert service.lookups == 0
    assert flask_login("good", GOOD) == ("good", "", 302)
    assert (service.lookups, flask_accounts.reset_links) == (1, [])
    user, page, code = flask_login("bad", BREACHED)
    assert (user, code, flask_accounts.reset_links) == (None, 403, ["bad"])
    assert "We have emailed you" in page


def test_flask_when_the_service_is_down(
    flask_accounts: Accounts, service: Service, caplog: pytest.LogCaptureFixture
) -> None:
    service.down = True
    assert flask_login("bad", BREACHED) == ("bad", "", 302)
    assert WARNING in caplog.messages
    assert flask_accounts.reset_links == []


def test_flask_warn_only(flask_accounts: Accounts, service: Service) -> None:
    user, page, code = flask_login("bad", BREACHED, warn_only=True)
    assert (user, code, flask_accounts.reset_links) == ("bad", 302, [])
    assert "Please change it" in page
    assert flask_login("good", GOOD, warn_only=True) == ("good", "", 302)


def test_flask_new_password(flask_accounts: Accounts, service: Service) -> None:
    is_allowed = load("guide_flask", BLOCKS["Flask: login.py"]).is_new_password_allowed
    assert is_allowed(NEW)
    assert not is_allowed(ALSO_BREACHED)


def fastapi_login(username: str, password: str, *, warn_only: bool = False) -> tuple[int, Any]:
    testclient = importlib.import_module("fastapi.testclient")
    source = BLOCKS["FastAPI: login.py"]
    if warn_only:
        source = replace_from_breached(
            source, '"token_type": "bearer"}\n', BLOCKS["FastAPI: warn only"]
        )
    with testclient.TestClient(load("guide_fastapi", source).app) as client:
        response = client.post("/login", data={"username": username, "password": password})
    return response.status_code, response.json()


def test_fastapi(fastapi_accounts: Accounts, service: Service) -> None:
    assert fastapi_login("bad", GOOD) == (401, {"detail": {"code": "wrong_credentials"}})
    assert service.lookups == 0
    token = {"access_token": "token-good", "token_type": "bearer"}
    assert fastapi_login("good", GOOD) == (200, token)
    assert (service.lookups, fastapi_accounts.reset_links) == (1, [])
    assert fastapi_login("bad", BREACHED) == (403, {"detail": {"code": "password_breached"}})
    assert fastapi_accounts.reset_links == ["bad"]


def test_fastapi_when_the_service_is_down(
    fastapi_accounts: Accounts, service: Service, caplog: pytest.LogCaptureFixture
) -> None:
    service.down = True
    with caplog.at_level(logging.WARNING):
        assert fastapi_login("bad", BREACHED)[0] == 200
    assert WARNING in caplog.messages
    assert fastapi_accounts.reset_links == []


def test_fastapi_warn_only(fastapi_accounts: Accounts, service: Service) -> None:
    code, body = fastapi_login("bad", BREACHED, warn_only=True)
    assert (code, body["access_token"], body["password_status"]) == (200, "token-bad", "breached")
    assert fastapi_login("good", GOOD, warn_only=True)[1]["password_status"] == "not_found"  # noqa: S105


def test_fastapi_new_password(fastapi_accounts: Accounts, service: Service) -> None:
    module = load("guide_fastapi", BLOCKS["FastAPI: login.py"])

    async def check(password: str) -> bool:
        async with module.AsyncPwnedPasswordsClient() as client:
            return bool(await module.is_new_password_allowed(password, client))

    assert asyncio.run(check(NEW))
    assert not asyncio.run(check(ALSO_BREACHED))
