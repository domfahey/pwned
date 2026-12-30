from __future__ import annotations

import json
import smtplib
import ssl
from email.message import EmailMessage
from typing import Any

import httpx
import pytest
from pydantic import ValidationError

from pwned.audit import AuditSummary, BreachCorrelationFinding
from pwned.client import HIBPError
from pwned.notify import (
    DEFAULT_GITHUB_API_URL,
    PAGERDUTY_EVENTS_URL,
    WEBHOOK_FORMATS,
    EmailNotifyConfig,
    GitHubIssueNotifyConfig,
    build_webhook_payload,
    detect_webhook_format,
    has_exposures,
    send_email_notification,
    send_github_issue_notification,
    send_webhook_notification,
    validate_webhook_url,
)


def test_validate_webhook_url() -> None:
    assert (
        validate_webhook_url("  https://hooks.slack.com/services/T/B/X  ")
        == "https://hooks.slack.com/services/T/B/X"
    )
    assert (
        validate_webhook_url("http://localhost:8000/hook", allow_insecure_http=True)
        == "http://localhost:8000/hook"
    )

    with pytest.raises(ValueError):
        validate_webhook_url("http://example.com/hook", allow_insecure_http=False)
    with pytest.raises(ValueError):
        validate_webhook_url("ftp://example.com/hook")
    with pytest.raises(ValueError):
        validate_webhook_url("   ")
    with pytest.raises(ValueError):
        validate_webhook_url("https://")


def test_detect_webhook_format() -> None:
    assert detect_webhook_format("https://hooks.slack.com/services/T00/B00/XXX") == "slack"
    assert detect_webhook_format("https://hooks.gov.slack.com/services/T00/B00/XXX") == "slack"
    assert detect_webhook_format("https://discord.com/api/webhooks/123/token") == "discord"
    assert detect_webhook_format("https://discordapp.com/api/webhooks/123/token") == "discord"
    assert detect_webhook_format("https://ptb.discord.com/api/webhooks/123/token") == "discord"
    assert detect_webhook_format("https://canary.discord.com/api/webhooks/123/token") == "discord"
    assert detect_webhook_format("https://discord.com/channels/@me") == "generic"
    assert detect_webhook_format("https://webhook.site/abc-123") == "generic"


def test_has_exposures_for_rejected_lookups_alone() -> None:
    assert has_exposures({"findings": [], "rejected_accounts": 1})
    assert not has_exposures({"findings": [], "rejected_accounts": 0})


def test_has_exposures() -> None:
    assert not has_exposures([])
    assert not has_exposures([{"status": "safe"}])
    assert has_exposures([{"status": "pwned"}])
    assert has_exposures(["some-non-status-item"])

    assert not has_exposures(
        {
            "findings": [],
            "reused_groups": [],
            "strength_findings": [],
            "ad_findings": [],
            "wordlist_findings": [],
            "breach_findings": [],
        }
    )
    assert has_exposures({"findings": [{"account": "alice"}]})
    assert has_exposures({"reused_groups": [["a", "b"]]})
    assert has_exposures({"strength_findings": [{"account": "bob"}]})
    assert has_exposures({"findings": [], "ad_findings": [{"issue": "empty_ntlm"}]})
    assert has_exposures({"findings": [], "wordlist_findings": [{"match_type": "exact"}]})
    assert has_exposures(
        {
            "findings": [],
            "breach_findings": [
                {"source": "site_domain", "domain": "adobe.com", "breaches": ["Adobe"]}
            ],
        }
    )
    assert has_exposures(
        AuditSummary(
            total_entries=1,
            unique_passwords=1,
            compromised_entries=0,
            findings=[],
            breach_correlated_entries=1,
            breach_findings=[
                BreachCorrelationFinding(
                    name="Adobe",
                    username="alice@example.com",
                    source="site_domain",
                    domain="adobe.com",
                    breaches=["Adobe"],
                )
            ],
        )
    )
    assert not has_exposures(
        AuditSummary(
            total_entries=1,
            unique_passwords=1,
            compromised_entries=0,
            findings=[],
            breach_correlated_entries=0,
            breach_findings=[],
        )
    )

    assert not has_exposures({"new_exposures": 0})
    assert has_exposures({"new_exposures": 1})

    assert not has_exposures({"total_exposed_aliases": 0, "stealer_log_aliases": []})
    assert has_exposures({"total_exposed_aliases": 1})
    assert has_exposures({"stealer_log_aliases": {"alice": ["log"]}})

    assert not has_exposures({"breaches": [], "pastes": [], "stealer_logs": []})
    assert has_exposures({"breaches": [{"Name": "Adobe"}]})

    assert not has_exposures({})
    assert has_exposures({"alice": ["Adobe"]})
    assert not has_exposures("")


def test_build_webhook_payload() -> None:
    data = {"breaches": [{"Name": "Adobe"}]}
    slack_payload = build_webhook_payload(data, fmt="slack", title="Test Alert")
    assert slack_payload["text"].startswith("Test Alert:")
    assert slack_payload["blocks"][0]["text"]["text"] == "Test Alert"

    discord_payload = build_webhook_payload(data, fmt="discord", title="Test Alert")
    assert discord_payload["content"] == "Test Alert"
    assert discord_payload["embeds"][0]["color"] == 0xE74C3C

    generic_payload = build_webhook_payload(data, fmt="generic", title="Test Alert")
    assert generic_payload["source"] == "pwned"
    assert generic_payload["title"] == "Test Alert"
    assert "data" in generic_payload

    # Test summary truncation branch
    large_data = {"breaches": [{"Name": "X" * 2000}]}
    large_payload = build_webhook_payload(large_data, fmt="generic", title="Large")
    assert "..." in large_payload["summary"]


def test_send_webhook_notification_no_exposures(httpx_mock: Any) -> None:
    url = "https://hooks.slack.com/services/T/B/X"
    assert not send_webhook_notification(url, [])
    assert len(httpx_mock.get_requests()) == 0


def test_send_webhook_notification_success(httpx_mock: Any) -> None:
    url = "https://hooks.slack.com/services/T/B/X"
    httpx_mock.add_response(url=url, status_code=200, json={"ok": True})

    assert send_webhook_notification(url, [{"status": "pwned"}], fmt="auto")
    request = httpx_mock.get_request()
    assert request is not None
    assert request.method == "POST"


def test_send_webhook_notification_errors(httpx_mock: Any) -> None:
    url = "https://hooks.slack.com/services/T/B/X"
    httpx_mock.add_response(url=url, status_code=500)

    with pytest.raises(HIBPError):
        send_webhook_notification(url, [{"status": "pwned"}])

    httpx_mock.add_exception(
        httpx.RequestError("Connection failed", request=httpx.Request("POST", url))
    )
    with pytest.raises(HIBPError):
        send_webhook_notification(url, [{"status": "pwned"}])


def test_webhook_errors_do_not_expose_url_secrets(httpx_mock: Any) -> None:
    url = "https://hooks.slack.com/services/T0SECRET/B0SECRET/xoxSECRET?token=QSECRET"
    httpx_mock.add_response(url=url, status_code=404)

    with pytest.raises(HIBPError) as status_exc:
        send_webhook_notification(url, [{"status": "pwned"}])
    message = str(status_exc.value)
    assert "404" in message
    assert "hooks.slack.com" in message
    assert "SECRET" not in message
    assert status_exc.value.__cause__ is None
    assert status_exc.value.__suppress_context__

    httpx_mock.add_exception(
        httpx.ConnectError(f"failed for {url}", request=httpx.Request("POST", url))
    )
    with pytest.raises(HIBPError) as request_exc:
        send_webhook_notification(url, [{"status": "pwned"}])
    message = str(request_exc.value)
    assert "ConnectError" in message
    assert "hooks.slack.com" in message
    assert "SECRET" not in message
    assert request_exc.value.__cause__ is None
    assert request_exc.value.__suppress_context__


def test_send_webhook_notification_with_client(httpx_mock: Any) -> None:
    url = "https://hooks.slack.com/services/T/B/X"
    httpx_mock.add_response(url=url, status_code=200)
    client = httpx.Client()
    try:
        assert send_webhook_notification(url, [{"status": "pwned"}], client=client)
    finally:
        client.close()


def test_webhook_constants_and_expanded_detection() -> None:
    assert WEBHOOK_FORMATS == ("auto", "slack", "discord", "teams", "pagerduty", "generic")
    assert PAGERDUTY_EVENTS_URL == "https://events.pagerduty.com/v2/enqueue"
    assert DEFAULT_GITHUB_API_URL == "https://api.github.com"

    # Microsoft Teams O365 connector & Power Automate / Logic Apps workflows
    assert (
        detect_webhook_format("https://contoso.webhook.office.com/webhookb2/abc/IncomingWebhook/1")
        == "teams"
    )
    assert (
        detect_webhook_format(
            "https://prod-01.westus.logic.azure.com:443/workflows/abc/triggers/manual/paths/invoke"
        )
        == "teams"
    )
    assert (
        detect_webhook_format(
            "https://default123.environment.api.powerplatform.com/powerautomate/Workflows/abc/invoke"
        )
        == "teams"
    )
    assert detect_webhook_format("https://webhook.office.com/webhookb2/abc") == "generic"
    assert detect_webhook_format("https://prod-01.westus.logic.azure.com/api/other") == "generic"
    assert (
        detect_webhook_format("https://default123.environment.api.powerplatform.com/api/other")
        == "generic"
    )

    # PagerDuty US & EU Events API v2
    assert detect_webhook_format("https://events.pagerduty.com/v2/enqueue") == "pagerduty"
    assert detect_webhook_format("https://events.eu.pagerduty.com/v2/enqueue") == "pagerduty"
    assert detect_webhook_format("https://events.pagerduty.com/v1/enqueue") == "generic"


def test_build_webhook_payload_teams_and_pagerduty() -> None:
    data = {"breaches": [{"Name": "Adobe"}]}
    long_title = "T" * 1200

    teams_payload = build_webhook_payload(data, fmt="teams", title=long_title)
    assert teams_payload["type"] == "message"
    assert len(teams_payload["attachments"]) == 1
    attachment = teams_payload["attachments"][0]
    assert attachment["contentType"] == "application/vnd.microsoft.card.adaptive"
    assert attachment["contentUrl"] is None
    card = attachment["content"]
    assert card["$schema"] == "http://adaptivecards.io/schemas/adaptive-card.json"
    assert card["type"] == "AdaptiveCard"
    assert card["version"] == "1.4"
    assert len(card["body"]) == 2
    assert card["body"][0] == {
        "type": "TextBlock",
        "text": "T" * 256,
        "weight": "Bolder",
        "size": "Medium",
        "wrap": True,
    }
    assert card["body"][1]["type"] == "TextBlock"
    assert card["body"][1]["wrap"] is True
    assert card["body"][1]["fontType"] == "Monospace"
    assert "Adobe" in card["body"][1]["text"]

    # PagerDuty requires non-empty routing_key
    for bad_key in (None, "", "   "):
        with pytest.raises(
            ValueError, match="PagerDuty notifications require a non-empty routing_key."
        ):
            build_webhook_payload(data, fmt="pagerduty", routing_key=bad_key)

    pd_payload = build_webhook_payload(
        data,
        fmt="pagerduty",
        title=long_title,
        routing_key="  pd-routing-key-123  ",
    )
    assert pd_payload["routing_key"] == "pd-routing-key-123"
    assert pd_payload["event_action"] == "trigger"
    assert "dedup_key" not in pd_payload
    assert pd_payload["payload"]["summary"] == "T" * 1024
    assert pd_payload["payload"]["source"] == "pwned"
    assert pd_payload["payload"]["severity"] == "error"
    assert pd_payload["payload"]["custom_details"]["data"] == data
    assert "Adobe" in pd_payload["payload"]["custom_details"]["summary"]

    pd_custom = build_webhook_payload(
        data,
        fmt="pagerduty",
        title="Critical Alert",
        routing_key="pd-key",
        severity="critical",
        dedup_key="pwned-dedup-42",
    )
    assert pd_custom["dedup_key"] == "pwned-dedup-42"
    assert pd_custom["payload"]["severity"] == "critical"


def test_send_webhook_notification_teams_and_pagerduty(httpx_mock: Any) -> None:
    teams_url = "https://contoso.webhook.office.com/webhookb2/abc"
    httpx_mock.add_response(url=teams_url, status_code=200)
    assert send_webhook_notification(teams_url, [{"status": "pwned"}], fmt="auto")
    req_teams = httpx_mock.get_requests()[0]
    body_teams = json.loads(req_teams.content.decode("utf-8"))
    assert body_teams["type"] == "message"
    assert body_teams["attachments"][0]["content"]["type"] == "AdaptiveCard"

    pd_url = PAGERDUTY_EVENTS_URL
    httpx_mock.add_response(url=pd_url, status_code=202, json={"status": "success"})
    assert send_webhook_notification(
        pd_url,
        [{"status": "pwned"}],
        fmt="auto",
        title="PD Alert",
        routing_key="rk-123",
        severity="warning",
        dedup_key="dk-1",
    )
    req_pd = httpx_mock.get_requests()[1]
    body_pd = json.loads(req_pd.content.decode("utf-8"))
    assert body_pd["routing_key"] == "rk-123"
    assert body_pd["dedup_key"] == "dk-1"
    assert body_pd["payload"]["severity"] == "warning"
    assert body_pd["payload"]["summary"] == "PD Alert"


def test_email_notify_config_validation_and_redaction() -> None:
    cfg = EmailNotifyConfig(
        host="  smtp.example.com  ",
        from_addr="  alerts@example.com  ",
        to_addrs=["  sec@example.com  ", "ops@example.com"],
        username="alerts",
        password="super-secret-smtp-password",
    )
    assert cfg.host == "smtp.example.com"
    assert cfg.port == 587
    assert cfg.from_addr == "alerts@example.com"
    assert cfg.to_addrs == ["sec@example.com", "ops@example.com"]
    assert cfg.use_tls is True
    assert cfg.use_ssl is False
    assert "super-secret-smtp-password" not in repr(cfg)

    with pytest.raises(ValidationError):
        EmailNotifyConfig(host="   ", from_addr="a@b.com", to_addrs=["c@d.com"])
    with pytest.raises(ValidationError):
        EmailNotifyConfig(host="smtp.example.com", from_addr="", to_addrs=["c@d.com"])
    with pytest.raises(ValidationError):
        EmailNotifyConfig(
            host="smtp.example.com", port=0, from_addr="a@b.com", to_addrs=["c@d.com"]
        )
    with pytest.raises(ValidationError):
        EmailNotifyConfig(
            host="smtp.example.com", port=70000, from_addr="a@b.com", to_addrs=["c@d.com"]
        )
    with pytest.raises(ValidationError):
        EmailNotifyConfig(host="smtp.example.com", from_addr="a@b.com", to_addrs=[])
    with pytest.raises(ValidationError):
        EmailNotifyConfig(host="smtp.example.com", from_addr="a@b.com", to_addrs=["a@b.com", "  "])
    with pytest.raises(ValidationError, match=r"use_tls and use_ssl cannot both be True\."):
        EmailNotifyConfig(
            host="smtp.example.com",
            from_addr="a@b.com",
            to_addrs=["c@d.com"],
            use_tls=True,
            use_ssl=True,
        )
    with pytest.raises(
        ValidationError,
        match=r"Both username and password must be provided together for SMTP auth\.",
    ):
        EmailNotifyConfig(
            host="smtp.example.com",
            from_addr="a@b.com",
            to_addrs=["c@d.com"],
            username="user-only",
        )
    with pytest.raises(
        ValidationError,
        match=r"Both username and password must be provided together for SMTP auth\.",
    ):
        EmailNotifyConfig(
            host="smtp.example.com",
            from_addr="a@b.com",
            to_addrs=["c@d.com"],
            password="password-only",
        )


def test_email_notify_config_hides_secrets_in_validation_errors() -> None:
    smtp_cred = "SMTPSECRET99"
    with pytest.raises(ValidationError) as exc_info:
        EmailNotifyConfig(
            host="smtp.example.com",
            from_addr="a@b.com",
            to_addrs=["c@d.com"],
            password=smtp_cred,
        )
    assert smtp_cred not in str(exc_info.value)
    assert smtp_cred not in repr(exc_info.value)


def test_email_notify_config_refuses_cleartext_smtp_auth() -> None:
    smtp_cred = "smtp-cred-value"
    with pytest.raises(
        ValidationError,
        match=(
            r"SMTP authentication requires use_tls or use_ssl unless "
            r"allow_insecure_auth is True\."
        ),
    ):
        EmailNotifyConfig(
            host="localhost",
            port=25,
            from_addr="alerts@example.com",
            to_addrs=["sec@example.com"],
            username="alerts",
            password=smtp_cred,
            use_tls=False,
            use_ssl=False,
        )

    opted_in = EmailNotifyConfig(
        host="localhost",
        port=25,
        from_addr="alerts@example.com",
        to_addrs=["sec@example.com"],
        username="alerts",
        password=smtp_cred,
        use_tls=False,
        use_ssl=False,
        allow_insecure_auth=True,
    )
    assert opted_in.username == "alerts"
    assert opted_in.password == smtp_cred
    assert opted_in.use_tls is False
    assert opted_in.use_ssl is False
    assert opted_in.allow_insecure_auth is True

    unauthenticated = EmailNotifyConfig(
        host="localhost",
        port=25,
        from_addr="alerts@example.com",
        to_addrs=["sec@example.com"],
        use_tls=False,
        use_ssl=False,
    )
    assert unauthenticated.username is None
    assert unauthenticated.password is None
    assert unauthenticated.allow_insecure_auth is False

    starttls = EmailNotifyConfig(
        host="smtp.example.com",
        from_addr="alerts@example.com",
        to_addrs=["sec@example.com"],
        username="alerts",
        password=smtp_cred,
        use_tls=True,
        use_ssl=False,
    )
    assert starttls.use_tls is True

    implicit_ssl = EmailNotifyConfig(
        host="smtp.example.com",
        port=465,
        from_addr="alerts@example.com",
        to_addrs=["sec@example.com"],
        username="alerts",
        password=smtp_cred,
        use_tls=False,
        use_ssl=True,
    )
    assert implicit_ssl.use_ssl is True


class _FakeSMTP:
    def __init__(
        self,
        host: str,
        port: int,
        *,
        timeout: float,
        context: ssl.SSLContext | None = None,
        ssl_mode: bool = False,
        fail_with: Exception | None = None,
    ) -> None:
        self.host = host
        self.port = port
        self.timeout = timeout
        self.context = context
        self.ssl_mode = ssl_mode
        self.fail_with = fail_with
        self.starttls_calls: list[ssl.SSLContext | None] = []
        self.login_calls: list[tuple[str, str]] = []
        self.sent_messages: list[EmailMessage] = []
        self.closed = False

    def __enter__(self) -> _FakeSMTP:
        return self

    def __exit__(self, *_args: object) -> None:
        self.closed = True

    def starttls(self, *, context: ssl.SSLContext | None = None) -> None:
        self.starttls_calls.append(context)

    def login(self, user: str, password: str) -> None:
        self.login_calls.append((user, password))

    def send_message(self, msg: EmailMessage) -> None:
        if self.fail_with is not None:
            raise self.fail_with
        self.sent_messages.append(msg)


def _cleartext_auth_config_via_model_copy() -> EmailNotifyConfig:
    validated = EmailNotifyConfig(
        host="localhost",
        port=25,
        from_addr="alerts@example.com",
        to_addrs=["sec@example.com"],
        username="alerts",
        password="CLEARTEXTSECRET99",
    )
    return validated.model_copy(update={"use_tls": False})


def _cleartext_auth_config_via_model_construct() -> EmailNotifyConfig:
    return EmailNotifyConfig.model_construct(
        host="localhost",
        port=25,
        from_addr="alerts@example.com",
        to_addrs=["sec@example.com"],
        username="alerts",
        password="CLEARTEXTSECRET99",
        use_tls=False,
        use_ssl=False,
    )


@pytest.mark.parametrize(
    "make_config",
    [_cleartext_auth_config_via_model_copy, _cleartext_auth_config_via_model_construct],
)
def test_send_email_refuses_cleartext_login_when_validation_was_skipped(
    monkeypatch: pytest.MonkeyPatch, make_config: Any
) -> None:
    created: list[_FakeSMTP] = []

    def fake_smtp(host: str, port: int, timeout: float = 30.0) -> _FakeSMTP:
        inst = _FakeSMTP(host, port, timeout=timeout)
        created.append(inst)
        return inst

    monkeypatch.setattr(smtplib, "SMTP", fake_smtp)
    config = make_config()
    assert config.use_tls is False
    assert config.use_ssl is False
    assert config.allow_insecure_auth is False

    with pytest.raises(HIBPError, match="requires use_tls or use_ssl") as exc_info:
        send_email_notification(config, {"new_exposures": 1})

    assert "CLEARTEXTSECRET99" not in str(exc_info.value)
    assert "CLEARTEXTSECRET99" not in repr(exc_info.value)
    assert [conn.login_calls for conn in created] == [[] for _ in created]
    assert [conn.sent_messages for conn in created] == [[] for _ in created]


def test_send_email_allows_cleartext_login_when_opted_in(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    created: list[_FakeSMTP] = []

    def fake_smtp(host: str, port: int, timeout: float = 30.0) -> _FakeSMTP:
        inst = _FakeSMTP(host, port, timeout=timeout)
        created.append(inst)
        return inst

    monkeypatch.setattr(smtplib, "SMTP", fake_smtp)
    config = _cleartext_auth_config_via_model_copy().model_copy(
        update={"allow_insecure_auth": True}
    )

    assert send_email_notification(config, {"new_exposures": 1}) is True
    assert len(created) == 1
    assert created[0].starttls_calls == []
    assert created[0].login_calls == [("alerts", "CLEARTEXTSECRET99")]
    assert len(created[0].sent_messages) == 1


def test_partial_email_refusal_is_a_delivery_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    config = EmailNotifyConfig(
        host="smtp.example.test",
        from_addr="alerts@example.test",
        to_addrs=["a@example.test", "b@example.test"],
    )
    monkeypatch.setattr(smtplib, "SMTP", _FakeSMTP)
    monkeypatch.setattr(
        _FakeSMTP, "send_message", lambda self, msg: {"b@example.test": (550, b"Rejected")}
    )
    with pytest.raises(HIBPError, match="refused"):
        send_email_notification(config, {"new_exposures": 1})


def test_send_email_notification_modes_and_errors(monkeypatch: pytest.MonkeyPatch) -> None:
    created: list[_FakeSMTP] = []

    def fake_smtp(host: str, port: int, timeout: float = 30.0) -> _FakeSMTP:
        inst = _FakeSMTP(host, port, timeout=timeout, ssl_mode=False)
        created.append(inst)
        return inst

    def fake_smtp_ssl(
        host: str,
        port: int,
        timeout: float = 30.0,
        context: ssl.SSLContext | None = None,
    ) -> _FakeSMTP:
        inst = _FakeSMTP(host, port, timeout=timeout, context=context, ssl_mode=True)
        created.append(inst)
        return inst

    monkeypatch.setattr(smtplib, "SMTP", fake_smtp)
    monkeypatch.setattr(smtplib, "SMTP_SSL", fake_smtp_ssl)

    # No exposures -> False, no connection
    cfg_tls = EmailNotifyConfig(
        host="smtp.example.com",
        port=587,
        from_addr="alerts@example.com",
        to_addrs=["sec@example.com", "ops@example.com"],
        username="alerts",
        password="secret",
        use_tls=True,
        use_ssl=False,
    )
    assert send_email_notification(cfg_tls, []) is False
    assert created == []

    # STARTTLS + auth
    data = {"breaches": [{"Name": "Adobe"}]}
    assert send_email_notification(cfg_tls, data, title="Custom Email Title", timeout=12.5) is True
    assert len(created) == 1
    tls_conn = created[0]
    assert tls_conn.ssl_mode is False
    assert tls_conn.host == "smtp.example.com"
    assert tls_conn.port == 587
    assert tls_conn.timeout == 12.5
    assert len(tls_conn.starttls_calls) == 1
    assert isinstance(tls_conn.starttls_calls[0], ssl.SSLContext)
    assert tls_conn.login_calls == [("alerts", "secret")]
    assert len(tls_conn.sent_messages) == 1
    sent_msg = tls_conn.sent_messages[0]
    assert sent_msg["Subject"] == "Custom Email Title"
    assert sent_msg["From"] == "alerts@example.com"
    assert sent_msg["To"] == "sec@example.com, ops@example.com"
    assert "Adobe" in sent_msg.get_content()
    assert tls_conn.closed is True

    # Plain SMTP (no TLS, no auth)
    cfg_plain = EmailNotifyConfig(
        host="localhost",
        port=25,
        from_addr="alerts@example.com",
        to_addrs=["sec@example.com"],
        use_tls=False,
        use_ssl=False,
    )
    assert send_email_notification(cfg_plain, data) is True
    plain_conn = created[1]
    assert plain_conn.ssl_mode is False
    assert plain_conn.starttls_calls == []
    assert plain_conn.login_calls == []
    assert len(plain_conn.sent_messages) == 1

    # Implicit SSL + auth
    cfg_ssl = EmailNotifyConfig(
        host="smtp.example.com",
        port=465,
        from_addr="alerts@example.com",
        to_addrs=["sec@example.com"],
        username="ssl-user",
        password="ssl-password",
        use_tls=False,
        use_ssl=True,
    )
    assert send_email_notification(cfg_ssl, data) is True
    ssl_conn = created[2]
    assert ssl_conn.ssl_mode is True
    assert isinstance(ssl_conn.context, ssl.SSLContext)
    assert ssl_conn.starttls_calls == []
    assert ssl_conn.login_calls == [("ssl-user", "ssl-password")]
    assert len(ssl_conn.sent_messages) == 1

    # SMTPException wrapped in HIBPError
    def fake_smtp_fail(host: str, port: int, timeout: float = 30.0) -> _FakeSMTP:
        return _FakeSMTP(
            host,
            port,
            timeout=timeout,
            fail_with=smtplib.SMTPServerDisconnected("server closed"),
        )

    monkeypatch.setattr(smtplib, "SMTP", fake_smtp_fail)
    with pytest.raises(HIBPError, match="Email notification failed:"):
        send_email_notification(cfg_plain, data)

    # OSError during connect wrapped in HIBPError
    def fake_smtp_oserror(host: str, port: int, timeout: float = 30.0) -> _FakeSMTP:
        raise OSError("connection refused")

    monkeypatch.setattr(smtplib, "SMTP", fake_smtp_oserror)
    with pytest.raises(HIBPError, match="Email notification failed: connection refused"):
        send_email_notification(cfg_plain, data)


def test_github_issue_notify_config_validation_and_redaction() -> None:
    expected_auth = "ghp_secret_val"
    cfg = GitHubIssueNotifyConfig(repo="  octocat/hello-world  ", token=f"  {expected_auth}  ")
    assert cfg.repo == "octocat/hello-world"
    assert cfg.token == expected_auth
    assert cfg.labels == ["security", "pwned"]
    assert cfg.api_base_url == DEFAULT_GITHUB_API_URL
    assert cfg.dedup_title is True
    assert expected_auth not in repr(cfg)

    for bad_repo in ("", "   ", "noslash", "owner/", "/repo", "a/b/c", "my owner/repo", "a/b c"):
        with pytest.raises(ValidationError, match=r"GitHub repo must be in 'owner/repo' format\."):
            GitHubIssueNotifyConfig(repo=bad_repo, token="ghp_tok")

    with pytest.raises(ValidationError):
        GitHubIssueNotifyConfig(repo="owner/repo", token="   ")


@pytest.mark.parametrize(
    "repo",
    ["owner/repo?foo=1", "owner/repo#fragment", "owner/r%2Fname", "a?b/repo", "../repo", "a/."],
)
def test_github_repo_rejects_url_syntax(repo: str) -> None:
    with pytest.raises(ValidationError, match="GitHub repo"):
        GitHubIssueNotifyConfig(repo=repo, token="ghp_tok")


def test_github_issue_notify_config_hides_token_in_validation_errors() -> None:
    gh_cred = "GHSECRET99"
    with pytest.raises(ValidationError) as exc_info:
        GitHubIssueNotifyConfig.model_validate({"token": gh_cred})
    assert gh_cred not in str(exc_info.value)
    assert gh_cred not in repr(exc_info.value)


def test_email_notify_config_repr_hides_username() -> None:
    user_cred = "SMTPUSERSECRET99"
    cfg = EmailNotifyConfig(
        host="smtp.example.com",
        from_addr="a@example.com",
        to_addrs=["b@example.com"],
        username=user_cred,
        password="pw",
    )
    assert user_cred not in repr(cfg)
    assert user_cred not in str(cfg)


def test_github_issue_notify_config_repr_hides_api_base_url() -> None:
    url_cred = "URLSECRET99"
    cfg = GitHubIssueNotifyConfig(
        repo="o/r", token="ghp_tok", api_base_url=f"https://user:{url_cred}@ghe.example.com"
    )
    assert url_cred not in repr(cfg)
    assert url_cred not in str(cfg)


@pytest.mark.parametrize("dedup_title", [True, False])
def test_github_issue_errors_do_not_expose_url_userinfo(dedup_title: bool) -> None:
    url_cred = "URLSECRET99"
    cfg = GitHubIssueNotifyConfig(
        repo="o/r",
        token="ghp_tok",
        allow_public_repo=True,
        api_base_url=f"https://user:{url_cred}@ghe.example.com/api/v3",
        dedup_title=dedup_title,
    )
    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(401)

    with (
        httpx.Client(transport=httpx.MockTransport(handler)) as client,
        pytest.raises(HIBPError, match="401") as exc_info,
    ):
        send_github_issue_notification(cfg, {"breaches": [{"Name": "Adobe"}]}, client=client)

    assert url_cred not in str(exc_info.value)
    assert url_cred not in str(exc_info.value.__cause__)
    # The URL credentials are still sent, as Basic auth.
    assert requests[0].headers["authorization"] == httpx.BasicAuth("user", url_cred)._auth_header
    assert requests[0].url.host == "ghe.example.com"
    assert requests[0].url.path == "/api/v3/repos/o/r/issues"


def test_github_issue_comment_keeps_url_userinfo_auth() -> None:
    cfg = GitHubIssueNotifyConfig(
        repo="o/r",
        token="ghp_tok",
        allow_public_repo=True,
        api_base_url="https://user:p%40ss@ghe.example.com",
    )
    expected = httpx.BasicAuth("user", "p@ss")._auth_header
    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        if request.method == "GET":
            return httpx.Response(200, json=[{"title": "pwned Exposure Alert", "number": 7}])
        return httpx.Response(201, json={"html_url": "https://ghe.example.com/c/1"})

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        send_github_issue_notification(cfg, {"breaches": [{"Name": "Adobe"}]}, client=client)

    assert [r.headers["authorization"] for r in requests] == [expected, expected]


def test_send_github_issue_notification_create_comment_and_errors(httpx_mock: Any) -> None:
    cfg = GitHubIssueNotifyConfig(
        repo="acme/sec-alerts", token="ghp_token_123", allow_public_repo=True
    )
    data = {"breaches": [{"Name": "Adobe"}]}

    # Invalid api_base_url rejected before checking exposures
    insecure_cfg = GitHubIssueNotifyConfig(
        repo="acme/sec-alerts",
        token="ghp_token_123",
        allow_public_repo=True,
        api_base_url="http://ghe.local/api/v3",
    )
    with pytest.raises(ValueError, match="https"):
        send_github_issue_notification(insecure_cfg, data)

    # No exposures -> None, 0 requests
    assert send_github_issue_notification(cfg, []) is None
    assert len(httpx_mock.get_requests()) == 0

    # dedup_title=True, no matching open issue (PRs, wrong title, non-int number ignored)
    issues_url = "https://api.github.com/repos/acme/sec-alerts/issues"
    httpx_mock.add_response(
        method="GET",
        url=f"{issues_url}?state=open&per_page=100&labels=security%2Cpwned",
        json=[
            {"title": "pwned Exposure Alert", "number": 1, "pull_request": {"url": "..."}},
            {"title": "Other Issue", "number": 2},
            {"title": "pwned Exposure Alert", "number": "not-an-int"},
        ],
    )
    httpx_mock.add_response(
        method="POST",
        url=issues_url,
        status_code=201,
        json={"number": 42, "html_url": "https://github.com/acme/sec-alerts/issues/42"},
    )
    created = send_github_issue_notification(cfg, data)
    assert created == {
        "action": "created",
        "number": 42,
        "url": "https://github.com/acme/sec-alerts/issues/42",
    }
    reqs = httpx_mock.get_requests()
    assert len(reqs) == 2
    assert reqs[0].headers["Authorization"] == "Bearer ghp_token_123"
    assert reqs[0].headers["Accept"] == "application/vnd.github+json"
    assert reqs[0].headers["X-GitHub-Api-Version"] == "2022-11-28"
    post_body = json.loads(reqs[1].content.decode("utf-8"))
    assert post_body["title"] == "pwned Exposure Alert"
    assert post_body["labels"] == ["security", "pwned"]
    assert "Adobe" in post_body["body"]

    # dedup_title=True, matching open issue found -> comments on existing issue
    httpx_mock.add_response(
        method="GET",
        url=f"{issues_url}?state=open&per_page=100&labels=security%2Cpwned",
        json=[{"title": "pwned Exposure Alert", "number": 7}],
    )
    httpx_mock.add_response(
        method="POST",
        url=f"{issues_url}/7/comments",
        status_code=201,
        json={"html_url": "https://github.com/acme/sec-alerts/issues/7#issuecomment-99"},
    )
    commented = send_github_issue_notification(cfg, data)
    assert commented == {
        "action": "commented",
        "number": 7,
        "url": "https://github.com/acme/sec-alerts/issues/7#issuecomment-99",
    }

    # dedup_title=True paginates past 100 open issues to find a match on page 2
    full_page_other = [{"title": f"Other Issue {idx}", "number": 100 + idx} for idx in range(100)]
    httpx_mock.add_response(
        method="GET",
        url=f"{issues_url}?state=open&per_page=100&labels=security%2Cpwned",
        json=full_page_other,
    )
    httpx_mock.add_response(
        method="GET",
        url=f"{issues_url}?state=open&per_page=100&labels=security%2Cpwned&page=2",
        json=[{"title": "pwned Exposure Alert", "number": 205}],
    )
    httpx_mock.add_response(
        method="POST",
        url=f"{issues_url}/205/comments",
        status_code=201,
        json={"html_url": "https://github.com/acme/sec-alerts/issues/205#issuecomment-1"},
    )
    commented_p2 = send_github_issue_notification(cfg, data)
    assert commented_p2 == {
        "action": "commented",
        "number": 205,
        "url": "https://github.com/acme/sec-alerts/issues/205#issuecomment-1",
    }

    # dedup_title=True exhausts page 2 cleanly and creates a new issue when no match exists
    httpx_mock.add_response(
        method="GET",
        url=f"{issues_url}?state=open&per_page=100&labels=security%2Cpwned",
        json=full_page_other,
    )
    httpx_mock.add_response(
        method="GET",
        url=f"{issues_url}?state=open&per_page=100&labels=security%2Cpwned&page=2",
        json=[],
    )
    httpx_mock.add_response(
        method="POST",
        url=issues_url,
        status_code=201,
        json={"number": 300, "html_url": "https://github.com/acme/sec-alerts/issues/300"},
    )
    created_after_p2 = send_github_issue_notification(cfg, data)
    assert created_after_p2 == {
        "action": "created",
        "number": 300,
        "url": "https://github.com/acme/sec-alerts/issues/300",
    }

    # dedup_title=False with injected client (client must NOT be closed!)
    no_dedup_cfg = GitHubIssueNotifyConfig(
        repo="acme/sec-alerts",
        token="ghp_token_123",
        allow_public_repo=True,
        dedup_title=False,
    )
    httpx_mock.add_response(
        method="POST",
        url=issues_url,
        status_code=201,
        json={"number": 100, "html_url": "https://github.com/acme/sec-alerts/issues/100"},
    )
    client = httpx.Client()
    try:
        res_injected = send_github_issue_notification(no_dedup_cfg, data, client=client)
        assert res_injected == {
            "action": "created",
            "number": 100,
            "url": "https://github.com/acme/sec-alerts/issues/100",
        }
        assert not client.is_closed
    finally:
        client.close()

    # HTTPStatusError and RequestError wrapped in HIBPError
    httpx_mock.add_response(method="POST", url=issues_url, status_code=403)
    with pytest.raises(HIBPError, match="GitHub issue notification failed:"):
        send_github_issue_notification(no_dedup_cfg, data)

    httpx_mock.add_exception(
        httpx.RequestError("network down", request=httpx.Request("POST", issues_url))
    )
    with pytest.raises(HIBPError, match="GitHub issue notification failed:"):
        send_github_issue_notification(no_dedup_cfg, data)


@pytest.mark.parametrize("stage", ["list", "create", "comment"])
@pytest.mark.parametrize("raw", [b"bad", b"[" * 20000 + b"]" * 20000], ids=["invalid", "deep"])
def test_github_bad_json_is_notification_error(httpx_mock: Any, stage: str, raw: bytes) -> None:
    cfg = GitHubIssueNotifyConfig(
        repo="acme/test", token="fake", allow_public_repo=True, dedup_title=stage != "create"
    )
    if stage == "comment":
        httpx_mock.add_response(json=[{"title": "Alert", "number": 1}])
    httpx_mock.add_response(content=raw)
    with pytest.raises(HIBPError, match="GitHub"):
        send_github_issue_notification(cfg, ["exposure"], title="Alert")


@pytest.mark.parametrize(
    "payload",
    [{"unexpected": "object"}, "text", None, [[]], ["text"], [{"title": "Other"}, 1]],
)
def test_github_malformed_search_response_posts_nothing(httpx_mock: Any, payload: Any) -> None:
    cfg = GitHubIssueNotifyConfig(repo="acme/test", token="fake", allow_public_repo=True)
    httpx_mock.add_response(method="GET", content=json.dumps(payload).encode())
    with pytest.raises(HIBPError, match="invalid search response"):
        send_github_issue_notification(cfg, ["exposure"], title="Alert")
    assert [request.method for request in httpx_mock.get_requests()] == ["GET"]


@pytest.mark.parametrize(
    ("comment", "payload"),
    [(True, []), (False, []), (False, {}), (False, {"number": True}), (False, {"number": 2.5})],
)
def test_github_invalid_post_response(httpx_mock: Any, comment: bool, payload: Any) -> None:
    cfg = GitHubIssueNotifyConfig(
        repo="acme/test", token="fake", allow_public_repo=True, dedup_title=comment
    )
    if comment:
        httpx_mock.add_response(json=[{"title": "Alert", "number": 1}])
    httpx_mock.add_response(json=payload)
    with pytest.raises(HIBPError, match="GitHub"):
        send_github_issue_notification(cfg, ["exposure"], title="Alert")


def test_webhook_summary_stops_encoding_after_limit(monkeypatch: pytest.MonkeyPatch) -> None:
    rows = ["東京" * 20] * 10000
    expected = json.dumps(rows, indent=2)[:1797] + "..."
    original = json.JSONEncoder.iterencode
    emitted = 0

    def trace(self: json.JSONEncoder, data: Any, **kwargs: Any) -> Any:
        nonlocal emitted
        for chunk in original(self, data, **kwargs):
            emitted += len(chunk)
            yield chunk

    monkeypatch.setattr(json.JSONEncoder, "iterencode", trace)
    payload = build_webhook_payload(rows, fmt="slack")
    assert payload["blocks"][1]["text"]["text"] == expected
    assert emitted < 2200


@pytest.mark.parametrize("invalid", [True, False, 0, -1])
def test_github_dedup_skips_invalid_issue_numbers(httpx_mock: Any, invalid: int) -> None:
    cfg = GitHubIssueNotifyConfig(repo="acme/test", token="fake", allow_public_repo=True)
    httpx_mock.add_response(json=[{"title": "Alert", "number": n} for n in (invalid, 42)])
    httpx_mock.add_response(json={})
    result = send_github_issue_notification(cfg, ["exposure"], title="Alert")
    assert httpx_mock.get_requests()[-1].url.path == "/repos/acme/test/issues/42/comments"
    assert result is not None and result["number"] == 42


def test_github_dedup_stops_on_repeated_full_page(httpx_mock: Any) -> None:
    cfg = GitHubIssueNotifyConfig(repo="acme/test", token="fake", allow_public_repo=True)
    page = [{"title": "Other", "number": n} for n in range(1, 101)]
    for _ in range(2):
        httpx_mock.add_response(method="GET", json=page)
    with pytest.raises(HIBPError, match="repeated"):
        send_github_issue_notification(cfg, ["exposure"], title="Alert")
    assert len(httpx_mock.get_requests()) == 2


def test_github_dedup_without_labels_searches_all_open_issues(httpx_mock: Any) -> None:
    cfg = GitHubIssueNotifyConfig(repo="acme/test", token="fake", labels=[], allow_public_repo=True)
    httpx_mock.add_response(method="GET", json=[{"title": "Alert", "number": 7}])
    httpx_mock.add_response(method="POST", json={})

    result = send_github_issue_notification(cfg, ["exposure"], title="Alert")

    search, comment = httpx_mock.get_requests()
    assert dict(search.url.params) == {"state": "open", "per_page": "100"}
    assert comment.url.path == "/repos/acme/test/issues/7/comments"
    assert result is not None and result["number"] == 7


@pytest.mark.parametrize("authority", ["example.test:bad", "example.test:65536", ":443", "[::1"])
def test_webhook_rejects_malformed_authority_before_dispatch(authority: str) -> None:
    with pytest.raises(ValueError, match="Invalid webhook URL"):
        validate_webhook_url(f"https://{authority}/hook")
    assert validate_webhook_url("https://[::1]:443/hook") == "https://[::1]:443/hook"
