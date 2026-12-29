"""Phase 1 security baseline: Splunk certificate checks cannot be disabled without an explicit lab opt-in."""
import pytest

from aegis.infra.splunk_source import SplunkAuthError, SplunkConfig, SplunkConsumer


def test_tls_off_refused_without_lab_opt_in():
    with pytest.raises(SplunkAuthError, match="AEGIS_ALLOW_INSECURE_TLS"):
        SplunkConsumer(SplunkConfig(verify_tls=False))


def test_tls_off_allowed_with_explicit_lab_opt_in():
    SplunkConsumer(SplunkConfig(verify_tls=False, allow_insecure_tls=True))


def test_tls_on_by_default():
    consumer = SplunkConsumer(SplunkConfig())
    import ssl
    assert consumer._ssl_ctx.verify_mode == ssl.CERT_REQUIRED


def test_env_var_disable_without_opt_in_is_refused(monkeypatch):
    monkeypatch.setenv("SPLUNK_VERIFY_TLS", "false")
    monkeypatch.delenv("AEGIS_ALLOW_INSECURE_TLS", raising=False)
    with pytest.raises(SplunkAuthError):
        SplunkConsumer()
