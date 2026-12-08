# tests/test_services_check_device_keys.py
"""Contract tests for the ``check_device_keys`` action."""

from __future__ import annotations

import json
from types import SimpleNamespace
from typing import Any

import pytest
import voluptuous as vol
from homeassistant.core import ServiceCall, SupportsResponse
from homeassistant.exceptions import HomeAssistantError, ServiceValidationError

from custom_components.googlefindmy import const, services
from custom_components.googlefindmy.key_check import fingerprint
from tests.helpers.config_entries_stub import make_config_entry
from tests.helpers.service_doubles import FakeServiceRegistry

# Arbitrary test bytes, no real key material.
EIK = bytes(range(32))
BLOB = b"\xa1" * 60
DEVICE_ID = "device-1"
PAIR_DATE = 1794787200  # 2026-11-16 UTC


class _Resolver:
    """Resolver double: returns the identities it would use for the device."""

    def __init__(self) -> None:
        self.error: Exception | None = None
        self.calls: list[tuple[list[Any], Any]] = []

    async def _normalize_identities(self, items: list[Any], *, cache: Any) -> list[Any]:
        self.calls.append((items, cache))
        if self.error is not None:
            raise self.error
        return [
            SimpleNamespace(
                identity_key=EIK, pair_date=PAIR_DATE, secrets_creation_date=None
            )
        ]


class _Harness:
    """Registers the services against doubles and exposes the key check handler."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self.registered: dict[str, tuple[Any, Any, Any]] = {}
        self.resolver: _Resolver | None = _Resolver()
        self.cache = object()
        self.session = object()
        self.decrypt_calls: list[dict[str, Any]] = []
        self.fetch_calls: list[dict[str, Any]] = []
        self.identities = [
            SimpleNamespace(canonical_id="account:other", identity_key=None),
            SimpleNamespace(canonical_id=f"account:{DEVICE_ID}", identity_key=None),
        ]

        def _register_admin(
            _hass: Any,
            _domain: str,
            service: str,
            func: Any,
            schema: Any = None,
            supports_response: Any = SupportsResponse.NONE,
            **_kwargs: Any,
        ) -> None:
            self.registered[service] = (func, schema, supports_response)

        async def _decrypt(
            blob: bytes, version: int | None, **kwargs: Any
        ) -> list[bytes]:
            self.decrypt_calls.append({"blob": blob, "version": version, **kwargs})
            return [EIK]

        async def _fetch(**kwargs: Any) -> Any:
            self.fetch_calls.append(kwargs)
            raise ConnectionError("no network in tests")

        monkeypatch.setattr(services, "async_register_admin_service", _register_admin)
        monkeypatch.setattr(services, "async_decrypt_identity_key", _decrypt)
        monkeypatch.setattr(services, "async_fetch_device_list", _fetch)
        monkeypatch.setattr(
            services, "async_get_clientsession", lambda _hass: self.session
        )

        self.coordinator: Any = SimpleNamespace(
            get_device_display_name=lambda _id: "x",
            get_active_device_identities=lambda: list(self.identities),
            cache=self.cache,
            _device_location_data={
                DEVICE_ID: {
                    "identity_key": EIK,
                    "encrypted_identity_key": BLOB,
                    "owner_key_version": 3,
                    "pair_date": PAIR_DATE,
                }
            },
            data=[{"id": DEVICE_ID, "encrypted_identity_key": BLOB}],
            _last_device_list=[],
        )
        self.runtime = SimpleNamespace(coordinator=self.coordinator)
        entry = make_config_entry(entry_id="entry-1", runtime_data=self.runtime)
        manager = SimpleNamespace(
            async_entries=lambda _domain=None: [entry],
            async_get_entry=lambda _id: entry,
        )
        self.hass = SimpleNamespace(
            data={
                const.DOMAIN: {
                    "entries": {"entry-1": self.runtime},
                    const.DATA_EID_RESOLVER: self.resolver,
                }
            },
            services=FakeServiceRegistry(),
            config_entries=manager,
            config=SimpleNamespace(components=set()),
        )
        self.ctx = {
            "domain": const.DOMAIN,
            "resolve_canonical": lambda _hass, device_id: (device_id, device_id),
            "is_active_entry": lambda _entry: True,
            "primary_active_entry": lambda entries: entries[0] if entries else None,
            "opt": lambda _entry, _key, default: default,
            "default_map_view_token_expiration": False,
            "opt_map_view_token_expiration_key": const.OPT_MAP_VIEW_TOKEN_EXPIRATION,
            "redact_url_token": lambda url: url,
            "soft_migrate_entry": lambda *_args: None,
        }

    async def register(self) -> None:
        await services.async_register_services(self.hass, self.ctx)

    @property
    def handler(self) -> Any:
        return self.registered[services.SERVICE_CHECK_DEVICE_KEYS][0]

    def call(self, **data: Any) -> ServiceCall:
        schema = self.registered[services.SERVICE_CHECK_DEVICE_KEYS][1]
        return ServiceCall(data=schema({"device_id": DEVICE_ID, **data}))


@pytest.fixture
def harness(monkeypatch: pytest.MonkeyPatch) -> _Harness:
    return _Harness(monkeypatch)


@pytest.mark.asyncio
async def test_registered_through_the_admin_helper_with_a_required_response(
    harness: _Harness,
) -> None:
    await harness.register()
    _func, _schema, support = harness.registered[services.SERVICE_CHECK_DEVICE_KEYS]
    assert support is SupportsResponse.ONLY
    # Not through the plain registry: every caller must be an administrator.
    assert services.SERVICE_CHECK_DEVICE_KEYS not in {
        service for _domain, service in harness.hass.services.handlers
    }


@pytest.mark.asyncio
async def test_the_schema_requires_a_device_and_defaults_to_no_refresh(
    harness: _Harness,
) -> None:
    await harness.register()
    schema = harness.registered[services.SERVICE_CHECK_DEVICE_KEYS][1]
    assert schema({"device_id": "d"}) == {"device_id": "d", "refresh": False}
    assert schema({"device_id": "d", "refresh": True})["refresh"] is True
    with pytest.raises(vol.Invalid):
        schema({})
    with pytest.raises(vol.Invalid):
        schema({"device_id": "d", "unknown": 1})
    with pytest.raises(vol.Invalid):
        schema({"device_id": "d", "refresh": "perhaps"})


@pytest.mark.asyncio
async def test_the_report_compares_the_resolver_with_the_records(
    harness: _Harness,
) -> None:
    await harness.register()
    report = await harness.handler(harness.call())

    assert report["refresh"] is False
    assert report["resolver"]["identity_keys"] == [fingerprint(EIK)]
    assert report["resolver"]["pair_date"] == "2026-11-16"
    cache = report["sources"]["cache"]
    assert cache["resolver_key_found"] is True
    assert cache["plaintext_matches_encrypted"] is True
    assert report["sources"]["live"]["decrypts_to"] == [fingerprint(EIK)]
    assert report["sources"]["last"] == {"present": False}
    assert report["consistent"]["identity_key"] is True
    assert "fresh" not in report["sources"]
    assert harness.fetch_calls == []

    text = json.dumps(report)
    assert EIK.hex() not in text
    assert BLOB.hex() not in text


@pytest.mark.asyncio
async def test_the_resolver_is_asked_for_this_device_only(harness: _Harness) -> None:
    await harness.register()
    await harness.handler(harness.call())
    assert harness.resolver is not None
    items, cache = harness.resolver.calls[0]
    assert [item.canonical_id for item in items] == [f"account:{DEVICE_ID}"]
    assert cache is harness.cache


@pytest.mark.asyncio
async def test_the_decryption_uses_the_entry_cache_and_the_google_id(
    harness: _Harness,
) -> None:
    await harness.register()
    await harness.handler(harness.call())
    assert harness.decrypt_calls
    for call in harness.decrypt_calls:
        assert call == {
            "blob": BLOB,
            "version": call["version"],
            "cache": harness.cache,
            "canonical_id": DEVICE_ID,
        }
    assert [call["version"] for call in harness.decrypt_calls] == [3, None]


@pytest.mark.asyncio
async def test_the_device_list_is_fetched_only_on_request(harness: _Harness) -> None:
    await harness.register()
    report = await harness.handler(harness.call(refresh=True))

    assert harness.fetch_calls == [{"session": harness.session, "cache": harness.cache}]
    assert report["refresh"] is True
    # The double refuses the connection: the class is reported, the
    # comparison of the records still stands.
    assert report["fresh_error"] == "ConnectionError"
    assert report["registration"] is None
    assert report["sources"]["fresh"] == {"present": False}
    assert report["sources"]["cache"]["resolver_key_found"] is True


@pytest.mark.asyncio
@pytest.mark.parametrize("failure", ["no_resolver", "resolver_raises"])
async def test_no_resolver_key_is_a_finding_not_an_error(
    harness: _Harness, failure: str
) -> None:
    if failure == "no_resolver":
        harness.hass.data[const.DOMAIN].pop(const.DATA_EID_RESOLVER)
    else:
        assert harness.resolver is not None
        harness.resolver.error = RuntimeError("owner key lookup failed")
    await harness.register()
    report = await harness.handler(harness.call())

    assert report["resolver"]["identity_keys"] == []
    assert report["sources"]["cache"]["present"] is True
    assert report["sources"]["cache"]["resolver_key_found"] is None


@pytest.mark.asyncio
async def test_a_device_no_runtime_knows_is_a_translated_error(
    harness: _Harness,
) -> None:
    await harness.register()
    harness.runtime.coordinator = None
    with pytest.raises(ServiceValidationError) as raised:
        await harness.handler(harness.call())
    assert raised.value.translation_key == "device_not_found"
    assert harness.decrypt_calls == []


@pytest.mark.asyncio
async def test_an_unknown_device_is_a_translated_error(harness: _Harness) -> None:
    await harness.register()

    def _unknown(_hass: Any, _device_id: str) -> tuple[str, str]:
        raise HomeAssistantError("unknown")

    harness.ctx["resolve_canonical"] = _unknown
    with pytest.raises(ServiceValidationError) as raised:
        await harness.handler(harness.call(device_id="nope"))
    assert raised.value.translation_key == "device_not_found"
    assert harness.decrypt_calls == []
