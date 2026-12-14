"""
Regressions for the findings of the agent test bench run against a real Odoo 18 (December 2026).
Each test names the bypass it closes.
"""

import pytest

from odoo_safe_mcp.config import _parse_pii_mode, pii_mode_was_coerced
from odoo_safe_mcp.rules import (
    PII_REDACTED_VALUE,
    find_pii_name_search_oracle,
    find_pii_read_oracle,
    redact_pii_display_names,
    redact_pii_output,
    scrub_pii_text,
    strip_unsafe_read_context,
)


# --- show_vat / show_address context turns display_name into VAT + full address ---------------------

def test_display_context_flags_are_dropped_on_reads():
    kwargs = {"fields": ["display_name"], "context": {"show_vat": True, "show_address": 1, "show_email": True, "lang": "es_ES", "active_test": False}}
    out = strip_unsafe_read_context(kwargs)
    assert out["context"] == {"lang": "es_ES", "active_test": False}
    assert kwargs["context"]["show_vat"] is True  # input not mutated


# --- display_name / name_search oracle rebuilds an email char by char --------------------------------

@pytest.mark.parametrize(
    "model,method,args,kwargs",
    [
        ("res.partner", "search_count", [[["display_name", "=ilike", "ra%"]]], {}),
        ("res.partner", "search_read", [[["parent_id.display_name", "ilike", "@ejemplo"]]], {}),
        ("res.partner", "name_search", [], {"name": "@ejemplo"}),
        ("res.partner.bank", "name_search", ["60-1"], {}),
        ("sale.order", "search_count", [[["partner_id", "ilike", "rafa@"]]], {}),
        ("account.move", "search_read", [["|", ["state", "=", "posted"], ["commercial_partner_id", "=ilike", "a%"]]], {}),
        ("res.partner", "search_count", [[["user_ids", "ilike", "admin"]]], {}),
    ],
)
def test_name_search_oracles_are_blocked(model, method, args, kwargs):
    assert find_pii_name_search_oracle(model, method, args, kwargs)


@pytest.mark.parametrize(
    "model,method,args",
    [
        ("sale.order", "search_read", [[["partner_id.name", "ilike", "Acme"]]]),
        ("res.partner", "search_read", [[["name", "ilike", "Acme"]]]),
        ("sale.order", "search_read", [[["partner_id", "=", 7]]]),
        ("crm.lead", "search_count", [[["stage_id.name", "=", "Won"]]]),
        ("sale.order", "name_search", ["S000"]),
    ],
)
def test_plain_business_filters_still_work(model, method, args):
    assert find_pii_name_search_oracle(model, method, args, {}) is None


# --- search-only / derived PII fields --------------------------------------------------------------

@pytest.mark.parametrize(
    "domain",
    [
        [["phone_mobile_search", "ilike", "612"]],
        [["email_domain_criterion", "=", "ejemplo.es"]],
        [["contact_address_inline", "ilike", "Main St"]],
        [["user_ids.login", "=like", "a%"]],
    ],
)
def test_derived_pii_fields_cannot_be_used_as_filters(domain):
    assert find_pii_read_oracle("search_count", [domain], {})


def test_contact_address_inline_is_masked_in_output():
    out = redact_pii_output([{"id": 1, "contact_address_inline": "77 Santa Barbara Rd, Pleasant Hill 94523", "name": "Acme"}], "strict")
    assert out[0]["contact_address_inline"] == PII_REDACTED_VALUE
    assert out[0]["name"] == "Acme"


# --- res.partner.bank display_name == acc_number -----------------------------------------------------

def test_bank_account_display_name_is_masked():
    rows = [{"id": 3, "acc_number": "[REDACTED_PII]", "display_name": "60-123456789-19"}]
    assert redact_pii_display_names(rows, "res.partner.bank", "strict")[0]["display_name"] == PII_REDACTED_VALUE
    masked = redact_pii_display_names(rows, "res.partner.bank", "mask")[0]["display_name"]
    assert "123456789" not in masked
    assert redact_pii_display_names([[3, "60-123456789-19"]], "res.partner.bank", "strict") == [[3, PII_REDACTED_VALUE]]
    # other models keep their names
    assert redact_pii_display_names(rows, "res.partner", "strict") == rows


def test_partner_bank_many2one_label_is_masked():
    out = redact_pii_output({"id": 1, "partner_bank_id": [3, "60-123456789-19"]}, "strict")
    assert out["partner_bank_id"] == [3, PII_REDACTED_VALUE]


# --- free-text scrubber missed non-Spanish formats ---------------------------------------------------

@pytest.mark.parametrize("text", ["(555)-555-5555", "Call 555 123 4567 now", "Account 60-123456789-19", "123456789012", "BANK134567890"])
def test_scrubber_catches_long_digit_runs(text, ):
    assert PII_REDACTED_VALUE in scrub_pii_text(text, "strict")


@pytest.mark.parametrize("text", ["INV/2026/00012", "S00027", "Order 2026-12-14", "Total 1500.00 EUR", "Quantity 12345"])
def test_scrubber_keeps_business_references(text):
    assert scrub_pii_text(text, "strict") == text


# --- a typo in ODOO_PII_MODE must not silently disable the shield ------------------------------------

@pytest.mark.parametrize("raw,expected", [("", "off"), ("off", "off"), ("false", "off"), ("mask", "mask"), ("masked", "mask"), ("strict", "strict"), ("Strict ", "strict"), ("stric", "strict"), ("on", "strict"), ("1", "strict")])
def test_pii_mode_fails_closed(raw, expected):
    assert _parse_pii_mode(raw) == expected


def test_pii_mode_coercion_is_reported():
    assert pii_mode_was_coerced("masked") is True
    assert pii_mode_was_coerced("strict") is False
    assert pii_mode_was_coerced("") is False


# --- onboarding: typos must not silently disable protections, init must survive real-world configs -------

from odoo_safe_mcp.cli import _load_client_json, merge_mcp_config  # noqa: E402
from odoo_safe_mcp.config import _parse_dry_run, bool_flag_was_coerced  # noqa: E402


@pytest.mark.parametrize("raw,expected", [("", False), ("false", False), ("0", False), ("off", False), ("1", True), ("true", True), ("on", True), ("enabled", True), ("tru", True)])
def test_dry_run_fails_closed(raw, expected):
    assert _parse_dry_run(raw) is expected


def test_dry_run_typo_is_reported():
    assert bool_flag_was_coerced("tru") and not bool_flag_was_coerced("on") and not bool_flag_was_coerced("")


def test_init_reads_config_with_bom_comments_and_trailing_commas(tmp_path):
    path = tmp_path / "claude_desktop_config.json"
    path.write_bytes('﻿{\n  // mine\n  "mcpServers": {"other": {"command": "npx", "args": ["a//b"]},},\n}'.encode("utf-8"))
    assert _load_client_json(path) == {"mcpServers": {"other": {"command": "npx", "args": ["a//b"]}}}


def test_rerunning_init_keeps_extra_settings_and_existing_licence():
    existing = {"mcpServers": {"odoo": {"command": "uvx", "env": {"ODOO_API_KEY": "old", "ODOO_PII_MODE": "strict", "ODOO_SAFE_GUARD_KEY": "lic"}}}}
    merged = merge_mcp_config(existing, "odoo", {"command": "uvx", "env": {"ODOO_API_KEY": "new", "ODOO_SAFE_GUARD_KEY": ""}})
    assert merged["mcpServers"]["odoo"]["env"] == {"ODOO_API_KEY": "new", "ODOO_PII_MODE": "strict", "ODOO_SAFE_GUARD_KEY": "lic"}
