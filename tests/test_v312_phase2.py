"""Phase 2 security, GDPR PII, multi-tenant isolation & CLI regression tests for v3.1.2."""

from __future__ import annotations

import json
import sys
from io import StringIO
from pathlib import Path
from unittest.mock import patch

import pytest

from odoo_safe_mcp.cli import main as cli_main, run_init
from odoo_safe_mcp.config import get_config
from odoo_safe_mcp.pending import PendingStore, PendingStoreError
from odoo_safe_mcp.preview import _collect_missing_price_product_ids, _estimate_create_amount_details
from odoo_safe_mcp.rules import (
    PII_REDACTED_VALUE,
    REDACTED_VALUE,
    RiskLevel,
    evaluate_odoo_call,
    find_pii_read_oracle,
    redact_pii_output,
    redact_sensitive_output,
    scrub_pii_text,
)
from odoo_safe_mcp.server import (
    OdooSafeError,
    _check_company_write_lock,
    _tenant_scope,
    odoo_approval_status,
    odoo_pending_approvals,
)


class TestPhase2AmountAntiBypass:
    def test_purchase_order_product_qty_prevents_zero_uom_bypass(self):
        payload = [
            {
                "partner_id": 7,
                "order_line": [[0, 0, {"product_id": 1, "product_uom_qty": 0, "product_qty": 1000, "price_unit": 500}]],
            }
        ]
        amt, uncertain = _estimate_create_amount_details("purchase.order", payload)
        assert amt == 500000.0
        assert uncertain is False

    def test_purchase_order_only_uom_qty_flags_uncertain(self):
        payload = [{"partner_id": 7, "order_line": [[0, 0, {"product_id": 1, "product_uom_qty": 2, "price_unit": 10}]]}]
        amt, uncertain = _estimate_create_amount_details("purchase.order", payload)
        assert amt == 20.0
        assert uncertain is True

    def test_crm_lead_string_expected_revenue_parsed_and_bad_string_uncertain(self):
        amt, uncertain = _estimate_create_amount_details("crm.lead", [{"expected_revenue": "500000"}])
        assert amt == 500000.0
        assert uncertain is False

        amt_bad, uncertain_bad = _estimate_create_amount_details("crm.lead", [{"expected_revenue": "NaN"}])
        assert amt_bad is None
        assert uncertain_bad is True

    def test_missing_price_lookup_restricted_to_sale_order(self):
        po = [{"order_line": [[0, 0, {"product_id": 5, "product_qty": 3}]]}]
        assert _collect_missing_price_product_ids("purchase.order", po) == []
        so = [{"order_line": [[0, 0, {"product_id": 5, "product_uom_qty": 3}]]}]
        assert _collect_missing_price_product_ids("sale.order", so) == [5]


class TestPhase2OraclesAndPiiRedaction:
    def test_any_and_not_any_domain_oracles_blocked(self):
        res = evaluate_odoo_call("sale.order", "search_read", [[["user_id", "any", [["password", "like", "a%"]]]]], {})
        assert res.level == RiskLevel.FORBIDDEN

        res_not = evaluate_odoo_call("res.partner", "search", [[["user_ids", "not any", [["oauth_access_token", "!=", False]]]]], {})
        assert res_not.level == RiskLevel.FORBIDDEN

        pii_hit = find_pii_read_oracle("search_read", [[["partner_id", "any", [["vat", "ilike", "B123"]]]]], {})
        assert pii_hit == "vat"

    def test_read_group_kwargs_fields_alias_agg_blocked_and_redacted(self):
        cred_eval = evaluate_odoo_call(
            "res.partner",
            "read_group",
            [],
            {"domain": [], "fields": ["x:array_agg(access_token)"], "groupby": ["company_id"]},
        )
        assert cred_eval.level == RiskLevel.FORBIDDEN

        cred_eval2 = evaluate_odoo_call(
            "res.partner",
            "formatted_read_group",
            [],
            {"domain": [], "fields": ["y:sum(password)"], "groupby": ["id"]},
        )
        assert cred_eval2.level == RiskLevel.FORBIDDEN

        assert find_pii_read_oracle(
            "read_group",
            [],
            {"domain": [], "fields": ["x:sum(wage)", "z:min(vat)"], "groupby": ["company_id"]},
        ) in ("wage", "vat")

        red_cred = redact_sensitive_output({"x:array_agg(access_token)": ["tok_1"]})
        assert red_cred["x:array_agg(access_token)"] == REDACTED_VALUE

    def test_name_search_pii_term_blocked(self):
        assert find_pii_read_oracle("name_search", ["ES9121000418450200051332"], {}) == "name_search_pii_term"
        assert find_pii_read_oracle("name_search", [], {"name": "cfo@acme.es"}) == "name_search_pii_term"
        assert find_pii_read_oracle("name_search", ["Acme Corp"], {}) is None

    def test_many2one_and_free_text_phone_dni_scrubbed(self):
        row = [
            {
                "id": 1,
                "partner_id": [42, "Juan <juan@acme.com>"],
                "comment": "DNI 12345678Z tel +34 611 222 333 IBAN ES91 2100 0418 4502 0005 1332 fecha 2026-11-28",
                "amount_total": 4850.0,
            }
        ]
        scrubbed = redact_pii_output(row, "strict")
        assert scrubbed[0]["partner_id"][0] == 42
        assert "juan@acme.com" not in scrubbed[0]["partner_id"][1]
        assert PII_REDACTED_VALUE in scrubbed[0]["comment"]
        assert "12345678Z" not in scrubbed[0]["comment"]
        assert "611 222 333" not in scrubbed[0]["comment"]
        assert "ES91" not in scrubbed[0]["comment"]
        # Dates and numeric totals remain untouched
        assert "2026-11-28" in scrubbed[0]["comment"]
        assert scrubbed[0]["amount_total"] == 4850.0
        assert "999999999" not in scrub_pii_text("Llame al 600112233", "mask")


class TestPhase2MultiTenantAndCli:
    def test_copy_and_web_save_company_write_lock(self, monkeypatch):
        monkeypatch.setenv("ODOO_ALLOWED_COMPANY_IDS", "1")
        cfg = get_config()
        with pytest.raises(OdooSafeError, match="Multi-Company Isolation"):
            _check_company_write_lock(cfg, "sale.order", "copy", [[1], {"company_id": 2}], {})
        with pytest.raises(OdooSafeError, match="Multi-Company Isolation"):
            _check_company_write_lock(cfg, "sale.order", "web_save", [[1], {"company_id": 3}], {})

    @pytest.mark.asyncio
    async def test_pending_store_isolates_identical_db_names_across_urls(self, tmp_path, monkeypatch):
        monkeypatch.setenv("ODOO_URL", "https://client-a.odoo.com")
        monkeypatch.setenv("ODOO_DB", "prod")
        monkeypatch.setenv("ODOO_USERNAME", "bot")
        monkeypatch.setenv("ODOO_API_KEY", "k")
        monkeypatch.setenv("ODOO_SAFE_GUARD_KEY", "OSG-PARTNER-1234")
        monkeypatch.setenv("ODOO_SAFE_STATE_DIR", str(tmp_path))

        cfg_a = get_config()
        store = PendingStore(cfg_a.state_dir)
        intent_id = "11111111-1111-4111-8111-111111111111"
        store.save(
            intent_id,
            '{"db":"prod","model":"sale.order","method":"action_confirm","args":[[1]],"kwargs":{}}',
            {"model": "sale.order", "method": "action_confirm", "db": "prod", "tenant_scope": _tenant_scope(cfg_a)},
        )

        # Switch to Client B whose DB is also named 'prod'
        monkeypatch.setenv("ODOO_URL", "https://client-b.odoo.com")
        listed = json.loads(await odoo_pending_approvals())
        assert listed["count"] == 0

        with pytest.raises(OdooSafeError, match="different Odoo instance"):
            await odoo_approval_status(intent_id)

        # Verify unit PendingStoreError on direct load as well
        with pytest.raises(PendingStoreError):
            store.load(intent_id, expected_scope=_tenant_scope(get_config()))

    def test_cli_status_and_multi_profile_init(self, tmp_path, monkeypatch, capsys):
        monkeypatch.setenv("ODOO_URL", "https://demo.odoo.com")
        monkeypatch.setenv("ODOO_DB", "demo_db")
        monkeypatch.setenv("ODOO_USERNAME", "ai-bot")
        monkeypatch.setenv("ODOO_API_KEY", "secret-key")
        monkeypatch.delenv("ODOO_SAFE_GUARD_KEY", raising=False)
        monkeypatch.setenv("ODOO_SAFE_STATE_DIR", str(tmp_path))

        with pytest.raises(SystemExit) as exc:
            cli_main(["status"])
        assert exc.value.code == 0
        out = capsys.readouterr().out
        assert "demo_db" in out
        assert "Community" in out

        # Verify init --name merges without overwriting existing 'odoo' server
        cfg_file = tmp_path / "mcp.json"
        cfg_file.write_text(json.dumps({"mcpServers": {"odoo": {"command": "uvx", "env": {"ODOO_DB": "client_a"}}}}), encoding="utf-8")
        answers = iter(["https://client-b.odoo.com", "client_b", "bot_b", "y"])
        secrets = iter(["api-b", ""])
        with (
            patch("odoo_safe_mcp.cli.client_config_paths", return_value={"Cursor": cfg_file}),
            patch("odoo_safe_mcp.cli.run_doctor", return_value=0),
        ):
            rc = run_init(ask=lambda _p: next(answers), ask_secret=lambda _p: next(secrets), server_name="odoo-client-b")
        assert rc == 0
        merged = json.loads(cfg_file.read_text(encoding="utf-8"))
        assert "odoo" in merged["mcpServers"]
        assert "odoo-client-b" in merged["mcpServers"]
        assert merged["mcpServers"]["odoo-client-b"]["env"]["ODOO_DB"] == "client_b"
        assert "odoo-client-b" in merged["mcpServers"]["odoo-client-b"]["env"]["ODOO_SAFE_STATE_DIR"]
