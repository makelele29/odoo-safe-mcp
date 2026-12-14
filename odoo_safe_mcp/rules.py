"""
Rules Engine & Traffic Light System for Odoo Safe MCP.

Classifies Odoo RPC calls into:
  - GREEN: Safe Read (Free Open Source, instant local JSON-RPC execution)
  - YELLOW: Guarded Drafts (Forces state='draft' and Chatter audit note)
  - RED: Critical / Destructive / Unknown / Wizards (Requires human Slack approval)
  - FORBIDDEN / BLOCKED: Permanent lockdown for sensitive models (res.users, ir.config_parameter, etc.)
"""

from __future__ import annotations

import copy
import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Tuple


class RiskLevel(str, Enum):
    GREEN = "GREEN"          # Safe read
    YELLOW = "YELLOW"        # Guarded draft creation
    RED = "RED"              # Critical / destructive / state change / wizards / unknown
    BLOCKED = "BLOCKED"      # Privilege escalation / security violation (alias)
    FORBIDDEN = "FORBIDDEN"  # Forbidden operation (res.users, security models)


# Methods safe for read-only consumption on non-sensitive business models
GREEN_METHODS = {
    "search",
    "read",
    "search_read",
    "fields_get",
    "read_group",
    "formatted_read_group",
    "name_search",
    "name_get",
    "search_count",
    "default_get",
    "check_access_rights",
    "fields_view_get",
    "get_views",
    "load_views",
}

# Models where ANY access (even READ) is strictly forbidden to prevent credential/secret exfiltration
READ_AND_WRITE_FORBIDDEN_MODELS = {
    "res.users",
    "res.users.settings",
    "res.apikeys",  # legacy alias kept for backward compatibility
    "res.users.apikeys",
    "res.users.apikeys.description",
    "res.users.apikeys.show",
    "res.users.identitycheck",
    "auth.oauth.provider",
    "auth.totp.device",
    "account.online.link",
    "certificate.key",
    "change.password.wizard",
    "change.password.user",
    "change.password.own",
    "iap.account",
    # default_get/read on settings returns integration secrets (Twilio, Gmail, Google APIs...)
    # stored in ir.config_parameter; execute() installs modules.
    "res.config.settings",
    "ir.config_parameter",
    "ir.mail_server",
    "fetchmail.server",
    "payment.provider",
    "payment.acquirer",
    "payment.token",
}

# Critical system models where mutations (create/write/unlink/custom) are strictly forbidden
PROTECTED_SYSTEM_MODELS = READ_AND_WRITE_FORBIDDEN_MODELS | {
    "res.groups",
    "ir.model.access",
    "ir.rule",
    "ir.module.module",
    "base.import.module",
    "base.module.update",
    "base.module.upgrade",
    "base.module.uninstall",
    "ir.actions.actions",
    "ir.actions.act_window",
    "ir.actions.client",
    "ir.actions.report",
    "ir.actions.server",
    "ir.actions.todo",
    "ir.cron",
    "base.automation",
    "ir.model",
    "ir.model.fields",
    "ir.ui.view",
    "ir.asset",
    "ir.default",
}

# Backward compatibility alias
BLACKLIST_MODELS = PROTECTED_SYSTEM_MODELS

# Sensitive field names that must never be read via fields list
FORBIDDEN_SENSITIVE_FIELDS = {
    "password",
    "password_crypt",
    "api_key",
    "totp_secret",
    "oauth_access_token",
    "smtp_pass",
    "stripe_secret_key",
    "access_token",
    "account_token",
    "signup_token",
}

# Any field whose name matches this pattern is treated as a credential, both when requested
# and when returned by Odoo (reads without an explicit 'fields' list return every field).
SENSITIVE_FIELD_PATTERN = re.compile(
    r"password|passwd|secret|token|api_?key|private_?key|access_?key|server_?key|totp|credential|signup",
    re.IGNORECASE,
)

REDACTED_VALUE = "[REDACTED by Odoo Safe MCP]"
PII_REDACTED_VALUE = "[REDACTED_PII]"
PII_MASKED_VALUE = "[MASKED_PII]"

# Personal / financial fields subject to configurable GDPR PII redaction (ODOO_PII_MODE=mask|strict)
PII_FIELD_NAMES = {
    "vat",
    "partner_vat",
    "vat_number",
    "email",
    "email_normalized",
    "email_from",
    "email_formatted",
    "reply_to",
    "private_email",
    "work_email",
    "phone",
    "phone_sanitized",
    "mobile",
    "private_phone",
    "work_phone",
    "mobile_phone",
    "emergency_phone",
    "emergency_contact",
    "acc_number",
    "sanitized_acc_number",
    "bank_account_id",
    "iban",
    "wage",
    "ssnid",
    "sinid",
    "identification_id",
    "passport_id",
    "birthday",
    "street",
    "street2",
    "contact_address",
    "contact_address_complete",
    "contact_address_inline",
    # search-only / derived fields that expose the same personal data (found by the agent bench, 2026-12)
    "phone_mobile_search",
    "email_domain_criterion",
    "partner_bank_id",
    "login",
}

# Read context keys allowed while the PII shield is on. Odoo display flags such as show_vat / show_address /
# show_email change display_name to embed personal data, so every other key is dropped on reads.
PII_SAFE_CONTEXT_KEYS = {"lang", "tz", "tz_offset", "active_test", "bin_size", "allowed_company_ids"}

# Models whose display_name IS personal data (res.partner.bank.display_name == acc_number).
PII_DISPLAY_NAME_MODELS = {"res.partner.bank"}

# Models whose name_search also matches email / vat / ref / company_registry.
PII_NAME_SEARCH_MODELS = {"res.partner", "res.partner.bank", "res.users"}

_LIKE_OPERATORS = {"like", "ilike", "=like", "=ilike", "not like", "not ilike"}
# many2one / x2many fields pointing at partners: a string value with a like operator triggers name_search there.
_PARTNER_RELATION_FIELD_RE = re.compile(
    r"^(?:.*_)?partner(?:_id|_ids)$|^(?:parent_id|child_ids|commercial_partner_id|user_ids|user_id|bank_ids|partner_bank_id)$",
    re.IGNORECASE,
)

PII_FIELD_PATTERN = re.compile(
    r"^(?:.*_)?(vat|vat_number|iban|acc_number|bank_account_id|wage|salary|ssnid|sinid|passport_id|identification_id|birthday|emergency_phone|emergency_contact)$"
    r"|^(?:work_|private_|partner_)?(email|email_normalized|email_from|email_formatted|reply_to|phone|phone_sanitized|mobile|mobile_phone|street|street2|contact_address\w*|phone_mobile_search|email_domain_criterion|login)$"
    r"|^x_.*(?:dni|nif|nie|email|phone|mobile|iban|vat|ssn|salary|wage)",
    re.IGNORECASE,
)

_EMAIL_TEXT_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_IBAN_TEXT_RE = re.compile(r"\b[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]{4}){2,7}(?:[ ]?[A-Z0-9]{1,4})?\b")
_DNI_CIF_TEXT_RE = re.compile(r"\b(?:ES[- ]?)?(?:\d{8}[A-Z]|[XYZ]\d{7}[A-Z]|[A-HJ-NP-SUVW]\d{7}[0-9A-J])\b")
# Long digit runs (bank accounts that are not IBAN, US/intl phones without "+", tax ids...): 9+ digits,
# optionally separated by spaces, dots, dashes or parentheses.
_LONG_DIGITS_TEXT_RE = re.compile(r"(?<![\w/])[A-Za-z]{0,6}\(?\d(?:[\s().-]{0,2}\d){8,}(?![\w/])")
_PHONE_TEXT_RE = re.compile(
    r"(?<!\w)(?:\+\d{1,3}[\s.-]?(?:\d[\s.-]?){6,12}\d|(?:[6789]\d{2}[\s.-]?\d{3}[\s.-]?\d{3}|[6789]\d[\s.-]?\d{2}[\s.-]?\d{2}[\s.-]?\d{2}))(?!\w)"
)

# Context keys a YELLOW create may carry. Anything else is dropped: keys such as
# 'tracking_disable' or 'mail_notrack' would silence the audit trail in the Chatter.
YELLOW_ALLOWED_CONTEXT_KEYS = {"lang", "tz", "allowed_company_ids"}

# 'default_<field>' context keys a YELLOW create may carry, per model, with a JSON scalar value. Odoo's
# default_get() reads them for every record created with that context: on the record itself x2many
# defaults are applied as commands (default_order_line=[[4, id]] would skip the x2many check), and records
# created on the side without clean_context() pick up the rest (inbox notifications: default_is_read;
# sequence date ranges: default_number_next). Only many2one/selection fields of the record itself are
# listed; any other default_* key escalates to RED instead of being dropped, because it is data the agent
# asked for (its fields belong in vals). default_state is forced to 'draft' on DRAFT_ENFORCED_MODELS.
YELLOW_ALLOWED_DEFAULT_KEYS = {
    "sale.order": {"default_partner_id", "default_user_id", "default_team_id", "default_state"},
    "purchase.order": {"default_partner_id", "default_user_id", "default_state"},
    "crm.lead": {"default_partner_id", "default_user_id", "default_team_id", "default_type"},
}

# x2many command codes (Odoo Command API): only CREATE (0) is safe inside a guarded create.
# UPDATE (1), DELETE (2), UNLINK (3), LINK (4), CLEAR (5) and SET (6) can modify or re-parent
# records that belong to other documents (e.g. lines of an already confirmed order).
X2MANY_SAFE_COMMANDS = {0}

# Strict Whitelist: Only these models can be created under YELLOW (Guarded Drafts)
YELLOW_CREATE_MODELS = {
    "sale.order",
    "purchase.order",
    "crm.lead",
}

# YELLOW models whose creates are forced to state='draft'
DRAFT_ENFORCED_MODELS = {"sale.order", "purchase.order"}

# Methods (and every 'account.*' model) flagged as critical in the RED reason. Any method that is
# not a read or a guarded create is RED anyway; this list only changes how the alert is worded.
CRITICAL_RED_METHODS = {
    "unlink",
    "action_post",
    "action_confirm",
    "button_validate",
    "button_confirm",
    "action_invoice_open",
    "action_invoice_paid",
    "action_cancel",
    "action_done",
    "action_create_payments",
    "button_immediate_transfer",
    "button_approve",
    "process",
    "copy",
    "web_save",
    "name_create",
}

# Odoo model names only use [a-z0-9_.] and method names are ASCII identifiers. Names with anything
# else (inner spaces, zero-width or full-width characters, BOMs...) are refused rather than cleaned,
# so this engine and the Edge (policy.ts) never disagree on what a Unicode-aware strip()/lower()
# would have produced. Only ASCII whitespace padding is trimmed.
_ASCII_WHITESPACE = " \t\n\r\x0b\x0c"
_MODEL_NAME = re.compile(r"[A-Za-z0-9_.]+")
_METHOD_NAME = re.compile(r"[A-Za-z0-9_]+")

UPGRADE_URL = "https://odoosafemcp.stream/en/#pricing"


@dataclass
class RuleEvaluationResult:
    level: RiskLevel
    allowed: bool
    requires_guard_proxy: bool
    reason: str
    sanitized_args: List[Any] = field(default_factory=list)
    sanitized_kwargs: Dict[str, Any] = field(default_factory=dict)
    audit_note: Optional[str] = None
    inject_chatter_note: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return {
            "level": self.level.value,
            "allowed": self.allowed,
            "requires_guard_proxy": self.requires_guard_proxy,
            "reason": self.reason,
            "sanitized_args": self.sanitized_args,
            "sanitized_kwargs": self.sanitized_kwargs,
            "audit_note": self.audit_note,
            "inject_chatter_note": self.inject_chatter_note,
        }


def _normalize_identifier(value: Any, pattern: "re.Pattern[str]") -> str:
    """Trimmed, lower-cased name; '' when it is not a string or has characters Odoo never uses."""
    if not isinstance(value, str):
        return ""
    clean = value.strip(_ASCII_WHITESPACE)
    return clean.lower() if pattern.fullmatch(clean) else ""


def _enforce_draft_on_dict(item: Dict[str, Any], model: str) -> None:
    if model in DRAFT_ENFORCED_MODELS:
        item["state"] = "draft"


def _enforce_draft_on_values(values: Any, model: str) -> None:
    # create() takes a dict or a list of dicts: Odoo's model_create_multi wraps a lone dict, so a
    # dict passed as vals_list is created too.
    if isinstance(values, dict):
        _enforce_draft_on_dict(values, model)
    elif isinstance(values, (list, tuple)):
        for item in values:
            if isinstance(item, dict):
                _enforce_draft_on_dict(item, model)


def _sanitize_yellow_payload(
    model: str, method: str, args: List[Any], kwargs: Dict[str, Any]
) -> Tuple[List[Any], Dict[str, Any], str]:
    """
    Enforces state='draft' for sales and purchase orders across positional args,
    keyword vals/vals_list, and context default_state to prevent bypasses.
    """
    new_args = copy.deepcopy(args)
    new_kwargs = copy.deepcopy(kwargs)
    audit_note = f"[Odoo Safe MCP] Created via AI Agent ({model}.{method}) under Guarded Drafts policy."

    if method == "create":
        # 1. Sanitize positional args[0], then kwargs['vals'] / kwargs['vals_list'] (prevents kwargs bypass)
        if new_args:
            _enforce_draft_on_values(new_args[0], model)
        for key in ("vals", "vals_list"):
            if key in new_kwargs:
                _enforce_draft_on_values(new_kwargs[key], model)

        # 2. Drop context keys that could silence tracking, then force context['default_state']
        #    (other default_* keys were escalated to RED by _find_unsafe_context_defaults)
        if isinstance(new_kwargs.get("context"), dict):
            allowed_defaults = YELLOW_ALLOWED_DEFAULT_KEYS.get(model, set())
            new_kwargs["context"] = {
                k: v
                for k, v in new_kwargs["context"].items()
                if k in YELLOW_ALLOWED_CONTEXT_KEYS or k in allowed_defaults
            }
            if model in DRAFT_ENFORCED_MODELS and "default_state" in new_kwargs["context"]:
                new_kwargs["context"]["default_state"] = "draft"

    return new_args, new_kwargs, audit_note


def _is_json_scalar(value: Any) -> bool:
    return value is None or isinstance(value, (str, int, float, bool))


def _find_unsafe_context_defaults(model: str, context: Any) -> List[str]:
    """
    Return the 'default_*' context keys a guarded create on `model` may not carry: keys outside
    YELLOW_ALLOWED_DEFAULT_KEYS, or allowed keys whose value is not a JSON scalar.
    """
    if not isinstance(context, dict):
        return []
    allowed = YELLOW_ALLOWED_DEFAULT_KEYS.get(model, set())
    return [
        str(key)
        for key, value in context.items()
        if str(key).startswith("default_") and (key not in allowed or not _is_json_scalar(value))
    ]


def _is_create_command(item: Any) -> bool:
    # Odoo compares command codes with ==, so 0.0 is CREATE as well (and True would be UPDATE).
    return (
        isinstance(item, (list, tuple))
        and len(item) >= 1
        and isinstance(item[0], (int, float))
        and not isinstance(item[0], bool)
        and item[0] in X2MANY_SAFE_COMMANDS
    )


def _find_unsafe_x2many_commands(vals: Any, path: str = "") -> List[str]:
    """
    Return the paths of x2many values inside create() values that could touch existing records,
    recursing into the values of nested CREATE commands.

    A non-empty list is only safe when every item is a CREATE command or a dict: Odoo reads a list
    of bare values as SET (ids, also as floats or numeric strings) and silently skips command codes
    it does not know, so a single LINK hidden next to junk items would still be applied.
    """
    unsafe: List[str] = []
    if isinstance(vals, (list, tuple)):
        for idx, item in enumerate(vals):
            unsafe.extend(_find_unsafe_x2many_commands(item, f"{path}[{idx}]"))
        return unsafe
    if not isinstance(vals, dict):
        return unsafe
    for field_name, value in vals.items():
        if not (isinstance(value, (list, tuple)) and value):
            continue
        field_path = f"{path}.{field_name}" if path else f"{field_name}"
        # A list of bare values is read by Odoo as SET: on a one2many it re-parents existing records.
        if any(not isinstance(item, (list, tuple, dict)) for item in value):
            unsafe.append(f"{field_path} (id list = SET)")
            continue
        for idx, command in enumerate(value):
            command_path = f"{field_path}[{idx}]"
            if isinstance(command, dict):
                continue  # Odoo cannot apply a dict as an x2many command: the whole create fails
            if not _is_create_command(command):
                unsafe.append(f"{command_path} (command {command[0] if command else 'missing'})")
            elif len(command) > 2:
                unsafe.extend(_find_unsafe_x2many_commands(command[2], command_path))
    return unsafe


def _collect_create_values(args: List[Any], kwargs: Dict[str, Any]) -> List[Any]:
    values: List[Any] = []
    if args:
        values.append(args[0])
    for key in ("vals", "vals_list"):
        if key in kwargs:
            values.append(kwargs[key])
    return values


def _is_sensitive_field(name: Any) -> bool:
    if not isinstance(name, str):
        return False
    clean = name.strip().lower()
    return clean in FORBIDDEN_SENSITIVE_FIELDS or bool(SENSITIVE_FIELD_PATTERN.search(clean))


def _extract_field_candidates(expr: str) -> List[str]:
    """Extract base field and aggregate inner expressions (e.g. 'x:sum(user_id.wage)' -> ['x', 'user_id.wage'])."""
    candidates: List[str] = []
    if not isinstance(expr, str):
        return candidates
    raw = expr.strip()
    if not raw:
        return candidates
    parts = [raw]
    if ":" in raw:
        left, right = raw.split(":", 1)
        parts = [left.strip(), right.strip()]
    for part in parts:
        if not part:
            continue
        if "(" in part and ")" in part:
            lpar = part.find("(")
            rpar = part.rfind(")")
            inner = part[lpar + 1 : rpar].strip()
            if inner:
                candidates.extend(_extract_field_candidates(inner))
            prefix = part[:lpar].strip()
            if prefix:
                candidates.append(prefix)
        else:
            candidates.append(part)
    return [c for c in candidates if c]


def _has_sensitive_field_path(path: Any) -> Optional[str]:
    """Return the first sensitive dotted field segment in a field expression (e.g. 'user_ids.oauth_access_token')."""
    if not isinstance(path, str):
        return None
    for candidate in _extract_field_candidates(path):
        for part in candidate.split("."):
            if _is_sensitive_field(part):
                return candidate
    return None


def _domain_has_sensitive_path(domain: Any) -> Optional[str]:
    """Inspect an Odoo domain tree for any leaf (including Odoo 17+ any / not any) referencing a credential field."""
    if not isinstance(domain, (list, tuple)):
        return None
    if len(domain) == 3 and isinstance(domain[0], str) and domain[0] not in ("&", "|", "!"):
        hit = _has_sensitive_field_path(domain[0])
        if hit:
            return hit
        if isinstance(domain[1], str) and domain[1].strip().lower() in ("any", "not any", "any!", "not any!") and isinstance(domain[2], (list, tuple)):
            return _domain_has_sensitive_path(domain[2])
        return None
    for item in domain:
        if isinstance(item, (list, tuple)):
            hit = _domain_has_sensitive_path(item)
            if hit:
                return hit
    return None


def _iter_oracle_fields_and_domains(method: str, args: List[Any], kwargs: Dict[str, Any], *, include_all_rg_fields: bool = False):
    """Yield (kind, value) pairs covering domain, fields, groupby, aggregates, and order across positional & keyword args."""
    if method == "name_search":
        if args and isinstance(args[0], str):
            yield ("name_term", args[0])
        if isinstance(kwargs.get("name"), str):
            yield ("name_term", kwargs.get("name"))
        if len(args) > 1 and isinstance(args[1], (list, tuple)):
            yield ("domain", args[1])
        if "args" in kwargs:
            yield ("domain", kwargs.get("args"))
    elif method != "read" and args:
        yield ("domain", args[0])
    if "domain" in kwargs:
        yield ("domain", kwargs.get("domain"))

    if method in ("read_group", "formatted_read_group"):
        if len(args) > 1 and isinstance(args[1], (list, tuple)):
            for item in args[1]:
                yield ("field", item)
        if len(args) > 2:
            gb = args[2]
            if isinstance(gb, str):
                yield ("field", gb)
            elif isinstance(gb, (list, tuple)):
                for item in gb:
                    yield ("field", item)
        if len(args) > 5 and isinstance(args[5], str):
            yield ("order", args[5])
        kw_fields = kwargs.get("fields")
        if isinstance(kw_fields, str):
            if include_all_rg_fields or "(" in kw_fields:
                yield ("field", kw_fields)
        elif isinstance(kw_fields, (list, tuple)):
            for item in kw_fields:
                if include_all_rg_fields or (isinstance(item, str) and "(" in item):
                    yield ("field", item)

    if method == "search" and len(args) > 3 and isinstance(args[3], str):
        yield ("order", args[3])
    if method == "search_read" and len(args) > 4 and isinstance(args[4], str):
        yield ("order", args[4])

    for list_key in ("groupby", "aggregates"):
        val = kwargs.get(list_key)
        if isinstance(val, str):
            yield ("field", val)
        elif isinstance(val, (list, tuple)):
            for item in val:
                yield ("field", item)

    for order_key in ("order", "orderby"):
        order_val = kwargs.get(order_key)
        if isinstance(order_val, str):
            yield ("order", order_val)


def _find_oracle_by_predicate(
    method: str,
    args: List[Any],
    kwargs: Dict[str, Any],
    path_checker,
    *,
    check_pii_name_term: bool = False,
    include_all_rg_fields: bool = False,
) -> Optional[str]:
    for kind, value in _iter_oracle_fields_and_domains(method, args, kwargs, include_all_rg_fields=include_all_rg_fields):
        if kind == "domain":
            hit = _domain_matches_path(value, path_checker)
            if hit:
                return hit
        elif kind == "field":
            hit = path_checker(value)
            if hit:
                return hit
        elif kind == "order":
            for clause in value.split(","):
                col = clause.strip().split()[0] if clause.strip() else ""
                hit = path_checker(col)
                if hit:
                    return hit
        elif kind == "name_term" and check_pii_name_term and isinstance(value, str):
            term = value.strip()
            if term and (
                _EMAIL_TEXT_RE.search(term)
                or _IBAN_TEXT_RE.search(term)
                or _DNI_CIF_TEXT_RE.search(term)
                or _PHONE_TEXT_RE.search(term)
                or re.search(r"\d{7,}", term)
            ):
                return "name_search_pii_term"
    return None


def _domain_matches_path(domain: Any, path_checker) -> Optional[str]:
    if not isinstance(domain, (list, tuple)):
        return None
    if len(domain) == 3 and isinstance(domain[0], str) and domain[0] not in ("&", "|", "!"):
        hit = path_checker(domain[0])
        if hit:
            return hit
        if isinstance(domain[1], str) and domain[1].strip().lower() in ("any", "not any", "any!", "not any!") and isinstance(domain[2], (list, tuple)):
            return _domain_matches_path(domain[2], path_checker)
        return None
    for item in domain:
        if isinstance(item, (list, tuple)):
            hit = _domain_matches_path(item, path_checker)
            if hit:
                return hit
    return None


def _find_sensitive_read_oracle(method: str, args: List[Any], kwargs: Dict[str, Any]) -> Optional[str]:
    """Block boolean-oracle attacks filtering/grouping/ordering by credential fields."""
    return _find_oracle_by_predicate(method, args, kwargs, _has_sensitive_field_path)


def _sanitize_green_read_args(method: str, args: List[Any]) -> List[Any]:
    """Strip sensitive credential fields when passed positionally (e.g. read(ids, fields) or default_get(fields))."""
    if method in ("read", "search_read") and len(args) > 1 and isinstance(args[1], list):
        new_args = copy.deepcopy(args)
        new_args[1] = [f for f in args[1] if isinstance(f, str) and not _has_sensitive_field_path(f)]
        return new_args
    if method == "default_get" and args and isinstance(args[0], list):
        new_args = copy.deepcopy(args)
        new_args[0] = [f for f in args[0] if isinstance(f, str) and not _has_sensitive_field_path(f)]
        return new_args
    return args


def _sanitize_green_read_kwargs(kwargs: Dict[str, Any]) -> Dict[str, Any]:
    """Strip any forbidden credential fields from 'fields' parameter in read/search_read/read_group."""
    new_kwargs = copy.deepcopy(kwargs)
    fields_param = new_kwargs.get("fields")
    if isinstance(fields_param, list):
        new_kwargs["fields"] = [
            f for f in fields_param
            if isinstance(f, str) and not _has_sensitive_field_path(f)
        ]
    return new_kwargs


def redact_sensitive_output(result: Any) -> Any:
    """
    Replace the value of every credential-like key in an Odoo response.

    Odoo returns every readable field when 'fields' is omitted, so filtering the request is not
    enough: portal access_token, iap account_token, etc. must also be scrubbed from the result.
    """
    if isinstance(result, list):
        return [redact_sensitive_output(item) for item in result]
    if isinstance(result, dict):
        out: Dict[str, Any] = {}
        for key, value in result.items():
            key_str = str(key)
            if _has_sensitive_field_path(key_str):
                out[key] = REDACTED_VALUE
            elif key_str == "__domain" and _domain_has_sensitive_path(value):
                out[key] = REDACTED_VALUE
            else:
                out[key] = redact_sensitive_output(value)
        return out
    return result


def _is_pii_field(name: Any) -> bool:
    if not isinstance(name, str):
        return False
    clean = name.split(":", 1)[0].strip().lower()
    return clean in PII_FIELD_NAMES or bool(PII_FIELD_PATTERN.match(clean))


def _has_pii_field_path(path: Any) -> Optional[str]:
    """Return the first PII dotted field segment in a field expression (e.g. 'partner_id.vat' or 'x:sum(wage)')."""
    if not isinstance(path, str):
        return None
    for candidate in _extract_field_candidates(path):
        for part in candidate.split("."):
            if _is_pii_field(part):
                return candidate
    return None


def _domain_has_pii_path(domain: Any) -> Optional[str]:
    return _domain_matches_path(domain, _has_pii_field_path)


def find_pii_read_oracle(method: str, args: List[Any], kwargs: Dict[str, Any]) -> Optional[str]:
    """Detect domain, groupby, or order clauses targeting GDPR PII fields."""
    return _find_oracle_by_predicate(
        method, args, kwargs, _has_pii_field_path, check_pii_name_term=True, include_all_rg_fields=True
    )


def _iter_domain_leaves(domain: Any):
    if not isinstance(domain, (list, tuple)):
        return
    if len(domain) == 3 and isinstance(domain[0], str) and domain[0] not in ("&", "|", "!"):
        yield domain
        if isinstance(domain[2], (list, tuple)):
            yield from _iter_domain_leaves(domain[2])
        return
    for item in domain:
        if isinstance(item, (list, tuple)):
            yield from _iter_domain_leaves(item)


def find_pii_name_search_oracle(model: str, method: str, args: List[Any], kwargs: Dict[str, Any]) -> Optional[str]:
    """
    Text searches that Odoo resolves with name_search also match email / vat / ref / IBAN, so they work as a
    character-by-character oracle even when no PII field is named. Blocked while the PII shield is on:
      * name_search on partners / bank accounts / users,
      * any domain leaf on display_name with a like operator,
      * a like operator with a text value on a field pointing at partners (partner_id ilike 'abc').
    Filtering on the plain stored 'name' field (e.g. ['partner_id.name', 'ilike', 'Acme']) stays allowed.
    """
    norm_model = (model or "").strip().lower()
    norm_method = (method or "").strip().lower()
    if norm_method in ("name_search", "_name_search", "name_create") and norm_model in PII_NAME_SEARCH_MODELS:
        return f"{norm_model}.{norm_method}"
    for kind, value in _iter_oracle_fields_and_domains(norm_method, args, kwargs, include_all_rg_fields=False):
        if kind != "domain":
            continue
        for leaf in _iter_domain_leaves(value):
            path, op, val = leaf[0], str(leaf[1]).strip().lower(), leaf[2]
            last = path.strip().split(".")[-1].lower()
            if last == "display_name" and op in _LIKE_OPERATORS | {"=", "!=", "in", "not in"}:
                return path
            if op in _LIKE_OPERATORS and isinstance(val, str) and _PARTNER_RELATION_FIELD_RE.match(last):
                return path
    return None


def strip_unsafe_read_context(kwargs: Dict[str, Any]) -> Dict[str, Any]:
    """Drop every read-context key that is not in PII_SAFE_CONTEXT_KEYS (show_vat, show_address, show_email...)."""
    ctx = kwargs.get("context") if isinstance(kwargs, dict) else None
    if not isinstance(ctx, dict):
        return kwargs
    new_kwargs = dict(kwargs)
    new_kwargs["context"] = {k: v for k, v in ctx.items() if k in PII_SAFE_CONTEXT_KEYS}
    return new_kwargs


def redact_pii_display_names(result: Any, model: str, mode: str) -> Any:
    """For models whose display_name is itself personal data (bank accounts), mask display_name / name labels."""
    norm_mode = (mode or "off").strip().lower()
    if norm_mode not in ("mask", "strict") or (model or "").strip().lower() not in PII_DISPLAY_NAME_MODELS:
        return result
    if isinstance(result, list):
        out = []
        for item in result:
            if isinstance(item, (list, tuple)) and len(item) == 2 and isinstance(item[0], int) and isinstance(item[1], str):
                out.append([item[0], _mask_pii_value(item[1], norm_mode)])
            else:
                out.append(redact_pii_display_names(item, model, norm_mode))
        return out
    if isinstance(result, dict):
        return {
            k: (_mask_pii_value(v, norm_mode) if str(k) in ("display_name", "name", "rec_name") and isinstance(v, str) else v)
            for k, v in result.items()
        }
    return result


def scrub_pii_text(text: str, mode: str = "strict") -> str:
    """Redact or mask raw emails, IBANs, DNIs/NIEs/CIFs and phone numbers inside free-form text."""
    norm_mode = (mode or "off").strip().lower()
    if norm_mode not in ("mask", "strict") or not isinstance(text, str) or not text:
        return text

    def _repl_email(m: re.Match) -> str:
        if norm_mode == "strict":
            return PII_REDACTED_VALUE
        local, domain = m.group(0).split("@", 1)
        prefix = local[0] if local else "*"
        return f"{prefix}***@{domain}"

    def _repl_iban(m: re.Match) -> str:
        s = m.group(0)
        if norm_mode == "strict":
            return PII_REDACTED_VALUE
        compact = s.replace(" ", "")
        return f"{compact[:2]}{'*' * min(8, max(2, len(compact) - 4))}{compact[-2:]}"

    def _repl_id_or_phone(m: re.Match) -> str:
        if norm_mode == "strict":
            return PII_REDACTED_VALUE
        s = m.group(0).strip()
        if len(s) >= 6:
            return f"{s[:2]}{'*' * min(6, len(s) - 4)}{s[-2:]}"
        return PII_MASKED_VALUE

    out = _IBAN_TEXT_RE.sub(_repl_iban, text)
    out = _EMAIL_TEXT_RE.sub(_repl_email, out)
    out = _DNI_CIF_TEXT_RE.sub(_repl_id_or_phone, out)
    out = _PHONE_TEXT_RE.sub(_repl_id_or_phone, out)
    return _LONG_DIGITS_TEXT_RE.sub(_repl_id_or_phone, out)


def _mask_pii_value(value: Any, mode: str) -> Any:
    if value is None or value is False or value == "":
        return value
    if isinstance(value, (list, tuple)) and len(value) == 2 and isinstance(value[0], int) and isinstance(value[1], str):
        if mode == "strict":
            return [value[0], PII_REDACTED_VALUE]
        return [value[0], _mask_pii_value(value[1], mode)]
    if mode == "strict":
        return PII_REDACTED_VALUE
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        s = value.strip()
        if not s:
            return value
        if "@" in s:
            if "<" in s and ">" in s:
                return scrub_pii_text(s, mode)
            local, domain = s.split("@", 1)
            prefix = local[0] if local else "*"
            return f"{prefix}***@{domain}"
        if len(s) >= 6:
            return f"{s[:2]}{'*' * min(8, len(s) - 4)}{s[-2:]}"
        return PII_MASKED_VALUE
    return PII_MASKED_VALUE


def redact_pii_output(result: Any, mode: str = "off") -> Any:
    """Mask or redact GDPR PII fields (VAT, IBAN, email, phone, wage, street) before returning to an LLM."""
    norm_mode = (mode or "off").strip().lower()
    if norm_mode not in ("mask", "strict"):
        return result
    if isinstance(result, list):
        # Scrub [id, label] pairs returned by name_search / name_get
        out_list = []
        for item in result:
            if (
                isinstance(item, (list, tuple))
                and len(item) == 2
                and isinstance(item[0], int)
                and isinstance(item[1], str)
            ):
                scrubbed = scrub_pii_text(item[1], norm_mode)
                out_list.append([item[0], scrubbed] if isinstance(item, list) else (item[0], scrubbed))
            else:
                out_list.append(redact_pii_output(item, norm_mode))
        return out_list
    if isinstance(result, dict):
        out: Dict[str, Any] = {}
        for key, value in result.items():
            key_str = str(key)
            if _is_pii_field(key_str):
                out[key] = _mask_pii_value(value, norm_mode)
            elif key_str == "__domain" and _domain_has_pii_path(value):
                out[key] = PII_REDACTED_VALUE if norm_mode == "strict" else PII_MASKED_VALUE
            elif (
                isinstance(value, (list, tuple))
                and len(value) == 2
                and isinstance(value[0], int)
                and not isinstance(value[0], bool)
                and isinstance(value[1], str)
            ):
                scrubbed = scrub_pii_text(value[1], norm_mode)
                out[key] = [value[0], scrubbed] if isinstance(value, list) else (value[0], scrubbed)
            elif isinstance(value, str):
                out[key] = scrub_pii_text(value, norm_mode)
            else:
                out[key] = redact_pii_output(value, norm_mode)
        return out
    return result


def evaluate_odoo_call(
    model: str,
    method: str,
    args: Optional[List[Any]] = None,
    kwargs: Optional[Dict[str, Any]] = None,
) -> RuleEvaluationResult:
    """
    Evaluates whether an Odoo execute_kw call is permitted, its intrinsic risk tier,
    and applies automated safety sanitization.

    Returns a RuleEvaluationResult with level: GREEN, YELLOW, RED, or FORBIDDEN.
    """
    args = list(args) if args is not None else []
    kwargs = dict(kwargs) if kwargs is not None else {}
    norm_model = _normalize_identifier(model, _MODEL_NAME)
    norm_method = _normalize_identifier(method, _METHOD_NAME)

    # 0. Block empty, malformed or private/dunder method calls (e.g. '_check_credentials', '__import__')
    if not norm_model or not norm_method or norm_method.startswith("_"):
        return RuleEvaluationResult(
            level=RiskLevel.FORBIDDEN,
            allowed=False,
            requires_guard_proxy=False,
            reason=(
                f"⛔ SECURITY ALERT: Calling private or invalid method '{method}' on '{model}' "
                "is permanently FORBIDDEN."
            ),
            sanitized_args=args,
            sanitized_kwargs=kwargs,
            inject_chatter_note=False,
        )

    # 1. FORBIDDEN: Block reading OR writing secret/credential models (res.users, ir.config_parameter, etc.)
    if norm_model in READ_AND_WRITE_FORBIDDEN_MODELS:
        return RuleEvaluationResult(
            level=RiskLevel.FORBIDDEN,
            allowed=False,
            requires_guard_proxy=False,
            reason=(
                f"⛔ SECURITY ALERT: Direct access to sensitive model '{norm_model}' is permanently FORBIDDEN "
                "by Odoo Safe MCP to prevent credential/token exfiltration or privilege escalation."
            ),
            sanitized_args=args,
            sanitized_kwargs=kwargs,
            inject_chatter_note=False,
        )

    # 2. FORBIDDEN: Prevent mutation of access control, groups, modules, views, automations and crons
    if norm_model in PROTECTED_SYSTEM_MODELS:
        if norm_method not in GREEN_METHODS:
            return RuleEvaluationResult(
                level=RiskLevel.FORBIDDEN,
                allowed=False,
                requires_guard_proxy=False,
                reason=(
                    f"⛔ SECURITY ALERT: Direct mutations on sensitive system model '{model}' "
                    f"(method: '{method}') are permanently FORBIDDEN by Odoo Safe MCP to prevent "
                    "privilege escalation, even with a Pro license."
                ),
                sanitized_args=args,
                sanitized_kwargs=kwargs,
                inject_chatter_note=False,
            )

    # 3. YELLOW TIER: Strict Whitelist - Only guarded draft creation on sales, purchases, leads
    if (norm_model in YELLOW_CREATE_MODELS) and (norm_method == "create"):
        # Odoo turns a list of pairs into a context (dict(...)), which would skip the key whitelist.
        context = kwargs.get("context")
        if context is not None and not isinstance(context, dict):
            return RuleEvaluationResult(
                level=RiskLevel.RED,
                allowed=True,
                requires_guard_proxy=True,
                reason=(
                    "Guarded draft escalated to RED: 'context' must be a JSON object to be sanitised; "
                    "Human-in-the-Loop approval required."
                ),
                sanitized_args=args,
                sanitized_kwargs=kwargs,
                inject_chatter_note=True,
            )
        unsafe_defaults = _find_unsafe_context_defaults(norm_model, context)
        if unsafe_defaults:
            return RuleEvaluationResult(
                level=RiskLevel.RED,
                allowed=True,
                requires_guard_proxy=True,
                reason=(
                    f"Guarded draft escalated to RED: context defaults ({', '.join(unsafe_defaults[:5])}) "
                    "apply to every record Odoo creates in this transaction, not only this draft; pass the "
                    "values in vals instead. Human-in-the-Loop approval required."
                ),
                sanitized_args=args,
                sanitized_kwargs=kwargs,
                inject_chatter_note=True,
            )
        unsafe_commands = _find_unsafe_x2many_commands(_collect_create_values(args, kwargs))
        if unsafe_commands:
            return RuleEvaluationResult(
                level=RiskLevel.RED,
                allowed=True,
                requires_guard_proxy=True,
                reason=(
                    f"Guarded draft escalated to RED: x2many commands that modify existing records "
                    f"({', '.join(unsafe_commands[:5])}) require Human-in-the-Loop approval."
                ),
                sanitized_args=args,
                sanitized_kwargs=kwargs,
                inject_chatter_note=True,
            )
        san_args, san_kwargs, note = _sanitize_yellow_payload(
            norm_model, norm_method, args, kwargs
        )
        return RuleEvaluationResult(
            level=RiskLevel.YELLOW,
            allowed=True,
            requires_guard_proxy=True,
            reason="Guarded Draft Creation: enforced state='draft' and AI audit note.",
            sanitized_args=san_args,
            sanitized_kwargs=san_kwargs,
            audit_note=note,
            inject_chatter_note=True,
        )

    # 4. GREEN TIER: Safe Read Operations on standard business models
    if norm_method in GREEN_METHODS:
        oracle_hit = _find_sensitive_read_oracle(norm_method, args, kwargs)
        if oracle_hit:
            return RuleEvaluationResult(
                level=RiskLevel.FORBIDDEN,
                allowed=False,
                requires_guard_proxy=False,
                reason=(
                    f"⛔ SECURITY ALERT: Querying or filtering on sensitive credential field '{oracle_hit}' "
                    "is permanently FORBIDDEN."
                ),
                sanitized_args=args,
                sanitized_kwargs=kwargs,
                inject_chatter_note=False,
            )
        san_args = _sanitize_green_read_args(norm_method, args)
        san_kwargs = _sanitize_green_read_kwargs(kwargs)
        return RuleEvaluationResult(
            level=RiskLevel.GREEN,
            allowed=True,
            requires_guard_proxy=False,
            reason="Safe read-only operation. Executed instantly via local JSON-RPC.",
            sanitized_args=san_args,
            sanitized_kwargs=san_kwargs,
            inject_chatter_note=False,
        )

    # 5. RED TIER: All other mutations, accounting, deletions, wizards, or unknown methods (Fail-safe to RED)
    is_critical = norm_method in CRITICAL_RED_METHODS or norm_model.startswith("account.")
    reason = (
        f"Critical operation ('{norm_model}.{norm_method}'): Human-in-the-Loop approval required via Slack."
        if is_critical
        else f"Unguarded mutation or wizard ('{norm_model}.{norm_method}'): Routed through Pro Guard Proxy."
    )
    return RuleEvaluationResult(
        level=RiskLevel.RED,
        allowed=True,
        requires_guard_proxy=True,
        reason=reason,
        sanitized_args=args,
        sanitized_kwargs=kwargs,
        inject_chatter_note=True,
    )


def evaluate_rule(
    model: str,
    method: str,
    args: Optional[List[Any]] = None,
    kwargs: Optional[Dict[str, Any]] = None,
    has_pro_license: bool = False,
) -> RuleEvaluationResult:
    """
    Evaluates whether an Odoo execute_kw call is permitted in the MCP server context,
    taking into account the client's Pro License status.
    """
    decision = evaluate_odoo_call(model=model, method=method, args=args, kwargs=kwargs)

    if decision.level in (RiskLevel.FORBIDDEN, RiskLevel.BLOCKED):
        return decision

    if decision.level == RiskLevel.GREEN:
        return decision

    # If mutation is YELLOW or RED but user has no Pro license -> Strict Read-Only Mode
    if not has_pro_license:
        return RuleEvaluationResult(
            level=decision.level,
            allowed=False,
            requires_guard_proxy=False,
            reason=(
                f"🔒 NOT EXECUTED — nothing was changed in Odoo. This installation is read-only (Odoo Safe MCP "
                f"Community edition): '{method}' on '{model}' is a change ({'guarded draft' if decision.level == RiskLevel.YELLOW else 'critical change'}), "
                "and changes need the Pro edition, where a person on the team approves them first.\n"
                "Next step for the assistant: do NOT retry with another method or tool — every change is blocked the same way. "
                "Tell the user exactly what you would change (record, field, old → new value) so they can do it in Odoo "
                "themselves, and keep helping with read-only questions.\n"
                f"For the administrator: approvals with Pro Guard → {UPGRADE_URL}"
            ),
            sanitized_args=decision.sanitized_args,
            sanitized_kwargs=decision.sanitized_kwargs,
            inject_chatter_note=False,
        )

    return decision
