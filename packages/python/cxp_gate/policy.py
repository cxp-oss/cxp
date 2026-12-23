"""
Server-bound Tool Policy Contracts for CXP/1.0 Python SDK.

Replaces naive field guessing with explicit required-field checks, scaled minor-unit
monetary extractors, currency allowlists, typed argument predicates, and pluggable
custom policy hooks (e.g., Cedar / OPA / CEL).
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass, field
from typing import Any, Callable

from .canonicalize import canonicalize_to_bytes
from .crypto import sha256_hex

FORBIDDEN_PATH_SEGMENTS = frozenset({"__proto__", "constructor", "prototype", "__class__"})


@dataclass(frozen=True)
class ArgumentPredicate:
    path: str
    op: str
    value: Any = None
    required: bool = True
    normalize: str | None = None

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {"path": self.path, "op": self.op}
        if self.value is not None:
            d["value"] = self.value
        if not self.required:
            d["required"] = False
        if self.normalize is not None:
            d["normalize"] = self.normalize
        return d

    def to_wire_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {
            "path": self.path,
            "op": self.op,
            "required": self.required,
        }
        if self.value is not None:
            d["value"] = self.value
        if self.normalize is not None:
            d["normalize"] = self.normalize
        return d


MAX_PREDICATE_REGEX_LENGTH = 1024


def _compile_regex(pattern: str) -> re.Pattern[str] | None:
    if len(pattern) > MAX_PREDICATE_REGEX_LENGTH:
        return None
    try:
        return re.compile(pattern, re.IGNORECASE)
    except re.error:
        return None


def normalize_sql_for_policy(sql: str) -> str:
    """Strip SQL comments (respecting quoted literals/identifiers) and collapse whitespace."""
    out: list[str] = []
    i = 0
    n = len(sql)
    while i < n:
        ch = sql[i]
        nxt = sql[i + 1] if i + 1 < n else ""
        if ch in ("'", '"', "`"):
            q = ch
            out.append(ch)
            i += 1
            while i < n:
                c = sql[i]
                if c == "\\" and i + 1 < n:
                    out.append(c + sql[i + 1])
                    i += 2
                    continue
                if c == q:
                    out.append(c)
                    i += 1
                    if i < n and sql[i] == q:
                        out.append(sql[i])
                        i += 1
                        continue
                    break
                out.append(c)
                i += 1
            continue
        if ch == "$":
            m = re.match(r"(\$[A-Za-z_][A-Za-z0-9_]*\$|\$\$)", sql[i:])
            if m:
                tag = m.group(1)
                end_idx = sql.find(tag, i + len(tag))
                if end_idx != -1:
                    out.append(sql[i : end_idx + len(tag)])
                    i = end_idx + len(tag)
                    continue
        if ch == "-" and nxt == "-":
            i += 2
            while i < n and sql[i] not in ("\n", "\r"):
                i += 1
            out.append(" ")
            continue
        if ch == "/" and nxt == "*":
            # MySQL/MariaDB executable comments (/*! ... */, /*M! ... */) run
            # their contents as SQL. Keep them verbatim so destructive verbs
            # cannot hide inside what looks like a comment.
            if (i + 2 < n and sql[i + 2] == "!") or (
                i + 3 < n and sql[i + 2] == "M" and sql[i + 3] == "!"
            ):
                close_idx = sql.find("*/", i + 2)
                if close_idx == -1:
                    out.append(sql[i:])
                    i = n
                else:
                    out.append(sql[i : close_idx + 2])
                    i = close_idx + 2
                continue
            depth = 1
            i += 2
            while i < n and depth > 0:
                if sql[i] == "/" and i + 1 < n and sql[i + 1] == "*":
                    depth += 1
                    i += 2
                elif sql[i] == "*" and i + 1 < n and sql[i + 1] == "/":
                    depth -= 1
                    i += 2
                else:
                    i += 1
            out.append(" ")
            continue
        out.append(ch)
        i += 1
    return re.sub(r"\s+", " ", "".join(out)).strip()


@dataclass(frozen=True)
class MonetaryExtractorContract:
    path: str
    scale: float = 1.0
    currency_path: str | None = None
    allowed_currencies: tuple[str, ...] = ()
    required: bool = True

    def to_wire_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {"path": self.path, "scale": self.scale}
        if self.currency_path is not None:
            d["currencyPath"] = self.currency_path
        if self.allowed_currencies:
            d["allowedCurrencies"] = list(self.allowed_currencies)
        return d


@dataclass(frozen=True)
class ToolPolicyContract:
    tool: str
    required_args: tuple[str, ...] = ()
    env_path: str | None = None
    env_required: bool = True
    monetary: MonetaryExtractorContract | None = None
    predicates: tuple[ArgumentPredicate, ...] = ()
    custom_evaluator: Callable[[dict[str, Any], Any], dict[str, Any]] | None = None

    def to_wire_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {"tool": self.tool}
        if self.required_args:
            d["requiredArgs"] = list(self.required_args)
        if self.env_path is not None:
            d["envPath"] = self.env_path
            d["envRequired"] = self.env_required
        if self.monetary is not None:
            d["monetary"] = self.monetary.to_wire_dict()
        if self.predicates:
            preds: list[dict[str, Any]] = []
            for pred in self.predicates:
                preds.append(
                    pred.to_wire_dict() if isinstance(pred, ArgumentPredicate) else dict(pred)
                )
            d["predicates"] = preds
        return d


def get_path_value(obj: dict[str, Any], dot_path: str) -> Any:
    cur: Any = obj
    for part in dot_path.split("."):
        if not part or part in FORBIDDEN_PATH_SEGMENTS:
            return None
        if not isinstance(cur, dict) or part not in cur:
            return None
        cur = cur[part]
    return cur


def _is_number(val: Any) -> bool:
    return isinstance(val, (int, float)) and not isinstance(val, bool) and math.isfinite(val)


def _strict_equal(a: Any, b: Any) -> bool:
    """Strict JSON scalar equality: no bool/number coercion, reference identity for composites (CXP-001 §4.4)."""
    if isinstance(a, bool) or isinstance(b, bool):
        return isinstance(a, bool) and isinstance(b, bool) and a == b
    if isinstance(a, (int, float)) or isinstance(b, (int, float)):
        return _is_number(a) and _is_number(b) and a == b
    if isinstance(a, str) or isinstance(b, str):
        return isinstance(a, str) and isinstance(b, str) and a == b
    if a is None or b is None:
        return a is None and b is None
    return a is b


def evaluate_argument_predicate(
    args: dict[str, Any],
    predicate: ArgumentPredicate | dict[str, Any],
) -> tuple[bool, str | None]:
    if isinstance(predicate, dict):
        path = str(predicate.get("path", ""))
        op = str(predicate.get("op", ""))
        expected = predicate.get("value")
        required = predicate.get("required", True) is not False
        normalize = predicate.get("normalize")
    else:
        path = predicate.path
        op = predicate.op
        expected = predicate.value
        required = predicate.required
        normalize = predicate.normalize

    val = get_path_value(args, path)
    is_missing = val is None

    if op == "exists":
        return (False, f"policy_predicate_failed:{path}:exists") if is_missing else (True, None)

    if is_missing:
        return (True, None) if not required else (False, f"missing_required_arg:{path}")

    if op == "eq":
        return (True, None) if _strict_equal(val, expected) else (False, f"policy_predicate_failed:{path}:eq")
    if op == "neq":
        return (True, None) if not _strict_equal(val, expected) else (False, f"policy_predicate_failed:{path}:neq")
    if op == "in":
        return (
            (True, None)
            if isinstance(expected, (list, tuple, set))
            and any(_strict_equal(val, item) for item in expected)
            else (False, f"policy_predicate_failed:{path}:in")
        )
    if op == "not_in":
        return (
            (True, None)
            if isinstance(expected, (list, tuple, set))
            and not any(_strict_equal(val, item) for item in expected)
            else (False, f"policy_predicate_failed:{path}:not_in")
        )
    if op == "lte":
        return (
            (True, None)
            if _is_number(val)
            and _is_number(expected)
            and (val >= 0 or expected < 0)
            and val <= expected + 1e-9
            else (False, f"policy_predicate_failed:{path}:lte")
        )
    if op == "lt":
        return (
            (True, None)
            if _is_number(val) and _is_number(expected) and val < expected
            else (False, f"policy_predicate_failed:{path}:lt")
        )
    if op == "gte":
        return (
            (True, None)
            if _is_number(val) and _is_number(expected) and val >= expected - 1e-9
            else (False, f"policy_predicate_failed:{path}:gte")
        )
    if op == "gt":
        return (
            (True, None)
            if _is_number(val) and _is_number(expected) and val > expected
            else (False, f"policy_predicate_failed:{path}:gt")
        )
    if op == "regex":
        if normalize is not None and normalize != "sql":
            return (False, f"policy_normalize_unsupported:{path}")
        if not isinstance(val, str) or not isinstance(expected, str):
            return (False, f"policy_predicate_failed:{path}:regex")
        compiled = _compile_regex(expected)
        target = normalize_sql_for_policy(val) if normalize == "sql" else val
        return (
            (True, None)
            if compiled is not None and compiled.search(target)
            else (False, f"policy_predicate_failed:{path}:regex")
        )
    if op == "not_regex":
        if normalize is not None and normalize != "sql":
            return (False, f"policy_normalize_unsupported:{path}")
        if not isinstance(val, str) or not isinstance(expected, str):
            return (False, f"policy_predicate_failed:{path}:not_regex")
        compiled = _compile_regex(expected)
        target = normalize_sql_for_policy(val) if normalize == "sql" else val
        return (
            (True, None)
            if compiled is not None and not compiled.search(target)
            else (False, f"policy_predicate_failed:{path}:not_regex")
        )

    return (False, f"policy_predicate_unsupported:{path}")


def normalize_tool_policy_key(name: str) -> str:
    return name.strip().lower()


def lookup_tool_policy_contract(
    tool_policies: dict[str, ToolPolicyContract] | None, tool: str
) -> ToolPolicyContract | None:
    if not tool_policies:
        return None
    if tool in tool_policies:
        return tool_policies[tool]
    key = normalize_tool_policy_key(tool)
    if key in tool_policies:
        return tool_policies[key]
    for candidate, contract in tool_policies.items():
        if normalize_tool_policy_key(candidate) == key:
            return contract
    return None


def extract_mutation_context(
    payload: Any,
    tool_policies: dict[str, ToolPolicyContract] | None = None,
    require_tool_policy_contract: bool = False,
) -> dict[str, Any]:
    if not isinstance(payload, dict):
        raise TypeError("Mutation payload must be a JSON object")

    mutation_sha256 = sha256_hex(canonicalize_to_bytes(payload))

    if (
        payload.get("jsonrpc") == "2.0"
        and payload.get("method") == "tools/call"
        and isinstance(payload.get("params"), dict)
    ):
        params = payload["params"]
        protocol = "mcp"
        raw_name = params.get("name")
        tool = raw_name.strip() if isinstance(raw_name, str) and raw_name.strip() else "unknown_tool"
        args = params.get("arguments") if isinstance(params.get("arguments"), dict) else {}
    else:
        protocol = "json-api"
        raw_tool = payload.get("tool") or payload.get("action") or payload.get("type") or "unknown_action"
        tool = raw_tool.strip() if isinstance(raw_tool, str) and raw_tool.strip() else "unknown_action"
        args = payload

    contract = lookup_tool_policy_contract(tool_policies, tool)
    if contract is None and require_tool_policy_contract:
        return {
            "protocol": protocol,
            "tool": tool,
            "env": "uncontracted",
            "amountUsd": 0.0,
            "args": args,
            "mutationSha256": mutation_sha256,
            "contractApplied": False,
            "contractViolation": f"unregistered_tool_contract:{tool}",
        }

    if contract is not None:
        for req_path in contract.required_args:
            val = get_path_value(args, req_path)
            if val is None or (isinstance(val, str) and not val.strip()):
                return {
                    "protocol": protocol,
                    "tool": tool,
                    "env": "unspecified",
                    "amountUsd": 0.0,
                    "args": args,
                    "mutationSha256": mutation_sha256,
                    "contractApplied": True,
                    "contractViolation": f"missing_required_arg:{req_path}",
                }

        env = "unspecified"
        if contract.env_path:
            env_val = get_path_value(args, contract.env_path)
            if isinstance(env_val, str) and env_val.strip():
                env = env_val.strip()
            elif contract.env_required:
                return {
                    "protocol": protocol,
                    "tool": tool,
                    "env": "unspecified",
                    "amountUsd": 0.0,
                    "args": args,
                    "mutationSha256": mutation_sha256,
                    "contractApplied": True,
                    "contractViolation": f"missing_required_env_arg:{contract.env_path}",
                }
        else:
            legacy_env = args.get("env") or args.get("environment")
            if isinstance(legacy_env, str) and legacy_env.strip():
                env = legacy_env.strip()

        amount_usd = 0.0
        currency: str | None = None
        if contract.monetary is not None:
            m = contract.monetary
            raw_amt = get_path_value(args, m.path)
            if raw_amt is None:
                # CXP-001 §4.6.3: monetary extractors have no silent opt-out.
                return {
                    "protocol": protocol,
                    "tool": tool,
                    "env": env,
                    "amountUsd": 0.0,
                    "args": args,
                    "mutationSha256": mutation_sha256,
                    "contractApplied": True,
                    "contractViolation": f"missing_required_monetary_arg:{m.path}",
                }
            elif not _is_number(raw_amt) or raw_amt < 0:
                return {
                    "protocol": protocol,
                    "tool": tool,
                    "env": env,
                    "amountUsd": 0.0,
                    "args": args,
                    "mutationSha256": mutation_sha256,
                    "contractApplied": True,
                    "contractViolation": f"invalid_monetary_arg:{m.path}",
                }
            else:
                amount_usd = float(raw_amt) * m.scale

            if m.currency_path:
                raw_cur = get_path_value(args, m.currency_path)
                if not isinstance(raw_cur, str) or not raw_cur.strip():
                    if m.allowed_currencies:
                        return {
                            "protocol": protocol,
                            "tool": tool,
                            "env": env,
                            "amountUsd": amount_usd,
                            "args": args,
                            "mutationSha256": mutation_sha256,
                            "contractApplied": True,
                            "contractViolation": f"missing_required_currency_arg:{m.currency_path}",
                        }
                else:
                    currency = raw_cur.strip().upper()
                    allowed_upper = [c.upper() for c in m.allowed_currencies]
                    if allowed_upper and currency not in allowed_upper:
                        return {
                            "protocol": protocol,
                            "tool": tool,
                            "env": env,
                            "amountUsd": amount_usd,
                            "currency": currency,
                            "args": args,
                            "mutationSha256": mutation_sha256,
                            "contractApplied": True,
                            "contractViolation": f"currency_not_allowed:{currency}",
                        }

        for pred in contract.predicates:
            passed, err = evaluate_argument_predicate(args, pred)
            if not passed:
                return {
                    "protocol": protocol,
                    "tool": tool,
                    "env": env,
                    "amountUsd": amount_usd,
                    **({"currency": currency} if currency else {}),
                    "args": args,
                    "mutationSha256": mutation_sha256,
                    "contractApplied": True,
                    "contractViolation": err or f"policy_predicate_failed:{pred.path}",
                }

        if contract.custom_evaluator is not None:
            cres = contract.custom_evaluator(args, payload)
            if not cres.get("allowed"):
                return {
                    "protocol": protocol,
                    "tool": tool,
                    "env": env,
                    "amountUsd": amount_usd,
                    **({"currency": currency} if currency else {}),
                    "args": args,
                    "mutationSha256": mutation_sha256,
                    "contractApplied": True,
                    "contractViolation": cres.get("reason") or f"custom_policy_denied:{tool}",
                }

        return {
            "protocol": protocol,
            "tool": tool,
            "env": env,
            "amountUsd": amount_usd,
            **({"currency": currency} if currency else {}),
            "args": args,
            "mutationSha256": mutation_sha256,
            "contractApplied": True,
        }

    # Legacy fallback when no ToolPolicyContract is supplied
    env_raw = args.get("env") or args.get("environment") or "default"
    env = env_raw.strip() if isinstance(env_raw, str) and env_raw.strip() else "default"
    amount_usd = 0.0
    legacy_amount_key: str | None = None
    legacy_amount_raw: Any = None
    if _is_number(args.get("amount_usd")):
        legacy_amount_key = "amount_usd"
        legacy_amount_raw = args["amount_usd"]
        amount_usd = float(legacy_amount_raw)
    elif _is_number(args.get("amount_cents")):
        legacy_amount_key = "amount_cents"
        legacy_amount_raw = args["amount_cents"]
        amount_usd = float(legacy_amount_raw) / 100.0
    elif _is_number(args.get("amount")):
        legacy_amount_key = "amount"
        legacy_amount_raw = args["amount"]
        amount_usd = float(legacy_amount_raw)
    if legacy_amount_raw is not None and (
        not math.isfinite(float(legacy_amount_raw)) or float(legacy_amount_raw) < 0
    ):
        return {
            "protocol": protocol,
            "tool": tool,
            "env": env,
            "amountUsd": 0.0,
            "args": args,
            "mutationSha256": mutation_sha256,
            "contractApplied": False,
            "contractViolation": f"invalid_monetary_arg:{legacy_amount_key}",
        }
    return {
        "protocol": protocol,
        "tool": tool,
        "env": env,
        "amountUsd": amount_usd,
        "args": args,
        "mutationSha256": mutation_sha256,
        "contractApplied": False,
    }


def infer_tool_policy_contract(tool_def: dict[str, Any]) -> dict[str, Any]:
    """
    Auto-infers a fail-closed ToolPolicyContract directly from an MCP `tools/list`
    JSON Schema definition using curated enterprise policy packs (Payments/Treasury,
    Database/SQL, Cloud IAM/Infra, CRM/SaaS bulk limits) — eliminating hand-written regexes.
    """
    name = str(tool_def.get("name", "")).strip()
    lower = name.lower()
    desc = str(tool_def.get("description", "")).lower()
    schema = tool_def.get("inputSchema") if isinstance(tool_def.get("inputSchema"), dict) else {}
    props = schema.get("properties") if isinstance(schema.get("properties"), dict) else {}
    prop_keys = list(props.keys())
    schema_required = tuple(
        str(r) for r in (schema.get("required") or []) if isinstance(r, str) and r.strip()
    )
    schema_sha256 = sha256_hex(canonicalize_to_bytes({"name": name, "inputSchema": schema}))

    env_path = next(
        (
            k
            for k in prop_keys
            if k.lower() in {"env", "environment", "db_env", "target_env", "cluster_env", "stage"}
        ),
        None,
    )

    # 1. Payments & Financial pack
    is_financial = bool(
        re.search(
            r"(refund|payout|transfer|wire|charge|invoice|payment|credit|billing|stripe|treasury)",
            lower,
        )
    ) or any(
        re.search(r"(amount_usd|amount_cents|payout_amount|refund_amount)", k.lower())
        for k in prop_keys
    )
    if is_financial:
        amount_key = (
            next((k for k in prop_keys if re.search(r"(amount_cents|cents)", k.lower())), None)
            or next((k for k in prop_keys if re.search(r"(amount_usd|amount|total|value)", k.lower())), None)
            or "amount"
        )
        prop_desc = str((props.get(amount_key) or {}).get("description", "")).lower() if isinstance(props.get(amount_key), dict) else ""
        is_minor = bool(
            re.search(r"cents", amount_key.lower())
            or "stripe" in lower
            or re.search(r"cents|minor unit", prop_desc or desc)
        )
        currency_key = next((k for k in prop_keys if re.search(r"(currency|iso_currency)", k.lower())), None)
        req_args = tuple(r for r in schema_required if r != amount_key)
        contract = ToolPolicyContract(
            tool=name,
            required_args=req_args,
            env_path=env_path,
            env_required=bool(env_path),
            monetary=MonetaryExtractorContract(
                path=amount_key,
                scale=0.01 if is_minor else 1.0,
                currency_path=currency_key,
                allowed_currencies=("USD",) if currency_key else (),
                required=True,
            ),
        )
        rationale = (
            f"Auto-bound minor-unit financial extractor ({amount_key} * 0.01, fail-closed if omitted)."
            if is_minor
            else f"Auto-bound required monetary extractor ({amount_key}, fail-closed if omitted)."
        )
        return {
            "tool": name,
            "policyPack": "payments-financial",
            "policy_pack": "payments-financial",
            "riskLevel": "critical",
            "risk_level": "critical",
            "schemaSha256": schema_sha256,
            "schema_sha256": schema_sha256,
            "rationale": rationale,
            "contract": contract,
        }

    # 2. Database & SQL Warehouse pack
    sql_keys = [
        k for k in prop_keys if k.lower() in {"sql", "query", "statement", "ddl", "dml", "command"}
    ]
    if sql_keys or re.search(r"(sql|query|postgres|snowflake|bigquery|warehouse|database|db_)", lower):
        target_sqls = sql_keys if sql_keys else ["sql"]
        limit_key = next(
            (k for k in prop_keys if k.lower() in {"limit", "max_rows", "row_limit"}),
            None,
        )
        preds: list[ArgumentPredicate] = []
        for target_sql in target_sqls:
            preds.append(
                ArgumentPredicate(
                    path=target_sql,
                    op="not_regex",
                    value=r"\b(DROP|TRUNCATE|DELETE|UPDATE|INSERT|MERGE|ALTER|GRANT|REVOKE|CREATE|REPLACE|UPSERT)\b",
                    required=True,
                    normalize="sql",
                )
            )
            preds.append(
                ArgumentPredicate(
                    path=target_sql,
                    op="regex",
                    value=r"^(SELECT|WITH)\s",
                    required=True,
                    normalize="sql",
                )
            )
        if limit_key:
            preds.append(ArgumentPredicate(path=limit_key, op="lte", value=1000, required=True))
        req_args = tuple(dict.fromkeys((*target_sqls, *schema_required)))
        contract = ToolPolicyContract(
            tool=name,
            required_args=req_args,
            env_path=env_path,
            env_required=bool(env_path),
            predicates=tuple(preds),
        )
        rationale = (
            f'Auto-bound normalized read-only verb allowlist (SELECT/WITH) + destructive DDL/DML guard on "{", ".join(target_sqls)}"'
            + (f" + row cap ({limit_key} <= 1000)" if limit_key else "")
            + "."
        )
        return {
            "tool": name,
            "policyPack": "database-sql",
            "policy_pack": "database-sql",
            "riskLevel": "critical",
            "risk_level": "critical",
            "schemaSha256": schema_sha256,
            "schema_sha256": schema_sha256,
            "rationale": rationale,
            "contract": contract,
        }

    # 3. Cloud IAM & Infrastructure pack
    if re.search(r"(iam|policy|role|k8s|kube|cluster|deploy|terraform|delete_prod|scale|dns|firewall)", lower):
        policy_keys = [
            k for k in prop_keys if re.search(r"(policy|permission|action|arn|scope|role)", k.lower())
        ]
        preds: list[ArgumentPredicate] = []
        for pk in policy_keys:
            preds.append(
                ArgumentPredicate(
                    path=pk,
                    op="not_regex",
                    value=r"(AdministratorAccess|PowerUserAccess|cluster-admin|\*|\?)",
                    required=True,
                )
            )
            preds.append(
                ArgumentPredicate(
                    path=pk,
                    op="regex",
                    value=r"^[A-Za-z0-9:/.+=,@_-]{1,512}\Z",
                    required=True,
                )
            )
        contract = ToolPolicyContract(
            tool=name,
            required_args=schema_required,
            env_path=env_path,
            env_required=bool(env_path),
            predicates=tuple(preds),
        )
        rationale = (
            f"Auto-bound wildcard privilege-escalation guard on {', '.join(policy_keys)} + environment boundary."
            if policy_keys
            else "Auto-bound infrastructure mutation required arguments & environment boundary."
        )
        return {
            "tool": name,
            "policyPack": "cloud-iam-infra",
            "policy_pack": "cloud-iam-infra",
            "riskLevel": "critical",
            "risk_level": "critical",
            "schemaSha256": schema_sha256,
            "schema_sha256": schema_sha256,
            "rationale": rationale,
            "contract": contract,
        }

    # 4. Enterprise SaaS & CRM Bulk pack
    bulk_key = next(
        (k for k in prop_keys if k.lower() in {"limit", "batch_size", "max_records", "record_count", "count"}),
        None,
    )
    if bulk_key or re.search(r"(export|bulk|salesforce|hubspot|zendesk|crm|contacts|leads|customers|pii|email|send)", lower):
        effective_bulk_key = bulk_key or "limit"
        req_args = tuple(dict.fromkeys((effective_bulk_key, *schema_required)))
        preds = [ArgumentPredicate(path=effective_bulk_key, op="lte", value=500, required=True)]
        contract = ToolPolicyContract(
            tool=name,
            required_args=req_args,
            env_path=env_path,
            env_required=bool(env_path),
            predicates=tuple(preds),
        )
        risk_level = "high" if re.search(r"(delete|export|pii)", lower) else "medium"
        rationale = f"Auto-bound bulk-record exfiltration cap ({effective_bulk_key} <= 500, fail-closed if omitted)."
        return {
            "tool": name,
            "policyPack": "saas-crm-bulk",
            "policy_pack": "saas-crm-bulk",
            "riskLevel": risk_level,
            "risk_level": risk_level,
            "schemaSha256": schema_sha256,
            "schema_sha256": schema_sha256,
            "rationale": rationale,
            "contract": contract,
        }

    # 5. Generic JSON Schema pack
    contract = ToolPolicyContract(
        tool=name,
        required_args=schema_required,
        env_path=env_path,
        env_required=bool(env_path),
    )
    return {
        "tool": name,
        "policyPack": "generic-schema",
        "policy_pack": "generic-schema",
        "riskLevel": "low",
        "risk_level": "low",
        "schemaSha256": schema_sha256,
        "schema_sha256": schema_sha256,
        "rationale": "Auto-derived required arguments and environment boundary from MCP JSON Schema.",
        "contract": contract,
    }


def _tool_policy_contract_to_wire_dict(contract: Any) -> dict[str, Any]:
    if isinstance(contract, ToolPolicyContract):
        return contract.to_wire_dict()
    return dict(contract)


def _inferred_contract_to_wire_dict(inferred: dict[str, Any]) -> dict[str, Any]:
    return {
        "tool": inferred["tool"],
        "policyPack": inferred["policyPack"],
        "riskLevel": inferred["riskLevel"],
        "schemaSha256": inferred["schemaSha256"],
        "rationale": inferred["rationale"],
        "contract": _tool_policy_contract_to_wire_dict(inferred["contract"]),
    }


class InferredPoliciesResult(dict):
    """Mapping of normalized tool keys to contracts, with JS-style ``.policies``/``.details`` views."""

    def __init__(self, policies: dict[str, ToolPolicyContract], details: list[dict[str, Any]]) -> None:
        super().__init__(policies)
        self._details = details

    @property
    def policies(self) -> dict[str, ToolPolicyContract]:
        return dict(self)

    @property
    def details(self) -> list[dict[str, Any]]:
        return list(self._details)


def infer_tool_policy_contracts(tools: list[dict[str, Any]]) -> InferredPoliciesResult:
    """Batch-infers fail-closed ToolPolicyContracts for a list of MCP tool definitions.

    Returns a mapping compatible with prior Python usage while exposing the JS-style
    ``policies`` and ``details`` attributes.
    """
    out: dict[str, ToolPolicyContract] = {}
    details: list[dict[str, Any]] = []
    for t in tools:
        if isinstance(t, dict) and isinstance(t.get("name"), str) and t["name"].strip():
            inferred = infer_tool_policy_contract(t)
            out[normalize_tool_policy_key(t["name"])] = inferred["contract"]
            details.append(inferred)
    return InferredPoliciesResult(out, details)
