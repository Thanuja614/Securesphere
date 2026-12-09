"""Defensive authorization scope validation and asset criticality/risk scoring engine."""

from __future__ import annotations

import ipaddress

from app.core.exceptions import ScopeViolationError, ValidationError


def validate_ip_address(ip_value: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    """Validate IPv4/IPv6 syntax."""
    try:
        return ipaddress.ip_address(ip_value.strip())
    except ValueError as exc:
        raise ValidationError("Invalid IP address format.", details={"ip_address": ip_value}) from exc


def validate_cidr_list(cidrs: list[str]) -> list[str]:
    """Validate and normalize CIDR network definitions."""
    normalized: list[str] = []
    for raw in cidrs:
        try:
            net = ipaddress.ip_network(raw.strip(), strict=False)
            normalized.append(str(net))
        except ValueError as exc:
            raise ValidationError("Invalid CIDR range.", details={"cidr": raw}) from exc
    return normalized


def is_asset_in_authorized_scope(
    *,
    ip_address: str,
    hostname: str,
    cidr_ranges: list[str],
    allowed_domains: list[str],
) -> bool:
    """Return True only if IP falls in an authorized CIDR or hostname matches an allowed domain."""
    ip_obj = validate_ip_address(ip_address)
    for cidr in cidr_ranges:
        try:
            network = ipaddress.ip_network(cidr, strict=False)
            if ip_obj in network:
                return True
        except ValueError:
            continue

    host_norm = hostname.strip().lower().rstrip(".")
    for domain in allowed_domains:
        dom = domain.strip().lower().lstrip("*.")
        if dom and (host_norm == dom or host_norm.endswith(f".{dom}")):
            return True
    return False


def enforce_authorized_scope(
    *,
    ip_address: str,
    hostname: str,
    cidr_ranges: list[str],
    allowed_domains: list[str],
) -> None:
    """Raise ScopeViolationError if target lies outside approved organizational boundaries."""
    if not is_asset_in_authorized_scope(
        ip_address=ip_address,
        hostname=hostname,
        cidr_ranges=cidr_ranges,
        allowed_domains=allowed_domains,
    ):
        raise ScopeViolationError(
            "Target asset is outside authorized organizational discovery scope.",
            details={"ip_address": ip_address, "hostname": hostname},
        )


def compute_asset_risk_score(
    *,
    criticality_score: int,
    exposure: str,
    device_class: str,
    software_count: int = 0,
) -> float:
    """Compute explainable baseline risk score (0-100) from asset attributes."""
    exposure_weight = {"internet": 28.0, "dmz": 18.0, "partner": 12.0, "internal": 4.0}.get(
        exposure.lower(), 6.0
    )
    class_weight = {
        "domain_controller": 18.0,
        "database": 15.0,
        "firewall": 14.0,
        "server": 10.0,
        "cloud_workload": 12.0,
        "endpoint": 7.0,
    }.get(device_class.lower(), 8.0)
    crit_component = max(0, min(criticality_score, 100)) * 0.45
    surface_component = min(software_count * 1.2, 10.0)
    return round(min(100.0, crit_component + exposure_weight + class_weight + surface_component), 2)
