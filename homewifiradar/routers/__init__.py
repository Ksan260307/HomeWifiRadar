"""対応しているルーターの一覧。"""

from __future__ import annotations

from .base import RouterAuthError, RouterClient, RouterError
from .eo_hgw import EoHomeGatewayClient

ROUTER_TYPES: dict[str, type[RouterClient]] = {
    EoHomeGatewayClient.kind: EoHomeGatewayClient,
}

__all__ = [
    "ROUTER_TYPES",
    "RouterAuthError",
    "RouterClient",
    "RouterError",
    "create_router",
    "list_router_types",
]


def list_router_types() -> list[dict]:
    return [
        {"id": cls.kind, "label": cls.label, "default_host": cls.default_host}
        for cls in ROUTER_TYPES.values()
    ]


def create_router(kind: str, host: str | None, password: str) -> RouterClient:
    cls = ROUTER_TYPES.get(kind)
    if cls is None:
        raise RouterError(f"対応していないルーターです: {kind}")
    return cls(host=host or None, password=password)
