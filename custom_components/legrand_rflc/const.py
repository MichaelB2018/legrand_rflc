"""Constants for the Legrand RFLC integration."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Final

from homeassistant.config_entries import ConfigEntry

from .hub import Hub

DOMAIN: Final = "legrand_rflc"


@dataclass
class LegrandRFLCData:
    """Runtime data for the Legrand RFLC integration."""

    hub: Hub
    hub_device_id: str | None = None


type LegrandRFLCConfigEntry = ConfigEntry[LegrandRFLCData]
