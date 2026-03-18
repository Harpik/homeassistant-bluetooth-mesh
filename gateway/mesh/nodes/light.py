import asyncio
import logging

from mesh.node import Node
from mesh.gatt import MeshGattNode
from tools import Config


class Light(Node):
    """
    Tunable White light node via GATT Proxy bearer.

    Bypasses bluetooth-meshd entirely and connects directly to the node
    via BLE GATT (Mesh Proxy Service 0x1828).

    Supports:
      - Generic OnOff (turn on/off)
      - Light Lightness (brightness 0-65535)
      - Light CTL (brightness + color temperature, for Tunable White)
    """

    OnOffProperty      = "onoff"
    BrightnessProperty = "brightness"
    TemperatureProperty = "temperature"

    def __init__(self, uuid, type, unicast, count, configured=False, config=None):
        super().__init__(uuid, type, unicast, count, configured, config)

        # All three features always available for Haefele Tunable White nodes
        self._features = {
            Light.OnOffProperty,
            Light.BrightnessProperty,
            Light.TemperatureProperty,
        }

        # GATT node — MAC and keys come from config.yaml
        self._gatt: MeshGattNode = None

    def supports(self, prop):
        return prop in self._features

    # ------------------------------------------------------------------
    # Bind: connect via GATT instead of D-Bus
    # ------------------------------------------------------------------

    async def bind(self, app):
        """Connect to the node via GATT Proxy and mark as ready."""
        self._app = app

        mac      = self.config.require("mac")
        net_key  = self.config.require("net_key")
        app_key  = self.config.require("app_key")
        iv_index = self.config.optional("iv_index", 0)
        src      = self.config.optional("src_address", 0x0050)

        self._gatt = MeshGattNode(
            mac      = mac,
            unicast  = self.unicast,
            net_key_hex = net_key,
            app_key_hex = app_key,
            iv_index = iv_index,
            src_address = src,
        )

        try:
            await self._gatt.connect(timeout=20.0)
            logging.info(f"[Light] {self} connected via GATT")
            self.ready.set()
        except Exception:
            logging.exception(f"[Light] Failed to connect {self} via GATT")

    # ------------------------------------------------------------------
    # Commands
    # ------------------------------------------------------------------

    async def turn_on(self):
        await self._ensure_connected()
        await self._gatt.set_onoff(True)
        self.notify(Light.OnOffProperty, True)

    async def turn_off(self):
        await self._ensure_connected()
        await self._gatt.set_onoff(False)
        self.notify(Light.OnOffProperty, False)

    async def set_brightness(self, brightness):
        """brightness: 0-255 (HA scale) -> converted to 0-65535 (BT Mesh)"""
        await self._ensure_connected()
        mesh_brightness = int(brightness / 255 * 65535)
        temp = self.retained(Light.TemperatureProperty, 4000)
        await self._gatt.set_ctl(mesh_brightness, temp)
        self.notify(Light.BrightnessProperty, brightness)

    async def set_kelvin(self, temperature):
        """temperature in Kelvin (800-20000)"""
        await self._ensure_connected()
        brightness = self.retained(Light.BrightnessProperty, 128)
        mesh_brightness = int(brightness / 255 * 65535)
        await self._gatt.set_ctl(mesh_brightness, temperature)
        self.notify(Light.TemperatureProperty, temperature)

    async def set_mireds(self, mireds):
        """temperature in mireds -> converted to Kelvin"""
        kelvin = 1000000 // mireds
        await self.set_kelvin(kelvin)

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    async def _ensure_connected(self):
        if self._gatt is None or not self._gatt.is_connected:
            logging.warning(f"[Light] {self} not connected, reconnecting...")
            await self.bind(self._app)
