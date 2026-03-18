"""
Bluetooth Mesh GATT Proxy Bearer

Implements BT Mesh GATT Proxy protocol (Mesh Profile spec 6.6) to communicate
directly with nodes acting as Proxy Servers (service UUID 0x1828).

Replaces bluetooth-meshd advertising bearer, which Haefele nodes ignore
when operating in proxy mode.
"""

import asyncio
import logging
import os
import struct
from enum import IntEnum

from bleak import BleakClient

from bluetooth_mesh.crypto import (
    ApplicationKey,
    NetworkKey,
    aes_ccm_encrypt,
    aes_ecb,
    k2,
)

MESH_PROXY_SERVICE_UUID = "00001828-0000-1000-8000-00805f9b34fb"
MESH_PROXY_DATA_IN_UUID = "00002add-0000-1000-8000-00805f9b34fb"
MESH_PROXY_DATA_OUT_UUID = "00002ade-0000-1000-8000-00805f9b34fb"


class ProxyPDUType(IntEnum):
    NETWORK_PDU  = 0x00
    MESH_BEACON  = 0x01
    PROXY_CONFIG = 0x02
    PROVISIONING = 0x03


class SAR(IntEnum):
    COMPLETE     = 0x00
    FIRST        = 0x01
    CONTINUATION = 0x02
    LAST         = 0x03


class MeshGattNode:
    """
    High-level interface to a single Mesh Proxy node via GATT.

    Handles:
      - BLE connection and GATT characteristic discovery
      - PDU segmentation / reassembly (BT Mesh 6.6.2)
      - Upper transport encryption  (BT Mesh 3.6 / 3.8.5.2)
      - Network layer encryption + obfuscation (BT Mesh 3.4 / 3.8.5.1)
      - Generic OnOff, Light Lightness, Light CTL set-unacknowledged
    """

    def __init__(self, mac: str, unicast: int,
                 net_key_hex: str, app_key_hex: str,
                 iv_index: int = 0, src_address: int = 0x0050):
        self.mac = mac
        self.unicast = unicast

        self._net_key_bytes = bytes.fromhex(net_key_hex)
        self._app_key_bytes = bytes.fromhex(app_key_hex)
        self._iv_index = iv_index
        self._src = src_address

        # k2(NetKey, 0x00) -> (NID, EncryptionKey, PrivacyKey)
        self._nid, self._enc_key, self._priv_key = k2(self._net_key_bytes, b"\x00")

        # AID from AppKey
        ak = ApplicationKey(self._app_key_bytes)
        self._aid = ak.aid

        self._seq = int.from_bytes(os.urandom(3), "big") & 0x3FFFFF

        self._client: BleakClient = None
        self._data_in = None
        self._reassembly_buf = bytearray()
        self._incoming: asyncio.Queue = asyncio.Queue()

    # ------------------------------------------------------------------
    # Connection
    # ------------------------------------------------------------------

    async def connect(self, timeout: float = 15.0):
        self._client = BleakClient(self.mac, timeout=timeout)
        await self._client.connect()
        logging.info(f"[GATT] Connected to {self.mac}")

        self._data_in = self._client.services.get_characteristic(MESH_PROXY_DATA_IN_UUID)
        data_out = self._client.services.get_characteristic(MESH_PROXY_DATA_OUT_UUID)

        if not self._data_in or not data_out:
            raise Exception(f"[GATT] Mesh Proxy characteristics not found on {self.mac}")

        await self._client.start_notify(data_out, self._on_notification)
        logging.info(f"[GATT] Proxy ready on {self.mac}")

    async def disconnect(self):
        if self._client and self._client.is_connected:
            await self._client.disconnect()
            logging.info(f"[GATT] Disconnected from {self.mac}")

    @property
    def is_connected(self) -> bool:
        return self._client is not None and self._client.is_connected

    # ------------------------------------------------------------------
    # PDU segmentation / reassembly (BT Mesh 6.6.2)
    # ------------------------------------------------------------------

    def _on_notification(self, _, data: bytearray):
        header = data[0]
        sar = (header >> 6) & 0x03
        pdu_type = header & 0x3F
        payload = bytes(data[1:])

        if sar in (SAR.COMPLETE, SAR.FIRST):
            self._reassembly_buf = bytearray(payload)
        else:
            self._reassembly_buf.extend(payload)

        if sar in (SAR.COMPLETE, SAR.LAST):
            self._incoming.put_nowait((pdu_type, bytes(self._reassembly_buf)))
            logging.debug(f"[GATT] <- type={pdu_type} {self._reassembly_buf.hex()}")

    async def _send_proxy_pdu(self, pdu_type: ProxyPDUType, data: bytes):
        mtu = 20
        max_payload = mtu - 1
        chunks = [data[i:i + max_payload] for i in range(0, len(data), max_payload)]

        for i, chunk in enumerate(chunks):
            if len(chunks) == 1:
                sar = SAR.COMPLETE
            elif i == 0:
                sar = SAR.FIRST
            elif i == len(chunks) - 1:
                sar = SAR.LAST
            else:
                sar = SAR.CONTINUATION

            header = (int(sar) << 6) | int(pdu_type)
            await self._client.write_gatt_char(
                self._data_in, bytes([header]) + chunk, response=False
            )

    # ------------------------------------------------------------------
    # Sequence number
    # ------------------------------------------------------------------

    def _next_seq(self) -> int:
        self._seq = (self._seq + 1) & 0xFFFFFF
        return self._seq

    # ------------------------------------------------------------------
    # Network PDU construction (BT Mesh 3.4 + 3.6 + 3.8)
    # ------------------------------------------------------------------

    def _build_network_pdu(self, dst: int, opcode: int, params: bytes) -> bytes:
        seq = self._next_seq()
        ctl = 0
        ttl = 5

        # Access PDU
        if opcode <= 0x7E:
            access_pdu = bytes([opcode]) + params
        else:
            access_pdu = struct.pack(">H", opcode) + params

        # Upper transport nonce (BT Mesh 3.8.5.2)
        app_nonce = (
            bytes([0x01, 0x00])
            + seq.to_bytes(3, "big")
            + struct.pack(">H", self._src)
            + struct.pack(">H", dst)
            + struct.pack(">I", self._iv_index)
        )

        # Encrypt access PDU with AppKey (AES-CCM, 4-byte MIC)
        upper_transport = aes_ccm_encrypt(
            self._app_key_bytes, app_nonce, access_pdu, tag_length=4
        )

        # Network nonce (BT Mesh 3.8.5.1)
        net_nonce = (
            bytes([0x00, (ctl << 7) | (ttl & 0x7F)])
            + seq.to_bytes(3, "big")
            + struct.pack(">H", self._src)
            + bytes([0x00, 0x00])
            + struct.pack(">I", self._iv_index)
        )

        # Payload to encrypt: DST(2) + UpperTransport
        dst_transport = struct.pack(">H", dst) + upper_transport

        # Encrypt with EncryptionKey (AES-CCM, 4-byte NetMIC)
        encrypted_payload = aes_ccm_encrypt(
            self._enc_key, net_nonce, dst_transport, tag_length=4
        )

        # Obfuscation (BT Mesh 3.8.7.3)
        privacy_plaintext = (
            b"\x00" * 5
            + struct.pack(">I", self._iv_index)
            + encrypted_payload[:7]
        )
        pecb = aes_ecb(self._priv_key, privacy_plaintext)

        cleartext_header = (
            bytes([(ctl << 7) | (ttl & 0x7F)])
            + seq.to_bytes(3, "big")
            + struct.pack(">H", self._src)
        )
        obfuscated = bytes(a ^ b for a, b in zip(cleartext_header, pecb[:6]))

        ivi_nid = ((self._iv_index & 0x01) << 7) | (self._nid & 0x7F)
        network_pdu = bytes([ivi_nid]) + obfuscated + encrypted_payload

        logging.debug(
            f"[GATT] -> dst={dst:04x} seq={seq} "
            f"opcode=0x{opcode:04x} pdu={network_pdu.hex()}"
        )
        return network_pdu

    async def _send(self, dst: int, opcode: int, params: bytes):
        pdu = self._build_network_pdu(dst, opcode, params)
        await self._send_proxy_pdu(ProxyPDUType.NETWORK_PDU, pdu)

    # ------------------------------------------------------------------
    # Generic OnOff (0x8203 Set Unacknowledged)
    # ------------------------------------------------------------------

    async def set_onoff(self, onoff: bool):
        tid = self._next_seq() & 0xFF
        params = struct.pack("BB", int(onoff), tid)
        await self._send(self.unicast, 0x8203, params)
        logging.info(f"[GATT] {self.unicast:04x} OnOff -> {'ON' if onoff else 'OFF'}")

    # ------------------------------------------------------------------
    # Light Lightness (0x8252 Set Unacknowledged)
    # ------------------------------------------------------------------

    async def set_lightness(self, lightness: int):
        tid = self._next_seq() & 0xFF
        params = struct.pack("<HB", lightness & 0xFFFF, tid)
        await self._send(self.unicast, 0x8252, params)
        logging.info(f"[GATT] {self.unicast:04x} Lightness -> {lightness}")

    # ------------------------------------------------------------------
    # Light CTL (0x8260 Set Unacknowledged) - Tunable White
    # ------------------------------------------------------------------

    async def set_ctl(self, lightness: int, temperature: int):
        """
        lightness:   0-65535
        temperature: 800-20000 K (BT Mesh CTL range)
        """
        tid = self._next_seq() & 0xFF
        # Lightness(2) + Temperature(2) + DeltaUV(2) + TID(1)
        params = struct.pack("<HHHB", lightness & 0xFFFF,
                             temperature & 0xFFFF, 0x0000, tid)
        await self._send(self.unicast, 0x8260, params)
        logging.info(
            f"[GATT] {self.unicast:04x} CTL -> "
            f"lightness={lightness} temp={temperature}K"
        )
