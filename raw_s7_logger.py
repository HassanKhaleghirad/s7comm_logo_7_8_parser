import json
import logging
import os
import socket
import struct
import time
from datetime import datetime, timezone
from logging.handlers import RotatingFileHandler

# importهای نسبی چون این فایل داخل پکیج snap7 است
# در raw_s7_logger.py — به‌جای from .s7protocol / from .datatypes / from .error
from s7protocol import (
    S7Protocol,
    get_return_code_description,
)
from datatypes import S7Area, S7WordLen
from error import S7ProtocolError

# ==========================================
# JSONL Logger
# ==========================================
raw_logger = logging.getLogger("s7comm.raw")
LOG_DIR = os.path.join(os.getcwd(), "data", "logs")
os.makedirs(LOG_DIR, exist_ok=True)
LOG_FILE = os.path.join(LOG_DIR, "s7comm_raw.jsonl")

if not any(
    isinstance(h, RotatingFileHandler)
    and getattr(h, "baseFilename", None) == os.path.abspath(LOG_FILE)
    for h in raw_logger.handlers
):
    fh = RotatingFileHandler(
        LOG_FILE, maxBytes=10 * 1024 * 1024, backupCount=5, encoding="utf-8"
    )
    fh.setFormatter(logging.Formatter("%(message)s"))
    raw_logger.addHandler(fh)

raw_logger.setLevel(logging.INFO)
raw_logger.propagate = False


def _json_safe(obj):
    if isinstance(obj, bytes):
        return obj.hex()
    if isinstance(obj, (bytearray, memoryview)):
        return bytes(obj).hex()
    if isinstance(obj, dict):
        return {k: _json_safe(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [_json_safe(v) for v in obj]
    return obj


def log_raw_event(operation, direction, raw_bytes, parsed_fields=None, error=None):
    event = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "event_type": f"s7comm_raw_{operation}",
        "protocol": "S7comm-Raw",
        "operation": operation,
        "direction": direction,
        "raw_hex": raw_bytes.hex() if raw_bytes else None,
        "raw_len": len(raw_bytes) if raw_bytes else 0,
        "error": error,
    }
    if parsed_fields:
        event.update(_json_safe(parsed_fields))
    raw_logger.info(json.dumps(event, ensure_ascii=False))


# ==========================================
# TPKT / COTP
# ==========================================
def build_cotp_connection_request(local_tsap, remote_tsap):
    cotp_cr = bytearray()
    cotp_cr.append(0x11)
    cotp_cr.append(0xE0)
    cotp_cr += struct.pack(">H", 0x0000)
    cotp_cr += struct.pack(">H", 0x0001)
    cotp_cr.append(0x00)
    cotp_cr += bytes([0xC0, 0x01, 0x0A])
    cotp_cr += bytes([0xC1, 0x02]) + struct.pack(">H", local_tsap)
    cotp_cr += bytes([0xC2, 0x02]) + struct.pack(">H", remote_tsap)
    cotp_cr[0] = len(cotp_cr) - 1
    tpkt_len = 4 + len(cotp_cr)
    return struct.pack(">BBH", 0x03, 0x00, tpkt_len) + bytes(cotp_cr)


def wrap_s7_pdu_in_cotp_data(s7_pdu):
    cotp_data = bytes([0x02, 0xF0, 0x80]) + s7_pdu
    tpkt_len = 4 + len(cotp_data)
    return struct.pack(">BBH", 0x03, 0x00, tpkt_len) + cotp_data


def extract_s7_from_tpkt(raw):
    if len(raw) < 7:
        raise S7ProtocolError("Response too short for TPKT/COTP")
    tpkt_ver, _, _ = struct.unpack(">BBH", raw[0:4])
    _, cotp_type, _ = struct.unpack(">BBB", raw[4:7])
    if tpkt_ver != 3:
        raise S7ProtocolError(f"Invalid TPKT version: {tpkt_ver}")
    if cotp_type != 0xF0:
        raise S7ProtocolError(f"Unexpected COTP PDU type: {cotp_type:#02x}")
    return raw[7:]


def recv_full(sock, timeout=5.0):
    """خواندن یک PDU کامل بر اساس طول TPKT."""
    sock.settimeout(timeout)
    header = b""
    while len(header) < 4:
        chunk = sock.recv(4 - len(header))
        if not chunk:
            raise S7ProtocolError("Connection closed while reading TPKT header")
        header += chunk
    tpkt_len = struct.unpack(">H", header[2:4])[0]
    body = b""
    while len(body) < tpkt_len - 4:
        chunk = sock.recv(tpkt_len - 4 - len(body))
        if not chunk:
            raise S7ProtocolError("Connection closed while reading TPKT body")
        body += chunk
    return header + body


# ==========================================
# آدرس‌دهی LOGO (مطابق snap7.logo)
# ==========================================
def parse_logo_address(vm_address):
    """
    V10.2 -> DB1، start = 10*8 + 2 با S7WordLen.BIT
    VW20  -> DB1، start = 20      با S7WordLen.WORD
    V10   -> DB1، start = 10      با S7WordLen.BYTE
    """
    addr = vm_address.upper().strip()
    if not addr.startswith("V"):
        raise ValueError(f"Unsupported LOGO address: {vm_address}")
    rest = addr[1:]

    if rest.startswith("W"):
        return S7Area.DB, 1, int(rest[1:]), S7WordLen.WORD, 1

    if "." in rest:
        byte_str, bit_str = rest.split(".")
        bit_address = (int(byte_str) * 8) + int(bit_str)
        return S7Area.DB, 1, bit_address, S7WordLen.BIT, 1

    return S7Area.DB, 1, int(rest), S7WordLen.BYTE, 1


def decode_value(word_len, data_bytes):
    if word_len == S7WordLen.BIT:
        return bool(data_bytes[0] & 0x01) if data_bytes else False
    if word_len == S7WordLen.BYTE:
        return data_bytes[0]
    if word_len == S7WordLen.WORD:
        return struct.unpack(">H", data_bytes[:2])[0]
    if word_len == S7WordLen.INT:
        return struct.unpack(">h", data_bytes[:2])[0]
    if word_len == S7WordLen.DWORD:
        return struct.unpack(">I", data_bytes[:4])[0]
    if word_len == S7WordLen.DINT:
        return struct.unpack(">i", data_bytes[:4])[0]
    if word_len == S7WordLen.REAL:
        return struct.unpack(">f", data_bytes[:4])[0]
    return data_bytes


def encode_value(word_len, value):
    if word_len == S7WordLen.BIT:
        return bytes([0x01 if value else 0x00])
    if word_len == S7WordLen.BYTE:
        return bytes([int(value) & 0xFF])
    if word_len == S7WordLen.WORD:
        return struct.pack(">H", int(value) & 0xFFFF)
    if word_len == S7WordLen.INT:
        return struct.pack(">h", int(value))
    if word_len == S7WordLen.DWORD:
        return struct.pack(">I", int(value) & 0xFFFFFFFF)
    if word_len == S7WordLen.DINT:
        return struct.pack(">i", int(value))
    if word_len == S7WordLen.REAL:
        return struct.pack(">f", float(value))
    raise ValueError(f"Unsupported word length: {word_len}")


# ==========================================
# کلاینت اصلی
# ==========================================
class RawS7Client:
    def __init__(self, *args, **kwargs):
        self._sock = None
        self._connected = False
        self._plc_ip = None
        self._plc_port = None
        self._tsap_local = None
        self._tsap_remote = None
        self._protocol = S7Protocol()

    def _connection_context(self):
        ctx = {}
        if self._plc_ip is not None:
            ctx["ip"] = self._plc_ip
        if self._plc_port is not None:
            ctx["port"] = self._plc_port
        if self._tsap_local is not None:
            ctx["tsap_local"] = self._tsap_local
        if self._tsap_remote is not None:
            ctx["tsap_remote"] = self._tsap_remote
        return ctx

    def connect(self, ip_address, tsap_snap7, tsap_logo, tcpport=102):
        t0 = time.perf_counter()
        try:
            self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self._sock.settimeout(5.0)
            self._sock.connect((ip_address, tcpport))
            self._plc_ip = ip_address
            self._plc_port = tcpport
            self._tsap_local = hex(tsap_snap7)
            self._tsap_remote = hex(tsap_logo)

            cotp_req = build_cotp_connection_request(tsap_snap7, tsap_logo)
            log_raw_event("cotp_connect", "request", cotp_req, self._connection_context())
            self._sock.send(cotp_req)
            cotp_resp = recv_full(self._sock)
            log_raw_event("cotp_connect", "response", cotp_resp, self._connection_context())

            setup_pdu = self._protocol.build_setup_communication_request()
            setup_pkt = wrap_s7_pdu_in_cotp_data(setup_pdu)
            log_raw_event("s7_setup", "request", setup_pkt, self._connection_context())
            self._sock.send(setup_pkt)
            setup_resp = recv_full(self._sock)

            try:
                parsed = self._protocol.parse_response(extract_s7_from_tpkt(setup_resp))
                parsed_ctx = {**self._connection_context(), **parsed}
            except Exception as parse_err:
                parsed_ctx = {**self._connection_context(), "parse_error": str(parse_err)}
            log_raw_event("s7_setup", "response", setup_resp, parsed_ctx)

            self._connected = True
            log_raw_event("connect", "response", None, {
                **self._connection_context(),
                "status": "ok",
                "duration_ms": round((time.perf_counter() - t0) * 1000, 3),
            })
        except Exception as e:
            log_raw_event("connect", "response", None, {
                **self._connection_context(), "status": "error", "error": str(e),
            })
            if self._sock:
                try:
                    self._sock.close()
                except Exception:
                    pass
            self._sock = None
            self._connected = False
            raise

    def get_connected(self):
        return self._connected

    def read(self, vm_address):
        if not self._connected:
            raise RuntimeError("Not connected")
        t0 = time.perf_counter()
        try:
            area, db_number, start, word_len, count = parse_logo_address(vm_address)
            pdu = self._protocol.build_read_request(area, db_number, start, word_len, count)
            pkt = wrap_s7_pdu_in_cotp_data(pdu)

            ctx = {**self._connection_context(), "address": vm_address}
            log_raw_event("read_var", "request", pkt, ctx)

            self._sock.send(pkt)
            resp = recv_full(self._sock)

            try:
                parsed = self._protocol.parse_response(extract_s7_from_tpkt(resp))
                data_bytes = self._protocol.extract_read_data(parsed, word_len, count)
                value = decode_value(word_len, bytes(data_bytes))
                parsed_ctx = {
                    **self._connection_context(),
                    **parsed,
                    "address": vm_address,
                    "value": value,
                    "duration_ms": round((time.perf_counter() - t0) * 1000, 3),
                }
            except Exception as parse_err:
                parsed_ctx = {
                    **self._connection_context(),
                    "address": vm_address,
                    "parse_error": str(parse_err),
                }
                value = None

            log_raw_event("read_var", "response", resp, parsed_ctx)

            if value is None:
                raise S7ProtocolError(
                    f"Read failed: {parsed_ctx.get('parse_error', 'unknown error')}"
                )
            return value

        except Exception as e:
            log_raw_event("read_var", "response", None, {
                **self._connection_context(), "address": vm_address, "error": str(e),
            })
            raise

    def write(self, vm_address, value):
        if not self._connected:
            raise RuntimeError("Not connected")
        t0 = time.perf_counter()
        try:
            area, db_number, start, word_len, count = parse_logo_address(vm_address)
            data_bytes = encode_value(word_len, value)

            pdu = self._protocol.build_write_request(area, db_number, start, word_len, data_bytes)
            pkt = wrap_s7_pdu_in_cotp_data(pdu)

            ctx = {**self._connection_context(), "address": vm_address, "value": value}
            log_raw_event("write_var", "request", pkt, ctx)

            self._sock.send(pkt)
            resp = recv_full(self._sock)

            try:
                parsed = self._protocol.parse_response(extract_s7_from_tpkt(resp))
                self._protocol.check_write_response(parsed)
                parsed_ctx = {
                    **self._connection_context(),
                    **parsed,
                    "address": vm_address,
                    "value": value,
                    "duration_ms": round((time.perf_counter() - t0) * 1000, 3),
                }
            except Exception as parse_err:
                parsed_ctx = {
                    **self._connection_context(),
                    "address": vm_address,
                    "value": value,
                    "parse_error": str(parse_err),
                }

            log_raw_event("write_var", "response", resp, parsed_ctx)

            if "parse_error" in parsed_ctx:
                raise S7ProtocolError(f"Write failed: {parsed_ctx['parse_error']}")

        except Exception as e:
            log_raw_event("write_var", "response", None, {
                **self._connection_context(), "address": vm_address, "value": value,
                "error": str(e),
            })
            raise

    def disconnect(self):
        if self._sock:
            try:
                self._sock.close()
            except Exception:
                pass
        self._sock = None
        self._connected = False
        log_raw_event("disconnect", "response", None, {
            **self._connection_context(), "status": "ok",
        })
        self._plc_ip = None
        self._plc_port = None
        self._tsap_local = None
        self._tsap_remote = None

    def destroy(self):
        self.disconnect()