"""LoRa airtime estimates, used to pace outgoing messages.

A radio cannot listen while it transmits. Sending messages faster than the air can carry
them only fills the radio's own queue; the destination's "received" confirmations then
arrive while the gateway is still transmitting, are missed, and delivered messages are
reported as failed (and resent). Pacing by airtime avoids that.
"""

import math

# Meshtastic modem presets: (spreading factor, bandwidth kHz, coding rate denominator 5..8).
PRESETS = {
    "SHORT_TURBO": (7, 500.0, 5),
    "SHORT_FAST": (7, 250.0, 5),
    "SHORT_SLOW": (8, 250.0, 5),
    "MEDIUM_FAST": (9, 250.0, 5),
    "MEDIUM_SLOW": (10, 250.0, 5),
    "LONG_FAST": (11, 250.0, 5),
    "LONG_MODERATE": (11, 125.0, 8),
    "LONG_SLOW": (12, 125.0, 8),
    "VERY_LONG_SLOW": (12, 62.5, 8),
    "LONG_TURBO": (11, 500.0, 8),
    # Named by the meshtastic library (2.7.11) but not set up by the radio firmware yet:
    # its modemPresetToParams() gives them the LONG_FAST settings, so they are timed the same.
    "LITE_FAST": (11, 250.0, 5),
    "LITE_SLOW": (11, 250.0, 5),
    "NARROW_FAST": (11, 250.0, 5),
    "NARROW_SLOW": (11, 250.0, 5),
}
DEFAULT_PRESET = "LONG_FAST"  # Meshtastic's default, used if the radio's setting can't be read

PREAMBLE_SYMBOLS = 16          # Meshtastic uses a 16-symbol preamble
# Bytes on air besides the text: 16-byte packet header, protobuf wrapper, and the
# authentication tag and nonce of encrypted direct messages.
PACKET_OVERHEAD_BYTES = 32
ACK_PAYLOAD_BYTES = 24         # a routing ACK: header + a few bytes

# A text DM is "slow" to send when one full packet takes longer than this (LONG_SLOW,
# LONG_MODERATE, VERY_LONG_SLOW); the help reply is shortened there.
SLOW_PACKET_SECONDS = 4.0


def lora_airtime_seconds(payload_bytes, sf, bw_khz, cr_denominator):
    """Semtech SX127x/SX126x time-on-air formula (explicit header, CRC on)."""
    t_sym = (2 ** sf) / (bw_khz * 1000.0)
    low_data_rate = 1 if t_sym > 0.016 else 0
    cr = max(1, min(4, int(cr_denominator) - 4))
    numerator = 8 * payload_bytes - 4 * sf + 28 + 16
    denominator = 4 * (sf - 2 * low_data_rate)
    payload_symbols = 8 + max(math.ceil(numerator / denominator) * (cr + 4), 0)
    return (PREAMBLE_SYMBOLS + 4.25) * t_sym + payload_symbols * t_sym


def params_for(preset_name):
    return PRESETS.get(str(preset_name or "").upper(), PRESETS[DEFAULT_PRESET])


def packet_seconds(text_bytes, params):
    """Airtime of one text packet carrying text_bytes of text."""
    sf, bw, cr = params
    return lora_airtime_seconds(int(text_bytes) + PACKET_OVERHEAD_BYTES, sf, bw, cr)


def ack_seconds(params):
    sf, bw, cr = params
    return lora_airtime_seconds(ACK_PAYLOAD_BYTES, sf, bw, cr)


def is_slow(params, text_bytes=200):
    return packet_seconds(text_bytes, params) > SLOW_PACKET_SECONDS
