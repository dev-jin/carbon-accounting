"""A simulated ML accelerator with an on-die energy meter and a device identity key.

Real hardware exposes these through firmware and a hardware root of trust. The
simulation keeps the same shape: the meter is a counter that only the accelerator
can advance, and the device key never leaves the accelerator object.
"""

import random
import time
from collections.abc import Callable

from carbonreceipt.attestation import DeviceCertificate, Quote, RootOfTrust, now_utc
from carbonreceipt.crypto import SigningKey, sha256_hex
from carbonreceipt.energy import Phase


class SimulatedEnergyMeter:
    """Energy counter combining a static idle draw with dynamic energy charged per operation."""

    def __init__(self, idle_watts: float, clock: Callable[[], float] = time.monotonic) -> None:
        self._idle_watts = idle_watts
        self._clock = clock
        self._started = clock()
        self._dynamic_joules = 0.0

    def charge(self, joules: float) -> None:
        self._dynamic_joules += joules

    def read(self) -> float:
        return self._idle_watts * (self._clock() - self._started) + self._dynamic_joules


class SimulatedAccelerator:
    """Accelerator whose compute cost model drives the meter and whose device key signs quotes."""

    def __init__(
        self,
        device_id: str,
        root: RootOfTrust,
        *,
        firmware_version: str = "sim-fw-1.0",
        idle_watts: float = 60.0,
        prefill_joules_per_token: float = 0.05,
        decode_joules_per_token: float = 0.45,
        jitter: float = 0.05,
        rng: random.Random | None = None,
    ) -> None:
        self.device_id = device_id
        self.firmware_measurement = sha256_hex(f"firmware:{firmware_version}".encode())
        self.meter = SimulatedEnergyMeter(idle_watts)
        self._cost = {
            Phase.PREFILL: prefill_joules_per_token,
            Phase.DECODE: decode_joules_per_token,
        }
        self._jitter = jitter
        self._rng = rng or random.Random()
        self._device_key = SigningKey.generate()
        self.certificate: DeviceCertificate = root.certify(device_id, self._device_key.public)

    def compute(self, phase: Phase, tokens: int) -> None:
        """Perform work for ``tokens`` tokens in ``phase`` and charge the meter for it."""
        noise = 1.0 + self._rng.uniform(-self._jitter, self._jitter)
        self.meter.charge(self._cost[phase] * tokens * noise)

    def quote(self, model_name: str, model_measurement: str, signing_key_hex: str) -> Quote:
        """Produce a quote over the current attested state, signed with the device key."""
        quote = Quote(
            device_id=self.device_id,
            firmware_measurement=self.firmware_measurement,
            model_name=model_name,
            model_measurement=model_measurement,
            signing_key=signing_key_hex,
            issued_at=now_utc(),
        )
        return quote.signed_by(self._device_key)
