"""The trusted execution environment: runs the model, meters energy and issues receipts.

Everything in this module represents code that would execute inside the
accelerator's TEE. The receipt signing key is generated here and is certified
by the device quote; nothing outside the enclave can produce a valid receipt.
"""

from dataclasses import dataclass

from pydantic import BaseModel, Field

from carbonreceipt.accelerator import SimulatedAccelerator
from carbonreceipt.attestation import Attestation, now_utc
from carbonreceipt.crypto import SigningKey, canonical_json, sha256_hex
from carbonreceipt.energy import (
    Apportionment,
    ApportionmentRule,
    EnergyAttribution,
    Phase,
    apportion,
    grams_co2,
)
from carbonreceipt.grid import CarbonIntensity
from carbonreceipt.model import StubModel
from carbonreceipt.receipt import CarbonEmission, CarbonReceipt, ModelIdentity


class InferenceRequest(BaseModel):
    prompt: str = Field(min_length=1, max_length=8192)
    max_tokens: int = Field(default=64, ge=1, le=1024)

    def digest(self) -> str:
        return sha256_hex(canonical_json(self.model_dump(mode="json")))


@dataclass(frozen=True)
class Execution:
    request: InferenceRequest
    output: str
    energy: EnergyAttribution


class Enclave:
    def __init__(
        self,
        accelerator: SimulatedAccelerator,
        model: StubModel,
        *,
        overhead_factor: float = 1.0,
        apportionment_rule: ApportionmentRule = ApportionmentRule.PROPORTIONAL_TOKENS,
    ) -> None:
        self._accelerator = accelerator
        self._model = model
        self._overhead_factor = overhead_factor
        self._rule = apportionment_rule
        self._signing_key = SigningKey.generate()
        self.attestation = Attestation(
            quote=accelerator.quote(model.name, model.measurement, self._signing_key.public.hex()),
            device_certificate=accelerator.certificate,
        )

    @property
    def model_identity(self) -> ModelIdentity:
        return ModelIdentity(name=self._model.name, measurement=self._model.measurement)

    def execute(self, batch: list[InferenceRequest]) -> list[Execution]:
        """Run a batch through prefill and decode, metering each phase boundary."""
        meter = self._accelerator.meter
        prompt_tokens = [len(self._model.tokenize(r.prompt)) for r in batch]

        start = meter.read()
        for count in prompt_tokens:
            self._accelerator.compute(Phase.PREFILL, count)
        after_prefill = meter.read()

        outputs = [self._model.generate(r.prompt, r.max_tokens) for r in batch]
        for tokens in outputs:
            self._accelerator.compute(Phase.DECODE, len(tokens))
        end = meter.read()

        prefill_energy = apportion(after_prefill - start, prompt_tokens, self._rule)
        decode_energy = apportion(end - after_prefill, [len(t) for t in outputs], self._rule)
        batch_joules = end - start

        executions = []
        for i, request in enumerate(batch):
            energy = EnergyAttribution.build(
                prefill_joules=prefill_energy[i],
                decode_joules=decode_energy[i],
                prefill_tokens=prompt_tokens[i],
                decode_tokens=len(outputs[i]),
                overhead_factor=self._overhead_factor,
                apportionment=Apportionment(
                    rule=self._rule,
                    batch_size=len(batch),
                    share=(prefill_energy[i] + decode_energy[i]) / batch_joules
                    if batch_joules
                    else 1.0 / len(batch),
                ),
            )
            executions.append(Execution(request, " ".join(outputs[i]), energy))
        return executions

    def issue_receipt(self, execution: Execution, intensity: CarbonIntensity) -> CarbonReceipt:
        grams = grams_co2(
            execution.energy.total_joules,
            intensity.grams_per_kwh,
            execution.energy.overhead_factor,
        )
        receipt = CarbonReceipt(
            issued_at=now_utc(),
            region=intensity.region,
            request_hash=execution.request.digest(),
            response_hash=sha256_hex(execution.output.encode()),
            model=self.model_identity,
            energy=execution.energy,
            carbon=CarbonEmission(grams=grams, intensity=intensity),
            attestation=self.attestation,
        )
        return receipt.signed_by(self._signing_key)
