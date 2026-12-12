"""B0: plaintext reference. Correctness only; not a security baseline."""

from .common import SystemUnderTest, answer_from_records, response_size


class B0Plaintext(SystemUnderTest):
    code = "B0"
    description = "Plaintext reference (correctness only)"

    def prepare(self, dataset, meter):
        self.records = list(dataset.records.values())
        self.by_id = dataset.records

    def query(self, q, meter):
        if q["kind"] in ("point", "miss"):
            result = self.by_id.get(q["id"])
        else:
            result = answer_from_records(q, self.records)
        meter.response_bytes += response_size(result)
        return result
