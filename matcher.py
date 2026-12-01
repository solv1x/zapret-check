from models import Signature
from normalizer import normalize


class Matcher:
    def __init__(self, signatures: list[Signature]):
        self.sigs = [s for s in signatures if s.match]

    def find_matches(self, raw_name: str, source_type: str) -> list[Signature]:
        if not raw_name:
            return []
        norm = normalize(raw_name)
        if not norm:
            return []
        results = []
        for sig in self.sigs:
            if not self._type_matches(sig.type, source_type):
                continue
            if sig.normalized_match in norm:
                results.append(sig)
        return results

    @staticmethod
    def _type_matches(sig_type: str, source_type: str) -> bool:
        if sig_type.lower() == "all":
            return True
        return any(
            t.strip().lower() == source_type.lower()
            for t in sig_type.split("|")
        )