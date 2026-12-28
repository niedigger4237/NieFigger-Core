import json
import tempfile
import unittest
from copy import deepcopy
from pathlib import Path

from architecture_contract import EvidenceError, MODULES, assess, describe, parse_go_mod


class ContractTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        (self.root / "option").mkdir()
        (self.root / "go.mod").write_text(
            "module test.local/core\n\ngo 1.26.12\nrequire (\n"
            "github.com/sagernet/wireguard-go v0.0.8\n"
            "github.com/sagernet/quic-go v0.61.0 // indirect\n)\n"
            "replace github.com/sagernet/wireguard-go => ../wireguard-local\n",
            encoding="utf-8",
        )
        (self.root / "option" / "masque.go").write_text(
            "package option\n\ntype MASQUEOutboundOptions struct {}", encoding="utf-8")
        (self.root / "option" / "wireguard.go").write_text(
            "package option\n\ntype WireGuardEndpointOptions struct {}", encoding="utf-8")
        self.reference = {
            "revision": "1" * 40,
            **describe(self.root),
        }

    def test_matches_are_not_proof_of_runtime_compatibility(self):
        result = assess(self.root, self.reference)
        self.assertEqual("REVIEW_REQUIRED", result["verdict"])
        self.assertEqual("NOT_ESTABLISHED", result["runtime_compatibility"])
        self.assertEqual([], result["differences"])

    def test_endpoint_vs_outbound_is_structural_mismatch(self):
        ref = deepcopy(self.reference)
        ref["masque_roles"] = ["endpoint"]
        result = assess(self.root, ref)
        self.assertEqual("NO_GO_DIRECT_BACKPORT", result["verdict"])
        self.assertEqual("masque_roles", result["differences"][0]["component"])

    def test_an_unmatched_backend_is_not_inferred_from_transport_readiness(self):
        ref = deepcopy(self.reference)
        ref["wireguard_backend"] = "sing-wireguard-submodule"
        result = assess(self.root, ref)
        self.assertEqual("NO_GO_DIRECT_BACKPORT", result["verdict"])
        self.assertEqual("NOT_ESTABLISHED", result["runtime_compatibility"])

    def test_declared_dependency_difference_requires_review(self):
        ref = deepcopy(self.reference)
        ref["selected_modules"]["github.com/sagernet/quic-go"] = "v0.66.0"
        result = assess(self.root, ref)
        self.assertEqual("REVIEW_REQUIRED", result["verdict"])
        self.assertEqual("declared_dependency", result["differences"][0]["kind"])

    def test_missing_or_unpinned_evidence_rejected(self):
        for ref in ({}, {**self.reference, "revision": "main"},
                    {**self.reference, "selected_modules": {}},
                    {**self.reference, "masque_roles": ["unknown"]}):
            with self.subTest(ref=ref):
                with self.assertRaises(EvidenceError):
                    assess(self.root, ref)
        (self.root / "option" / "masque.go").write_text("package option", encoding="utf-8")
        with self.assertRaises(EvidenceError):
            assess(self.root, self.reference)

    def test_parse_blocks_and_local_replace(self):
        go, modules, replacements = parse_go_mod(
            "module test.local/core\n"
            "go 1.26.12\nrequire github.com/example/one v1.0.0\n"
            "require (\ngithub.com/example/two v2.0.0 // indirect\n)\n"
            "replace (\ngithub.com/example/two => ../two\n)\n")
        self.assertEqual(("1.26.12", {"github.com/example/one": "v1.0.0",
                                    "github.com/example/two": "v2.0.0"},
                          {"github.com/example/two"}), (go, modules, replacements))

    def test_duplicate_dependency_rejected(self):
        with self.assertRaises(EvidenceError):
            parse_go_mod("go 1.26.12\nrequire (\na v1.0.0\na v2.0.0\n)\n")

    def test_recorded_reference_has_complete_selected_metadata(self):
        reference = json.loads(Path(__file__).with_name("reference-lx.json").read_text(encoding="utf-8"))
        self.assertEqual(set(MODULES), set(reference["selected_modules"]))
        self.assertEqual("NO_GO_DIRECT_BACKPORT", assess(self.root, reference)["verdict"])


if __name__ == "__main__":
    unittest.main()
